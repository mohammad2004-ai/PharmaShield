"""Unit tests for the local-only Ollama adapter."""

from __future__ import annotations

import asyncio
import json

import httpx
import pytest
from pydantic import BaseModel

from pharmashield.agents.ollama_adapter import (
    OllamaAdapter,
    OllamaConfigurationError,
    OllamaResponseError,
    OllamaSettings,
)


class Summary(BaseModel):
    status: str
    evidence_ids: list[str]


def _settings(**overrides: object) -> OllamaSettings:
    values: dict[str, object] = {
        "base_url": "http://127.0.0.1:11434",
        "chat_model": "qwen2.5:3b-instruct",
        "embedding_model": "nomic-embed-text",
    }
    values.update(overrides)
    return OllamaSettings(**values)


def test_chat_json_uses_local_endpoint_and_validates_output() -> None:
    observed: list[dict[str, object]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        observed.append(json.loads(request.content))
        return httpx.Response(
            200,
            json={
                "message": {
                    "content": json.dumps(
                        {"status": "NEEDS_REVIEW", "evidence_ids": ["ev-1"]}
                    )
                }
            },
        )

    adapter = OllamaAdapter(_settings(), transport=httpx.MockTransport(handler))
    result = asyncio.run(
        adapter.chat_json(
            system_prompt="Return only the requested schema.",
            user_prompt="Review source-backed evidence.",
            response_model=Summary,
        )
    )

    assert result.status == "NEEDS_REVIEW"
    assert result.evidence_ids == ["ev-1"]
    assert observed[0]["model"] == "qwen2.5:3b-instruct"
    assert observed[0]["stream"] is False
    assert observed[0]["think"] is False
    assert observed[0]["format"] == Summary.model_json_schema()


def test_chat_json_rejects_invalid_model_output() -> None:
    def handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"message": {"content": '{"status": 4}'}})

    adapter = OllamaAdapter(_settings(), transport=httpx.MockTransport(handler))
    with pytest.raises(OllamaResponseError):
        asyncio.run(
            adapter.chat_json(
                system_prompt="system",
                user_prompt="user",
                response_model=Summary,
            )
        )


def test_embedding_uses_local_embed_endpoint() -> None:
    observed: list[dict[str, object]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        observed.append(json.loads(request.content))
        return httpx.Response(200, json={"embeddings": [[0.1, 0.2, 0.3]]})

    adapter = OllamaAdapter(_settings(), transport=httpx.MockTransport(handler))
    vector = asyncio.run(adapter.embed("synthetic evidence"))

    assert vector == [0.1, 0.2, 0.3]
    assert observed == [{"model": "nomic-embed-text", "input": "synthetic evidence"}]


def test_remote_or_cloud_ollama_endpoint_is_rejected() -> None:
    with pytest.raises(ValueError, match="loopback"):
        OllamaSettings(base_url="https://example.com/v1")


def test_placeholder_models_are_treated_as_unconfigured() -> None:
    settings = OllamaSettings.from_env(
        {
            "OLLAMA_BASE_URL": "http://localhost:11434",
            "OLLAMA_CHAT_MODEL": "CHANGE_ME_AFTER_MODEL_SELECTION",
            "OLLAMA_EMBEDDING_MODEL": "",
        }
    )
    assert settings.chat_model is None
    assert settings.embedding_model is None


def test_chat_json_requires_configured_model() -> None:
    adapter = OllamaAdapter(OllamaSettings(chat_model=None))
    with pytest.raises(OllamaConfigurationError):
        asyncio.run(
            adapter.chat_json(
                system_prompt="system",
                user_prompt="user",
                response_model=Summary,
            )
        )
