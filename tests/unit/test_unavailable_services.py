"""Malformed inventories and unavailable local providers fail closed."""
import asyncio

import httpx
import pytest

from pharmashield.agents.ollama_adapter import (
    OllamaAdapter,
    OllamaSettings,
)


@pytest.mark.parametrize("body", [[], None, {"models": None}, {"models": "wrong-shape"}])
def test_invalid_ollama_inventory_not_reported_ready(body):
    adapter = OllamaAdapter(
        OllamaSettings(chat_model="local", embedding_model="embed"),
        transport=httpx.MockTransport(lambda _: httpx.Response(200, json=body)),
    )
    health = asyncio.run(adapter.healthcheck())
    assert not health.available
    assert not health.configured_chat_model


def test_missing_models_are_not_reported_configured():
    adapter = OllamaAdapter(
        OllamaSettings(chat_model="local", embedding_model="embed"),
        transport=httpx.MockTransport(lambda _: httpx.Response(200, json={"models": []})),
    )
    health = asyncio.run(adapter.healthcheck())
    assert health.available
    assert not health.configured_chat_model
    assert not health.configured_embedding_model


def test_connection_timeout_reports_unavailable():
    def timeout(request):
        raise httpx.ConnectTimeout("synthetic timeout", request=request)

    adapter = OllamaAdapter(OllamaSettings(), transport=httpx.MockTransport(timeout))
    assert not asyncio.run(adapter.healthcheck()).available
