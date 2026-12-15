"""Local-only Ollama adapter with strict structured-output validation."""

from __future__ import annotations

import os
from typing import TypeVar
from urllib.parse import urlsplit

import httpx
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from pharmashield.diagnostics import record_failure

ModelT = TypeVar("ModelT", bound=BaseModel)
_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}


class OllamaConfigurationError(ValueError):
    """Raised when local Ollama settings are missing or unsafe."""


class OllamaUnavailableError(RuntimeError):
    """Raised when the configured local Ollama service cannot be reached."""


class OllamaResponseError(RuntimeError):
    """Raised when Ollama returns an invalid or unexpected response."""


class OllamaSettings(BaseModel):
    """Validated settings for a local Ollama instance."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    base_url: str = "http://127.0.0.1:11434"
    chat_model: str | None = None
    embedding_model: str | None = None
    timeout_seconds: float = Field(default=45.0, gt=0, le=300)
    num_ctx: int = Field(default=16384, ge=2048, le=65536)

    @field_validator("base_url")
    @classmethod
    def _local_http_endpoint(cls, value: str) -> str:
        parsed = urlsplit(value.strip())
        if (
            parsed.scheme not in {"http", "https"}
            or parsed.hostname not in _LOOPBACK_HOSTS
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
        ):
            raise ValueError(
                "Ollama must use an HTTP(S) loopback endpoint; "
                "cloud and remote hosts are forbidden."
            )
        return value.strip().rstrip("/")

    @field_validator("chat_model", "embedding_model")
    @classmethod
    def _normalize_model(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned or cleaned.startswith("CHANGE_ME"):
            return None
        return cleaned

    @classmethod
    def from_env(cls, env_map: dict[str, str] | None = None) -> OllamaSettings:
        """Load settings from existing project environment variable names."""
        source = env_map if env_map is not None else os.environ
        timeout_raw = source.get("OLLAMA_TIMEOUT_SECONDS", "45")
        num_ctx_raw = source.get("OLLAMA_NUM_CTX", "16384")
        try:
            timeout = float(timeout_raw)
        except ValueError as exc:
            raise OllamaConfigurationError(
                "OLLAMA_TIMEOUT_SECONDS must be a positive number."
            ) from exc
        try:
            num_ctx = int(num_ctx_raw)
        except ValueError as exc:
            raise OllamaConfigurationError(
                "OLLAMA_NUM_CTX must be an integer between 2048 and 65536."
            ) from exc
        try:
            return cls(
                base_url=source.get("OLLAMA_BASE_URL", "http://127.0.0.1:11434"),
                chat_model=source.get("OLLAMA_CHAT_MODEL"),
                embedding_model=source.get("OLLAMA_EMBEDDING_MODEL"),
                timeout_seconds=timeout,
                num_ctx=num_ctx,
            )
        except ValidationError as exc:
            raise OllamaConfigurationError(str(exc)) from exc


class OllamaHealth(BaseModel):
    """Sanitized Ollama readiness snapshot."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    available: bool
    configured_chat_model: bool
    configured_embedding_model: bool
    message: str


class OllamaAdapter:
    """Calls only the local Ollama HTTP API; it never falls back to a cloud provider."""

    def __init__(
        self,
        settings: OllamaSettings,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._settings = settings
        self._transport = transport

    async def chat_json(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        response_model: type[ModelT],
    ) -> ModelT:
        """Generate JSON constrained by a Pydantic schema and validate it locally."""
        model = self._settings.chat_model
        if model is None:
            raise OllamaConfigurationError("OLLAMA_CHAT_MODEL is not configured.")

        schema = response_model.model_json_schema()
        payload = {
            "model": model,
            "stream": False,
            "think": False,
            "options": {
                "temperature": 0,
                "num_predict": 1024,
                "num_ctx": self._settings.num_ctx,
            },
            "format": schema,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        response = await self._request("POST", "/api/chat", json=payload)
        try:
            body = response.json()
            if isinstance(body, dict) and (
                body.get("done") is False or body.get("done_reason") == "length"
            ):
                raise ValueError("Model generation was incomplete or truncated.")
            content = body["message"]["content"]
            if not isinstance(content, str):
                raise TypeError("message.content is not a string")
            import json

            decoded = json.loads(content)
            return response_model.model_validate(decoded)
        except (KeyError, TypeError, ValueError, ValidationError) as exc:
            diagnostic_id = record_failure(exc, context={
                "stage": "model_response_validation",
                "response_model": response_model.__name__,
                "raw_response": response.text,
            })
            raise OllamaResponseError(
                "Ollama did not return the requested JSON schema. "
                f"Private diagnostic reference: {diagnostic_id}."
            ) from exc

    async def embed(self, text: str) -> list[float]:
        """Return one local embedding vector for the supplied text."""
        model = self._settings.embedding_model
        if model is None:
            raise OllamaConfigurationError("OLLAMA_EMBEDDING_MODEL is not configured.")
        if not isinstance(text, str) or not text.strip():
            raise ValueError("Embedding input must be a non-empty string.")

        response = await self._request(
            "POST",
            "/api/embed",
            json={"model": model, "input": text},
        )
        try:
            body = response.json()
            embeddings = body["embeddings"]
            vector = embeddings[0]
            if not isinstance(vector, list) or not vector:
                raise TypeError("embedding vector is empty or invalid")
            result = [float(value) for value in vector]
            if not all(value == value and abs(value) != float("inf") for value in result):
                raise ValueError("embedding contains a non-finite value")
            return result
        except (KeyError, IndexError, TypeError, ValueError) as exc:
            raise OllamaResponseError("Ollama returned an invalid embedding response.") from exc

    async def healthcheck(self) -> OllamaHealth:
        """Check the local tags endpoint without exposing model or host secrets."""
        try:
            response = await self._request("GET", "/api/tags")
            body = response.json()
            if not isinstance(body, dict) or not isinstance(body.get("models", []), list):
                raise OllamaResponseError("Invalid local model inventory response.")
            models = body.get("models", [])
            names = {
                item.get("name")
                for item in models
                if isinstance(item, dict) and isinstance(item.get("name"), str)
            }
            chat_ready = (
                self._settings.chat_model is not None
                and self._settings.chat_model in names
            )
            embedding_ready = (
                self._settings.embedding_model is not None
                and self._settings.embedding_model in names
            )
            return OllamaHealth(
                available=True,
                configured_chat_model=chat_ready,
                configured_embedding_model=embedding_ready,
                message="Local Ollama service is reachable.",
            )
        except (OllamaUnavailableError, OllamaResponseError, ValueError, TypeError):
            return OllamaHealth(
                available=False,
                configured_chat_model=False,
                configured_embedding_model=False,
                message="Local Ollama service is unavailable or returned an invalid response.",
            )

    async def _request(self, method: str, path: str, **kwargs: object) -> httpx.Response:
        try:
            async with httpx.AsyncClient(
                base_url=self._settings.base_url,
                timeout=self._settings.timeout_seconds,
                transport=self._transport,
                trust_env=False,
            ) as client:
                response = await client.request(method, path, **kwargs)
                response.raise_for_status()
                return response
        except httpx.HTTPStatusError as exc:
            raise OllamaResponseError(
                f"Local Ollama returned HTTP {exc.response.status_code}."
            ) from exc
        except httpx.RequestError as exc:
            raise OllamaUnavailableError(
                "Could not connect to the configured local Ollama service."
            ) from exc
