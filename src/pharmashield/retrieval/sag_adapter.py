"""Case-isolated adapter for the public zleap-sag Python engine."""

from __future__ import annotations

import ctypes
import hashlib
import os
import time
import uuid
from collections.abc import MutableMapping
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, ValidationError, field_validator

from pharmashield.agents.ollama_adapter import OllamaSettings
from pharmashield.diagnostics import record_failure, record_operation
from pharmashield.exceptions import DataValidationError
from pharmashield.retrieval.contracts import (
    IndexingResult,
    ParsedEvidenceDocument,
    RetrievalHealth,
    RetrievalQuery,
    RetrievedEvidence,
)
from pharmashield.retrieval.provenance import (
    load_persisted_evidence_document,
    verify_parsed_evidence_document,
)

_NAMESPACE = uuid.UUID("37e8f4d8-3d4f-4e93-86b8-0b46d60ef6b7")


class SAGUnavailableError(RuntimeError):
    """Raised when SAG is not installed, not configured, or cannot complete a request."""


class SAGSettings(BaseModel):
    """Local SAG index settings; each case receives an isolated data directory."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    index_path: Path = Path("data/runtime/sag-index")
    language: str = "en"
    strategy: str = "full_expand"

    @field_validator("language")
    @classmethod
    def _required_language(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("SAG language must not be empty.")
        return value.strip()

    @field_validator("strategy")
    @classmethod
    def _supported_strategy(cls, value: str) -> str:
        supported = {
            "vector", "atomic", "full_expand", "pruned_expand_llm",
            "pruned_expand_rerank", "pruned_expand_rff", "pruned_expand_jev",
        }
        normalized = value.strip()
        if normalized not in supported:
            raise ValueError("Unsupported SAG retrieval strategy.")
        return normalized

    @classmethod
    def from_env(cls, env_map: dict[str, str] | None = None) -> SAGSettings:
        source = env_map if env_map is not None else os.environ
        return cls(
            index_path=Path(source.get("SAG_INDEX_PATH", "data/runtime/sag-index")),
            language=source.get("SAG_LANGUAGE", "en"),
            strategy=source.get("SAG_RETRIEVAL_STRATEGY", "full_expand"),
        )


def _windows_safe_data_dir(data_dir: Path) -> str:
    """Return a compact Windows path so LanceDB/SQLite lockfiles never exceed MAX_PATH."""
    if os.name != "nt":
        return str(data_dir)
    resolved = data_dir.resolve()
    resolved_str = str(resolved)
    if len(resolved_str) < 130:
        return str(data_dir)
    resolved.mkdir(parents=True, exist_ok=True)
    buf = ctypes.create_unicode_buffer(1024)
    if ctypes.windll.kernel32.GetShortPathNameW(resolved_str, buf, 1024):
        if buf.value and len(buf.value) < len(resolved_str):
            return buf.value
    return str(data_dir)


def _ensure_loopback_no_proxy(environ: MutableMapping[str, str] | None = None) -> str:
    """Ensure local loopback hosts bypass outbound HTTP proxies for zleap-sag's OpenAI client.

    OllamaSettings enforces loopback-only endpoints (127.0.0.1, localhost, ::1), while
    zleap-sag instantiates an internal httpx/OpenAI client with trust_env=True. Merging
    loopback hosts into NO_PROXY prevents corporate/system HTTP proxies from rejecting
    local 127.0.0.1:11434 requests without altering proxy behavior for external hosts.
    """
    target = environ if environ is not None else os.environ
    existing_raw = ",".join(
        part for part in (target.get("NO_PROXY", ""), target.get("no_proxy", "")) if part
    )
    entries: list[str] = []
    seen_lower: set[str] = set()
    for item in existing_raw.split(","):
        cleaned = item.strip()
        if cleaned and cleaned.lower() not in seen_lower:
            entries.append(cleaned)
            seen_lower.add(cleaned.lower())
    if "*" not in seen_lower:
        for host in ("127.0.0.1", "localhost", "::1"):
            if host.lower() not in seen_lower:
                entries.append(host)
                seen_lower.add(host.lower())
    merged = ",".join(entries)
    target["NO_PROXY"] = merged
    if environ is not None or os.name != "nt":
        target["no_proxy"] = merged
    return merged


def _field(value: object, name: str) -> Any:
    """Read a field from a mapping, Pydantic object, or ordinary object."""
    if isinstance(value, dict):
        return value.get(name)
    model_dump = getattr(value, "model_dump", None)
    if callable(model_dump):
        dumped = model_dump()
        if isinstance(dumped, dict) and name in dumped:
            return dumped[name]
    return getattr(value, name, None)


class SAGEvidenceRetriever:
    """Embeds only persisted, same-case evidence and returns source-bound chunks.

    SAG's local SQLite/LanceDB workspace is physically separated by a SHA-256
    directory derived from case_id. The adapter uses the public DataEngine API
    and deterministic source identifiers so repeated indexing requests are idempotent.
    """

    def __init__(
        self,
        *,
        storage: Any,
        ollama_settings: OllamaSettings,
        settings: SAGSettings | None = None,
    ) -> None:
        self._storage = storage
        self._ollama_settings = ollama_settings
        self._settings = settings or SAGSettings()
        self.operations: list[dict[str, Any]] = []

    @staticmethod
    def _data_source_id(case_id: str) -> str:
        return str(uuid.uuid5(_NAMESPACE, f"case:{case_id}"))

    @staticmethod
    def _source_id(case_id: str, evidence_id: str) -> str:
        return str(uuid.uuid5(_NAMESPACE, f"case:{case_id}:evidence:{evidence_id}"))

    def _case_data_dir(self, case_id: str) -> Path:
        full_key = hashlib.sha256(case_id.encode("utf-8")).hexdigest()
        legacy = self._settings.index_path / full_key
        if legacy.exists():
            return legacy
        # Use a compact 16-hex prefix so zleap-sag's lockfile stays within Windows MAX_PATH.
        return self._settings.index_path / full_key[:16]

    def _engine_config(self, case_id: str):
        if (
            self._ollama_settings.chat_model is None
            or self._ollama_settings.embedding_model is None
        ):
            raise SAGUnavailableError(
                "Both local Ollama chat and embedding models must be configured for SAG."
            )
        try:
            from zleap.sag import EngineConfig
            from zleap.sag.config import EmbeddingConfig, LLMConfig
        except ImportError as exc:
            raise SAGUnavailableError(
                "zleap-sag is not installed; SQLite fallback remains available."
            ) from exc

        _ensure_loopback_no_proxy()
        base_url = self._ollama_settings.base_url.rstrip("/")
        openai_base_url = base_url if base_url.endswith("/v1") else f"{base_url}/v1"
        return EngineConfig(
            storage_mode="normal",
            data_dir=_windows_safe_data_dir(self._case_data_dir(case_id)),
            llm=LLMConfig(
                api_key="ollama",
                base_url=openai_base_url,
                model=self._ollama_settings.chat_model,
                max_tokens=4096, max_retries=0,
                timeout=int(self._ollama_settings.timeout_seconds),
            ),
            embedding=EmbeddingConfig(
                api_key="ollama",
                base_url=openai_base_url,
                model=self._ollama_settings.embedding_model,
                max_retries=0, timeout=int(self._ollama_settings.timeout_seconds),
            ),
            language=self._settings.language,
        )

    def _persisted_document(self, document: ParsedEvidenceDocument) -> ParsedEvidenceDocument:
        return verify_parsed_evidence_document(self._storage, document)

    @staticmethod
    def _render_source(document: ParsedEvidenceDocument) -> str:
        # Evidence identity is carried only by SAG source_id metadata, never by text.
        return (
            "# PharmaShield source-backed evidence\n"
            f"case_id: {document.case_id}\n"
            f"document_id: {document.document_id}\n"
            f"record_type: {document.record_type}\n"
            f"source_label: {document.source_label}\n"
            f"source_locator: {document.locator}\n"
            f"source_sha256: {document.source_sha256}\n\n"
            f"{document.content}"
        )

    async def index_document(self, document: ParsedEvidenceDocument) -> IndexingResult:
        self._persisted_document(document)
        operation: dict[str, Any] = {
            "case_id": document.case_id, "evidence_id": document.evidence_id,
            "document_id": document.document_id, "stage_events": [],
        }
        self.operations.append(operation)
        try:
            from zleap.sag import DataEngine
            from zleap.sag.operations import OperationContext, ProcessSourceRequest
            from zleap.sag.pipeline import SourceDescriptor, TextSource

            data_source_id = self._data_source_id(document.case_id)
            source_id = self._source_id(document.case_id, document.evidence_id)
            rendered = self._render_source(document)
            digest = hashlib.sha256(rendered.encode("utf-8")).hexdigest()
            # Fresh attempts never replay a failed durable operation ID.
            operation_id = str(uuid.uuid4())
            operation.update(
                operation_id=operation_id, source_id=source_id, data_source_id=data_source_id,
                storage_directory=str(self._case_data_dir(document.case_id)),
            )
            record_operation(operation)
            request = ProcessSourceRequest(
                context=OperationContext(
                    operation_id=operation_id,
                    idempotency_key=f"pharmashield:{source_id}:{operation_id}",
                    request_digest=digest,
                    fence_scope=data_source_id,
                    fence_token=time.time_ns(),
                    owner_id="pharmashield-local",
                    # Each persisted evidence document is an independent SAG input.
                    # A case can contain many sources inside the same data_source_id.
                    isolation="input",
                ),
                source=TextSource(
                    text=rendered,
                    descriptor=SourceDescriptor(
                        data_source_id=data_source_id,
                        source_id=source_id,
                        source_type="text",
                    ),
                ),
            )
            async with DataEngine(
                self._engine_config(document.case_id),
                data_source_id=data_source_id,
            ) as engine:
                source_state_fn = getattr(engine, "source_state", None)
                existing_state = (
                    await source_state_fn(source_id) if callable(source_state_fn) else None
                )
                if (
                    existing_state is not None
                    and _field(existing_state, "status") == "ready"
                    and (_field(existing_state, "chunk_count") or 0) >= 1
                ):
                    operation["result"] = {
                        "status": "reused_ready",
                        "source_id": source_id,
                        "chunk_count": _field(existing_state, "chunk_count"),
                    }
                    record_operation(operation)
                    return IndexingResult(
                        case_id=document.case_id,
                        evidence_id=document.evidence_id,
                        status="INDEXED",
                        backend="sag",
                    )

                def observe(event):
                    operation["stage_events"].append(event.model_dump(mode="json"))
                    record_operation(operation)

                result = await engine.process_source(request, observer=observe)
            operation["result"] = result.model_dump(mode="json")
            record_operation(operation)
            if _field(result, "status") != "succeeded":
                raise SAGUnavailableError(
                    "SAG did not complete source processing; analysis remains incomplete."
                )
        except (ImportError, ValidationError, OSError, RuntimeError, ValueError) as exc:
            operation["diagnostic_id"] = record_failure(exc, context=operation)
            if isinstance(exc, SAGUnavailableError):
                raise
            raise SAGUnavailableError(
                f"SAG evidence indexing failed: {type(exc).__name__}."
            ) from exc
        except Exception as exc:
            operation["diagnostic_id"] = record_failure(exc, context=operation)
            raise SAGUnavailableError(
                "SAG indexing incomplete; inspect private diagnostics."
            ) from exc

        return IndexingResult(
            case_id=document.case_id,
            evidence_id=document.evidence_id,
            status="INDEXED",
            backend="sag",
        )

    async def retrieve(self, query: RetrievalQuery) -> list[RetrievedEvidence]:
        # Build the allowed source map only from evidence reconstructed from SQLite.
        evidence_by_source_id: dict[str, ParsedEvidenceDocument] = {}
        for record in self._storage.evidence_records.list_by_case(query.case_id):
            if query.evidence_ids and record.evidence_id not in set(query.evidence_ids):
                continue
            if query.record_types and record.record_type not in set(query.record_types):
                continue
            parsed = load_persisted_evidence_document(
                self._storage, case_id=query.case_id, evidence_id=record.evidence_id,
            )
            if parsed is None:
                continue
            evidence_by_source_id[self._source_id(query.case_id, record.evidence_id)] = parsed

        if not evidence_by_source_id:
            return []

        try:
            from zleap.sag import DataEngine
            from zleap.sag.pipeline import SearchOptions, SearchRequest, SearchScope

            data_source_id = self._data_source_id(query.case_id)
            config = self._engine_config(query.case_id)
            request = SearchRequest(
                query=query.query,
                scope=SearchScope(
                    data_source_ids=(data_source_id,),
                    source_ids=tuple(evidence_by_source_id),
                ),
                options=SearchOptions(
                    strategy=self._settings.strategy,
                    top_k=query.top_k,
                    return_type="chunk",
                ),
            )
            async with DataEngine(config, data_source_id=data_source_id) as engine:
                result = await engine.search(request)
        except (ImportError, ValidationError, OSError, RuntimeError, ValueError) as exc:
            if isinstance(exc, SAGUnavailableError):
                raise
            raise SAGUnavailableError(f"SAG search failed: {type(exc).__name__}.") from exc
        except Exception as exc:
            # Normalize SDK-specific failures; persisted-integrity checks above are outside.
            record_failure(exc, context={"case_id": query.case_id, "stage": "search"})
            raise SAGUnavailableError(f"SAG search failed: {type(exc).__name__}.") from exc

        candidates: list[RetrievedEvidence] = []
        for hit in (_field(result, "chunks") or []):
            # source_id is the sole identity binding. Text markers are never trusted.
            source_id = _field(hit, "source_id")
            if not isinstance(source_id, str) or not source_id.strip():
                source = _field(hit, "source")
                source_id = _field(source, "source_id")
            parsed = evidence_by_source_id.get(source_id) if isinstance(source_id, str) else None
            if parsed is None:
                continue
            candidates.append(
                RetrievedEvidence(
                    **parsed.model_dump(),
                    retrieval_method="sag",
                    score=_field(hit, "score"),
                )
            )

        # SAG chunk text is intentionally ignored; SQLite remains authoritative.
        unique: dict[str, RetrievedEvidence] = {}
        for candidate in candidates:
            existing = unique.get(candidate.evidence_id)
            if existing is None or (candidate.score or 0) > (existing.score or 0):
                unique[candidate.evidence_id] = candidate
        return list(unique.values())[: query.top_k]

    async def delete_case_index(self, case_id: str) -> None:
        """Explicitly refuse destructive cleanup until the public engine API supports it."""
        if not case_id.strip():
            raise DataValidationError("case_id must not be empty.")
        raise NotImplementedError(
            "SAG case-index deletion is intentionally disabled; no verified public "
            "case-scoped deletion operation is wired into PharmaShield."
        )

    async def healthcheck(self) -> RetrievalHealth:
        try:
            if (
                self._ollama_settings.chat_model is None
                or self._ollama_settings.embedding_model is None
            ):
                return RetrievalHealth(
                    backend="sag",
                    status="DEGRADED",
                    message="SAG requires configured local chat and embedding models.",
                )
            from zleap.sag import DataEngine

            async with DataEngine(self._engine_config("__healthcheck__")):
                pass
            return RetrievalHealth(
                backend="sag",
                status="READY",
                message="SAG local evidence index is available.",
            )
        except (ImportError, OSError, RuntimeError, ValueError, ValidationError):
            return RetrievalHealth(
                backend="sag",
                status="UNAVAILABLE",
                message="SAG is unavailable; the read-only SQLite fallback can be used.",
            )
