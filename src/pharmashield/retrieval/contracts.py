"""Typed, case-scoped contracts shared by evidence retrieval backends."""

from __future__ import annotations

import hashlib
import hmac
import re
from typing import Any, Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def _compute_content_sha256(content: str) -> str:
    return hashlib.sha256(content.strip().encode("utf-8")).hexdigest()


def _populate_content_sha256(data: Any) -> Any:
    if isinstance(data, dict) and data.get("content_sha256") is None:
        content = data.get("content")
        if isinstance(content, str) and content.strip():
            updated = dict(data)
            updated["content_sha256"] = _compute_content_sha256(content)
            return updated
    return data


class ParsedEvidenceDocument(BaseModel):
    """One already-persisted source-backed evidence record prepared for indexing."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    case_id: str
    evidence_id: str
    document_id: str
    record_type: str
    source_label: str
    locator: str
    source_sha256: str
    content: str
    content_sha256: str

    @model_validator(mode="before")
    @classmethod
    def _default_content_sha256(cls, data: Any) -> Any:
        return _populate_content_sha256(data)

    @field_validator(
        "case_id",
        "evidence_id",
        "document_id",
        "record_type",
        "source_label",
        "locator",
        "content",
    )
    @classmethod
    def _non_empty(cls, value: str) -> str:
        if not isinstance(value, str) or not value.strip():
            raise ValueError("Evidence document fields must be non-empty strings.")
        return value.strip()

    @field_validator("source_sha256", "content_sha256")
    @classmethod
    def _sha256(cls, value: str) -> str:
        if not _SHA256_RE.fullmatch(value):
            raise ValueError("SHA-256 digest must be a lowercase 64-character hex string.")
        return value

    @model_validator(mode="after")
    def _verify_content_digest(self) -> ParsedEvidenceDocument:
        expected = _compute_content_sha256(self.content)
        if not hmac.compare_digest(self.content_sha256, expected):
            raise ValueError("content_sha256 does not match authoritative evidence content.")
        return self


class RetrievalQuery(BaseModel):
    """A retrieval request that is always constrained to one case."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    case_id: str
    investigation_id: str
    query: str
    evidence_ids: tuple[str, ...] = ()
    record_types: tuple[str, ...] = ()
    top_k: int = Field(default=8, ge=1, le=50)

    @field_validator("case_id", "investigation_id", "query")
    @classmethod
    def _required_text(cls, value: str) -> str:
        if not isinstance(value, str) or not value.strip():
            raise ValueError("case_id, investigation_id and query must be non-empty.")
        return value.strip()

    @field_validator("evidence_ids", "record_types")
    @classmethod
    def _clean_filter(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        cleaned = tuple(item.strip() for item in value if item.strip())
        if len(cleaned) != len(set(cleaned)):
            raise ValueError("Retrieval filters must not contain duplicates.")
        return cleaned


class RetrievedEvidence(BaseModel):
    """A candidate returned by a backend with enough provenance to audit it."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    case_id: str
    evidence_id: str
    document_id: str
    record_type: str
    source_label: str
    locator: str
    source_sha256: str
    content: str
    content_sha256: str
    retrieval_method: Literal["sqlite_lexical", "sag"]
    score: float | None = Field(default=None, ge=0.0, le=1.0)

    @model_validator(mode="before")
    @classmethod
    def _default_content_sha256(cls, data: Any) -> Any:
        return _populate_content_sha256(data)

    @field_validator(
        "case_id",
        "evidence_id",
        "document_id",
        "record_type",
        "source_label",
        "locator",
        "content",
    )
    @classmethod
    def _required_text(cls, value: str) -> str:
        if not isinstance(value, str) or not value.strip():
            raise ValueError("Retrieved evidence provenance and content are required.")
        return value.strip()

    @field_validator("source_sha256", "content_sha256")
    @classmethod
    def _sha256(cls, value: str) -> str:
        if not _SHA256_RE.fullmatch(value):
            raise ValueError("SHA-256 digest must be a lowercase 64-character hex string.")
        return value

    @model_validator(mode="after")
    def _verify_content_digest(self) -> RetrievedEvidence:
        expected = _compute_content_sha256(self.content)
        if not hmac.compare_digest(self.content_sha256, expected):
            raise ValueError("content_sha256 does not match authoritative evidence content.")
        return self


class IndexingResult(BaseModel):
    """Result of indexing a persisted evidence record in a retrieval backend."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    case_id: str
    evidence_id: str
    status: Literal["INDEXED", "ALREADY_AVAILABLE"]
    backend: Literal["sqlite", "sag"]


class RetrievalHealth(BaseModel):
    """Health information exposed without leaking model credentials or source content."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    backend: Literal["sqlite", "sag"]
    status: Literal["READY", "DEGRADED", "UNAVAILABLE"]
    message: str


class EvidenceRetriever(Protocol):
    """Backend-neutral retrieval surface used by the investigation workflow."""

    async def index_document(self, document: ParsedEvidenceDocument) -> IndexingResult: ...

    async def retrieve(self, query: RetrievalQuery) -> list[RetrievedEvidence]: ...

    async def delete_case_index(self, case_id: str) -> None: ...

    async def healthcheck(self) -> RetrievalHealth: ...
