"""Deterministic read-only retrieval over persisted PharmaShield evidence."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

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

if TYPE_CHECKING:
    from pharmashield.storage.repositories import StorageContext


_TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9._/-]*", re.IGNORECASE)


def _tokens(value: str) -> set[str]:
    return {token.casefold() for token in _TOKEN_RE.findall(value)}


class SQLiteEvidenceRetriever:
    """Read-only lexical fallback backed by authoritative, source-bound SQLite rows."""

    def __init__(self, storage: StorageContext) -> None:
        self._storage = storage

    async def index_document(self, document: ParsedEvidenceDocument) -> IndexingResult:
        verify_parsed_evidence_document(self._storage, document)
        return IndexingResult(
            case_id=document.case_id,
            evidence_id=document.evidence_id,
            status="ALREADY_AVAILABLE",
            backend="sqlite",
        )

    async def retrieve(self, query: RetrievalQuery) -> list[RetrievedEvidence]:
        if self._storage.cases.get_by_id(query.case_id) is None:
            raise DataValidationError(f"Case {query.case_id!r} does not exist.")

        query_tokens = _tokens(query.query)
        allowed_ids = set(query.evidence_ids)
        allowed_types = set(query.record_types)
        ranked: list[tuple[float, RetrievedEvidence]] = []

        for record in self._storage.evidence_records.list_by_case(query.case_id):
            if allowed_ids and record.evidence_id not in allowed_ids:
                continue
            if allowed_types and record.record_type not in allowed_types:
                continue
            trusted = load_persisted_evidence_document(
                self._storage, case_id=query.case_id, evidence_id=record.evidence_id,
            )
            # Missing locators remain evidence gaps. Malformed/cross-case records raise.
            if trusted is None:
                continue
            overlap = len(query_tokens & _tokens(trusted.content))
            if overlap == 0:
                continue
            score = overlap / max(1, len(query_tokens))
            candidate = RetrievedEvidence(
                **trusted.model_dump(),
                retrieval_method="sqlite_lexical",
                score=min(1.0, score),
            )
            ranked.append((score, candidate))

        ranked.sort(key=lambda item: (-item[0], item[1].evidence_id))
        return [item[1] for item in ranked[: query.top_k]]

    async def delete_case_index(self, case_id: str) -> None:
        """No-op: SQLite fallback has no secondary index to delete."""
        if not case_id.strip():
            raise DataValidationError("case_id must not be empty.")

    async def healthcheck(self) -> RetrievalHealth:
        try:
            health = self._storage.db.verify_connection()
        except Exception as exc:
            return RetrievalHealth(
                backend="sqlite",
                status="UNAVAILABLE",
                message=f"SQLite evidence retrieval unavailable: {type(exc).__name__}",
            )
        if not health.foreign_keys_enabled:
            return RetrievalHealth(
                backend="sqlite",
                status="DEGRADED",
                message="SQLite connection health check found foreign keys disabled.",
            )
        return RetrievalHealth(
            backend="sqlite",
            status="READY",
            message="Read-only evidence repositories are available.",
        )
