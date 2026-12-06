"""Deterministic read-only retrieval over persisted PharmaShield evidence."""

from __future__ import annotations

import json
import re
from typing import TYPE_CHECKING

from pharmashield.exceptions import DataValidationError, IntegrityViolationError
from pharmashield.retrieval.contracts import (
    IndexingResult,
    ParsedEvidenceDocument,
    RetrievalHealth,
    RetrievalQuery,
    RetrievedEvidence,
)

if TYPE_CHECKING:
    from pharmashield.storage.repositories import StorageContext


_TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9._/-]*", re.IGNORECASE)


def _tokens(value: str) -> set[str]:
    return {token.casefold() for token in _TOKEN_RE.findall(value)}


class SQLiteEvidenceRetriever:
    """Read-only lexical fallback backed by the authoritative SQLite repositories.

    The adapter never creates an index or mutates operational data. Its indexing
    operation validates that the requested evidence is already persisted and
    source-bound; retrieval then reads only same-case repository records.
    """

    def __init__(self, storage: StorageContext) -> None:
        self._storage = storage

    async def index_document(self, document: ParsedEvidenceDocument) -> IndexingResult:
        case = self._storage.cases.get_by_id(document.case_id)
        if case is None:
            raise DataValidationError(f"Case {document.case_id!r} does not exist.")

        source = self._storage.source_documents.get_by_id(document.document_id)
        if source is None or source.case_id != document.case_id:
            raise IntegrityViolationError(
                "Evidence indexing rejected a missing or cross-case source document."
            )
        if source.sha256 != document.source_sha256:
            raise IntegrityViolationError("Evidence indexing rejected a source hash mismatch.")

        records = self._storage.evidence_records.list_by_case(document.case_id)
        record = next(
            (item for item in records if item.evidence_id == document.evidence_id),
            None,
        )
        if record is None:
            raise DataValidationError(
                f"Evidence record {document.evidence_id!r} is not persisted in this case."
            )
        if record.document_id != document.document_id or record.record_type != document.record_type:
            raise IntegrityViolationError(
                "Evidence record does not match the supplied document identity."
            )

        return IndexingResult(
            case_id=document.case_id,
            evidence_id=document.evidence_id,
            status="ALREADY_AVAILABLE",
            backend="sqlite",
        )

    async def retrieve(self, query: RetrievalQuery) -> list[RetrievedEvidence]:
        case = self._storage.cases.get_by_id(query.case_id)
        if case is None:
            raise DataValidationError(f"Case {query.case_id!r} does not exist.")

        documents = {
            item.document_id: item
            for item in self._storage.source_documents.list_by_case(query.case_id)
        }
        records = self._storage.evidence_records.list_by_case(query.case_id)
        query_tokens = _tokens(query.query)
        allowed_ids = set(query.evidence_ids)
        allowed_types = set(query.record_types)
        ranked: list[tuple[float, RetrievedEvidence]] = []

        for record in records:
            if allowed_ids and record.evidence_id not in allowed_ids:
                continue
            if allowed_types and record.record_type not in allowed_types:
                continue
            if record.document_id is None:
                continue

            document = documents.get(record.document_id)
            if document is None or document.case_id != query.case_id:
                continue

            try:
                provenance = json.loads(record.provenance_json)
                normalized = json.loads(record.normalized_payload_json)
                original = json.loads(record.original_payload_json)
            except (TypeError, ValueError) as exc:
                raise IntegrityViolationError(
                    f"Persisted evidence {record.evidence_id!r} contains invalid JSON."
                ) from exc
            if not isinstance(provenance, dict):
                raise IntegrityViolationError(
                    f"Persisted evidence {record.evidence_id!r} has invalid provenance shape."
                )

            locator = provenance.get("locator")
            if not isinstance(locator, str) or not locator.strip():
                # Provenance-free records are deliberately not retrieval candidates.
                continue
            source_label = provenance.get("source_label")
            if not isinstance(source_label, str) or not source_label.strip():
                source_label = document.filename

            content = json.dumps(
                {"normalized": normalized, "original": original},
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
            )
            content_tokens = _tokens(content)
            overlap = len(query_tokens & content_tokens)
            if overlap == 0:
                continue
            score = overlap / max(1, len(query_tokens))

            candidate = RetrievedEvidence(
                case_id=query.case_id,
                evidence_id=record.evidence_id,
                document_id=document.document_id,
                record_type=record.record_type,
                source_label=source_label,
                locator=locator,
                source_sha256=document.sha256,
                content=content,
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
