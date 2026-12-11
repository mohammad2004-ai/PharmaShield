"""Rebuild and verify retrieval evidence exclusively from persisted SQLite records."""

from __future__ import annotations

import json
from typing import Any

from pydantic import ValidationError

from pharmashield.exceptions import DataValidationError, IntegrityViolationError
from pharmashield.retrieval.contracts import ParsedEvidenceDocument, RetrievedEvidence

_BINDING_FIELDS = (
    "case_id", "evidence_id", "document_id", "record_type",
    "source_label", "locator", "source_sha256", "content",
)


def _json_value(raw: str, *, field: str, evidence_id: str) -> dict[str, Any] | list[Any]:
    try:
        value = json.loads(raw)
    except (TypeError, ValueError) as exc:
        raise IntegrityViolationError(
            f"Persisted evidence {evidence_id!r} has invalid {field} JSON."
        ) from exc
    if not isinstance(value, (dict, list)):
        raise IntegrityViolationError(
            f"Persisted evidence {evidence_id!r} has an invalid {field} root."
        )
    return value


def load_persisted_evidence_document(
    storage: Any, *, case_id: str, evidence_id: str,
) -> ParsedEvidenceDocument | None:
    """Reconstruct indexable evidence from authoritative, same-case SQLite rows.

    Returns None only when the row has no source document or usable locator.
    Missing/cross-case bindings and malformed persisted data fail closed.
    """
    if storage.cases.get_by_id(case_id) is None:
        raise DataValidationError(f"Case {case_id!r} does not exist.")
    record = storage.evidence_records.get_by_id(evidence_id)
    if record is None:
        raise IntegrityViolationError(
            f"Evidence record {evidence_id!r} is not present in authoritative SQLite."
        )
    if record.case_id != case_id:
        raise IntegrityViolationError(
            f"Rejected cross-case evidence binding for {evidence_id!r}."
        )
    if record.document_id is None:
        return None
    document = storage.source_documents.get_by_id(record.document_id)
    if document is None or document.case_id != case_id:
        raise IntegrityViolationError(
            f"Evidence {evidence_id!r} has a missing or cross-case source document."
        )

    provenance = _json_value(
        record.provenance_json, field="provenance", evidence_id=evidence_id,
    )
    if not isinstance(provenance, dict):
        raise IntegrityViolationError(
            f"Evidence {evidence_id!r} provenance must be a JSON object."
        )
    locator = provenance.get("locator")
    if not isinstance(locator, str) or not locator.strip():
        return None

    source_label = provenance.get("source_label")
    if source_label is None or (isinstance(source_label, str) and not source_label.strip()):
        source_label = document.filename
    if not isinstance(source_label, str):
        raise IntegrityViolationError(
            f"Evidence {evidence_id!r} has an invalid persisted source label."
        )

    normalized = _json_value(
        record.normalized_payload_json, field="normalized_payload", evidence_id=evidence_id,
    )
    original = _json_value(
        record.original_payload_json, field="original_payload", evidence_id=evidence_id,
    )
    content = json.dumps(
        {"normalized": normalized, "original": original},
        ensure_ascii=False, sort_keys=True, separators=(",", ":"),
    )
    try:
        return ParsedEvidenceDocument(
            case_id=case_id,
            evidence_id=record.evidence_id,
            document_id=document.document_id,
            record_type=record.record_type,
            source_label=source_label,
            locator=locator,
            source_sha256=document.sha256,
            content=content,
        )
    except ValidationError as exc:
        raise IntegrityViolationError(
            f"Persisted evidence {evidence_id!r} cannot form a trusted evidence document."
        ) from exc


def _assert_binding_matches(
    expected: object,
    trusted: ParsedEvidenceDocument,
    *,
    context: str,
) -> None:
    for field in _BINDING_FIELDS:
        expected_value = (
            expected.get(field) if isinstance(expected, dict) else getattr(expected, field, None)
        )
        if expected_value != getattr(trusted, field):
            raise IntegrityViolationError(
                f"{context} {trusted.evidence_id!r} failed persisted {field} verification."
            )


def verify_parsed_evidence_document(
    storage: Any, document: ParsedEvidenceDocument,
) -> ParsedEvidenceDocument:
    """Reject indexing content or metadata that differs from authoritative SQLite."""
    trusted = load_persisted_evidence_document(
        storage, case_id=document.case_id, evidence_id=document.evidence_id,
    )
    if trusted is None:
        raise IntegrityViolationError(
            f"Evidence {document.evidence_id!r} is not indexable without a persisted locator."
        )
    _assert_binding_matches(document, trusted, context="Indexing document")
    return trusted


def revalidate_retrieved_evidence(
    storage: Any, candidate: RetrievedEvidence,
) -> RetrievedEvidence:
    """Rebuild a result and compare every trust-bearing field against SQLite."""
    trusted = load_persisted_evidence_document(
        storage, case_id=candidate.case_id, evidence_id=candidate.evidence_id,
    )
    if trusted is None:
        raise IntegrityViolationError(
            f"Retrieved evidence {candidate.evidence_id!r} has no persisted source locator."
        )
    _assert_binding_matches(candidate, trusted, context="Retrieved evidence")
    try:
        return RetrievedEvidence(
            **trusted.model_dump(),
            retrieval_method=candidate.retrieval_method,
            score=candidate.score,
        )
    except ValidationError as exc:
        raise IntegrityViolationError(
            f"Retrieved evidence {candidate.evidence_id!r} failed trusted reconstruction."
        ) from exc
