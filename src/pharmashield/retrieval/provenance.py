"""Rebuild and verify retrieval evidence exclusively from persisted SQLite records."""

from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any

from pydantic import ValidationError

from pharmashield.exceptions import DataValidationError, IntegrityViolationError
from pharmashield.retrieval.contracts import ParsedEvidenceDocument, RetrievedEvidence

_BINDING_FIELDS = (
    "case_id", "evidence_id", "document_id", "record_type",
    "source_label", "locator", "source_sha256", "content", "content_sha256",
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

    raw_source_label = provenance.get("source_label")
    if raw_source_label is None or (
        isinstance(raw_source_label, str) and not raw_source_label.strip()
    ):
        source_label = document.filename
    elif not isinstance(raw_source_label, str):
        raise IntegrityViolationError(
            f"Evidence {evidence_id!r} has an invalid persisted source label."
        )
    elif raw_source_label != document.filename:
        raise IntegrityViolationError(
            f"Evidence {evidence_id!r} failed persisted source_label verification."
        )
    else:
        source_label = raw_source_label

    recorded_doc_sha = provenance.get("source_document_sha256")
    if recorded_doc_sha is not None and (
        not isinstance(recorded_doc_sha, str)
        or not hmac.compare_digest(recorded_doc_sha, document.sha256)
    ):
        raise IntegrityViolationError(
            f"Evidence {evidence_id!r} failed persisted source_document_sha256 verification."
        )

    metadata = _json_value(
        document.metadata_json, field="document_metadata", evidence_id=evidence_id,
    )
    if isinstance(metadata, dict) and "original_utf8" in metadata:
        raw_utf8 = metadata["original_utf8"]
        if (
            not isinstance(raw_utf8, str)
            or hashlib.sha256(raw_utf8.encode("utf-8")).hexdigest() != document.sha256
        ):
            raise IntegrityViolationError(
                f"Evidence {evidence_id!r} source document failed original-byte verification."
            )

    normalized = _json_value(
        record.normalized_payload_json, field="normalized_payload", evidence_id=evidence_id,
    )
    original = _json_value(
        record.original_payload_json, field="original_payload", evidence_id=evidence_id,
    )
    if document.source_type == "synthetic_text" and record.record_type == "document_text":
        text = original.get("text") if isinstance(original, dict) else None
        normalized_text = normalized.get("text") if isinstance(normalized, dict) else None
        if (not isinstance(text, str) or normalized_text != text
                or hashlib.sha256(text.encode("utf-8")).hexdigest() != document.sha256):
            raise IntegrityViolationError(
                f"Persisted text evidence {evidence_id!r} failed source-byte verification."
            )
    if (
        document.source_type == "openfda_drug_enforcement_json"
        and record.record_type == "recall_product"
    ):
        from pharmashield.ingestion.openfda_drug_enforcement import (
            reconstruct_recall_product_from_evidence,
        )

        try:
            reconstruct_recall_product_from_evidence(evidence=record, document=document)
        except DataValidationError as exc:
            raise IntegrityViolationError(
                f"Persisted recall evidence {evidence_id!r} failed reconstruction verification: "
                f"{exc}"
            ) from exc

    content = json.dumps(
        {"normalized": normalized, "original": original},
        ensure_ascii=False, sort_keys=True, separators=(",", ":"),
    )
    content_sha256 = hashlib.sha256(content.encode("utf-8")).hexdigest()
    recorded_content_sha = provenance.get("evidence_content_sha256")
    if recorded_content_sha is not None and (
        not isinstance(recorded_content_sha, str)
        or not hmac.compare_digest(recorded_content_sha, content_sha256)
    ):
        raise IntegrityViolationError(
            f"Evidence {evidence_id!r} failed persisted evidence_content_sha256 verification."
        )
    if isinstance(metadata, dict) and "evidence_digests" in metadata:
        digests = metadata["evidence_digests"]
        if not isinstance(digests, dict):
            raise IntegrityViolationError(
                f"Evidence {evidence_id!r} source document has malformed evidence_digests."
            )
        expected_digest = digests.get(evidence_id)
        if not isinstance(expected_digest, str) or not hmac.compare_digest(
            expected_digest, content_sha256
        ):
            raise IntegrityViolationError(
                f"Evidence {evidence_id!r} failed source-document digest reconstruction check."
            )
    if isinstance(metadata, dict) and isinstance(metadata.get("original_utf8"), str):
        # When full original UTF-8 source text is retained on synthetic CSV/catalog documents,
        # reparse and verify this evidence record matches the canonical source bytes.
        raw_bytes = metadata["original_utf8"].encode("utf-8")
        if document.source_type == "synthetic_csv" and record.record_type in {
            "receipt",
            "transfer",
            "distribution",
            "inventory_balance",
        }:
            from pharmashield.ingestion.inventory_csv import parse_inventory_balance_csv
            from pharmashield.ingestion.trace_csv import parse_relationship_csv

            parser_fn = (
                parse_inventory_balance_csv
                if record.record_type == "inventory_balance"
                else parse_relationship_csv
            )
            try:
                rebuilt_rows = {
                    r.evidence_id: r
                    for r in parser_fn(raw_bytes, document=document, case_id=case_id)
                }
            except DataValidationError as exc:
                raise IntegrityViolationError(
                    f"Evidence {evidence_id!r} CSV source failed reconstruction: {exc}"
                ) from exc
            matched_row = rebuilt_rows.get(evidence_id)
            if (
                matched_row is None
                or matched_row.original_payload_json != record.original_payload_json
                or matched_row.normalized_payload_json != record.normalized_payload_json
            ):
                raise IntegrityViolationError(
                    f"Evidence {evidence_id!r} payload diverges from original CSV source bytes."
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
            content_sha256=content_sha256,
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
