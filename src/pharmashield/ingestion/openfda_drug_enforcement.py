"""Strict SHA-verified ingestion for openFDA drug enforcement JSON responses."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from datetime import date, datetime
from typing import Any

from pharmashield.domain.enums import EvidenceStatus
from pharmashield.domain.models import (
    EvidenceRecord,
    EvidenceReference,
    SourceDocumentRecord,
)
from pharmashield.domain.recall import (
    OPENFDA_DRUG_ENFORCEMENT_SOURCE_TYPE,
    RecallIntelligenceAssessment,
    RecallLotCandidate,
    RecallProductIntelligence,
)
from pharmashield.exceptions import DataValidationError

MAX_OPENFDA_RESPONSE_BYTES = 10 * 1024 * 1024
MAX_OPENFDA_RESULT_RECORDS = 500
RECALL_EVIDENCE_RECORD_TYPE = "recall_product"

# Capture a token only when it follows an explicit Lot/Batch label in code_info.
# Ranges are kept as a single literal token and are never expanded into guessed IDs.
_LOT_LABEL_PATTERN = re.compile(
    r"\b(?:lot|lots|batch|batches)\b"
    r"\s*(?:(?:numbers?|nos?)\b\.?\s*)?"
    r"(?:#\s*:?\s*|:\s*)?"
    r"(?P<value>(?!(?:number|numbers|no|nos|available|not|specified|unknown)\b)"
    r"[A-Z0-9][A-Z0-9._/-]*)",
    re.IGNORECASE,
)

_OPTIONAL_TEXT_FIELDS = (
    "recall_number",
    "recalling_firm",
    "classification",
    "status",
    "reason_for_recall",
    "product_quantity",
    "distribution_pattern",
    "code_info",
    "product_type",
    "voluntary_mandated",
    "initial_firm_notification",
)
_DATE_FIELDS = (
    "recall_initiation_date",
    "center_classification_date",
    "report_date",
    "termination_date",
)


@dataclass(frozen=True)
class ParsedRecallIntake:
    """Validated parsed results plus their exact source-linked evidence records."""

    evidence_records: list[EvidenceRecord]
    assessment: RecallIntelligenceAssessment


def _reject_duplicate_object_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    output: dict[str, Any] = {}
    for key, value in pairs:
        if key in output:
            raise DataValidationError(f"openFDA JSON contains duplicate object key {key!r}.")
        output[key] = value
    return output


def _reject_json_constant(value: str) -> None:
    raise DataValidationError(f"openFDA JSON contains non-standard constant {value!r}.")


def _decode_json(content: bytes) -> dict[str, Any]:
    try:
        decoded = content.decode("utf-8-sig", errors="strict")
    except UnicodeDecodeError as exc:
        raise DataValidationError("openFDA enforcement response must be valid UTF-8 JSON.") from exc
    try:
        payload = json.loads(
            decoded,
            object_pairs_hook=_reject_duplicate_object_keys,
            parse_constant=_reject_json_constant,
        )
    except DataValidationError:
        raise
    except json.JSONDecodeError as exc:
        raise DataValidationError(f"openFDA enforcement response is malformed JSON: {exc}") from exc
    if not isinstance(payload, dict):
        raise DataValidationError("openFDA enforcement response root must be a JSON object.")
    return payload


def _optional_text(value: object, *, field_name: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise DataValidationError(f"openFDA field {field_name!r} must be a string or null.")
    return value.strip() or None


def _required_event_id(value: object, *, index: int) -> str:
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        raise DataValidationError(
            f"openFDA results[{index}].event_id must be a non-empty string or integer."
        )
    normalized = str(value).strip()
    if not normalized:
        raise DataValidationError(f"openFDA results[{index}].event_id must not be blank.")
    return normalized


def _required_product_description(value: object, *, index: int) -> str:
    text = _optional_text(value, field_name="product_description")
    if text is None:
        raise DataValidationError(
            f"openFDA results[{index}].product_description is required."
        )
    return text


def _normalize_fda_date(value: object, *, field_name: str) -> str | None:
    raw = _optional_text(value, field_name=field_name)
    if raw is None or raw.upper() in {"N/A", "NA", "NONE", "NULL"}:
        return None
    try:
        if re.fullmatch(r"\d{8}", raw):
            return datetime.strptime(raw, "%Y%m%d").date().isoformat()
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", raw):
            return date.fromisoformat(raw).isoformat()
    except ValueError as exc:
        raise DataValidationError(
            f"openFDA date field {field_name!r} has invalid value {raw!r}."
        ) from exc
    raise DataValidationError(
        f"openFDA date field {field_name!r} must use YYYYMMDD or YYYY-MM-DD."
    )


def _normalize_last_updated(value: object) -> str | None:
    raw = _optional_text(value, field_name="meta.last_updated")
    if raw is None:
        return None
    try:
        return date.fromisoformat(raw).isoformat()
    except ValueError as exc:
        raise DataValidationError(
            f"openFDA meta.last_updated has invalid date {raw!r}."
        ) from exc


def _extract_lot_candidates(
    *,
    code_info: str | None,
    evidence_id: str,
    source_ref: EvidenceReference,
) -> list[RecallLotCandidate]:
    if not code_info:
        return []
    candidates: list[RecallLotCandidate] = []
    seen_values: set[str] = set()
    for match in _LOT_LABEL_PATTERN.finditer(code_info):
        raw_value = match.group("value").strip()
        if not raw_value or raw_value in seen_values:
            continue
        seen_values.add(raw_value)
        excerpt = match.group(0).strip()
        candidates.append(
            RecallLotCandidate(
                candidate_id=f"{evidence_id}:lot:{len(candidates) + 1:03d}",
                lot_value=raw_value,
                source_excerpt=excerpt,
                status=EvidenceStatus.POTENTIAL,
                evidence_ref=source_ref.model_copy(update={"excerpt": excerpt}),
            )
        )
    return candidates


def _build_recall_product(
    *,
    product: dict[str, Any],
    result_index: int,
    document: SourceDocumentRecord,
    api_last_updated: str | None,
) -> tuple[EvidenceRecord, RecallProductIntelligence]:
    event_id = _required_event_id(product.get("event_id"), index=result_index)
    product_description = _required_product_description(
        product.get("product_description"),
        index=result_index,
    )
    evidence_id = f"{document.document_id}:product:{result_index + 1:04d}"
    locator = f"results[{result_index}]"
    source_ref = EvidenceReference(
        evidence_id=evidence_id,
        document_id=document.document_id,
        record_type=RECALL_EVIDENCE_RECORD_TYPE,
        source_label=document.filename,
        locator=locator,
        content_sha256=document.sha256,
    )

    optional_fields = {
        field: _optional_text(product.get(field), field_name=field)
        for field in _OPTIONAL_TEXT_FIELDS
    }
    dates = {
        field: _normalize_fda_date(product.get(field), field_name=field)
        for field in _DATE_FIELDS
    }
    candidates = _extract_lot_candidates(
        code_info=optional_fields["code_info"],
        evidence_id=evidence_id,
        source_ref=source_ref,
    )
    normalized = {
        "schema_version": 1,
        "event_id": event_id,
        "recall_number": optional_fields["recall_number"],
        "product_description": product_description,
        "recalling_firm": optional_fields["recalling_firm"],
        "classification": optional_fields["classification"],
        "reported_status": optional_fields["status"],
        "reason_for_recall": optional_fields["reason_for_recall"],
        "product_quantity_text": optional_fields["product_quantity"],
        **dates,
        "distribution_pattern": optional_fields["distribution_pattern"],
        "code_info": optional_fields["code_info"],
        "product_type": optional_fields["product_type"],
        "voluntary_mandated": optional_fields["voluntary_mandated"],
        "initial_firm_notification": optional_fields["initial_firm_notification"],
        "candidate_lots": [
            {
                "candidate_id": item.candidate_id,
                "lot_value": item.lot_value,
                "source_field": item.source_field,
                "source_excerpt": item.source_excerpt,
                "status": item.status.value,
            }
            for item in candidates
        ],
    }
    evidence = EvidenceRecord(
        evidence_id=evidence_id,
        case_id=document.case_id,
        document_id=document.document_id,
        record_type=RECALL_EVIDENCE_RECORD_TYPE,
        original_payload_json=product,
        normalized_payload_json=normalized,
        provenance_json={
            "source_label": document.filename,
            "locator": locator,
            "source_dataset": "openFDA drug enforcement",
            "source_field": "results",
            "source_document_sha256": document.sha256,
            "api_last_updated": api_last_updated,
        },
        created_at=document.imported_at,
    )
    intelligence = RecallProductIntelligence(
        evidence_id=evidence_id,
        event_id=event_id,
        recall_number=optional_fields["recall_number"],
        product_description=product_description,
        recalling_firm=optional_fields["recalling_firm"],
        classification=optional_fields["classification"],
        reported_status=optional_fields["status"],
        reason_for_recall=optional_fields["reason_for_recall"],
        product_quantity_text=optional_fields["product_quantity"],
        recall_initiation_date=dates["recall_initiation_date"],
        center_classification_date=dates["center_classification_date"],
        report_date=dates["report_date"],
        termination_date=dates["termination_date"],
        distribution_pattern=optional_fields["distribution_pattern"],
        code_info=optional_fields["code_info"],
        product_type=optional_fields["product_type"],
        voluntary_mandated=optional_fields["voluntary_mandated"],
        initial_firm_notification=optional_fields["initial_firm_notification"],
        candidate_lots=candidates,
        source_ref=source_ref,
    )
    return evidence, intelligence


def parse_openfda_drug_enforcement_response(
    content: bytes,
    *,
    document: SourceDocumentRecord,
    case_id: str,
    max_bytes: int = MAX_OPENFDA_RESPONSE_BYTES,
    max_records: int = MAX_OPENFDA_RESULT_RECORDS,
) -> ParsedRecallIntake:
    """Parse an openFDA drug/enforcement JSON response into source-backed recall records.

    The caller must first persist SourceDocumentRecord metadata. This parser verifies
    exact response bytes against its SHA-256 before decoding. It accepts the openFDA
    response envelope (meta + results), preserves each raw product result, and extracts
    only literal values following explicit Lot/Batch labels in code_info. Such values
    remain POTENTIAL and are not promoted to confirmed trace targets.
    """
    if not isinstance(content, bytes):
        raise DataValidationError("openFDA response content must be bytes.")
    if not isinstance(max_bytes, int) or isinstance(max_bytes, bool) or max_bytes < 1:
        raise DataValidationError("max_bytes must be a positive integer.")
    if not isinstance(max_records, int) or isinstance(max_records, bool) or max_records < 1:
        raise DataValidationError("max_records must be a positive integer.")
    if len(content) > max_bytes:
        raise DataValidationError(
            f"openFDA response exceeds the configured {max_bytes}-byte limit."
        )
    if document.case_id != case_id:
        raise DataValidationError(
            "Source document case_id does not match the requested recall case."
        )
    if document.source_type != OPENFDA_DRUG_ENFORCEMENT_SOURCE_TYPE:
        raise DataValidationError(
            "Source document source_type must be openfda_drug_enforcement_json."
        )
    if document.media_type.lower() not in {"application/json", "application/fda+json"}:
        raise DataValidationError(
            "openFDA enforcement source document must have a JSON media type."
        )
    if hashlib.sha256(content).hexdigest() != document.sha256:
        raise DataValidationError(
            "openFDA response bytes do not match the persisted source document SHA-256."
        )

    payload = _decode_json(content)
    meta = payload.get("meta")
    if meta is not None and not isinstance(meta, dict):
        raise DataValidationError("openFDA response meta must be a JSON object when present.")
    last_updated = (
        _normalize_last_updated(meta.get("last_updated"))
        if isinstance(meta, dict)
        else None
    )
    results = payload.get("results")
    if not isinstance(results, list) or not results:
        raise DataValidationError("openFDA response must contain a non-empty results array.")
    if len(results) > max_records:
        raise DataValidationError(
            f"openFDA response contains {len(results)} records; limit is {max_records}."
        )

    records: list[EvidenceRecord] = []
    products: list[RecallProductIntelligence] = []
    for index, item in enumerate(results):
        if not isinstance(item, dict):
            raise DataValidationError(f"openFDA results[{index}] must be a JSON object.")
        record, intelligence = _build_recall_product(
            product=item,
            result_index=index,
            document=document,
            api_last_updated=last_updated,
        )
        records.append(record)
        products.append(intelligence)

    assessment = RecallIntelligenceAssessment(
        case_id=case_id,
        source_document_ids=[document.document_id],
        source_document_sha256={document.document_id: document.sha256},
        api_last_updated_by_document={document.document_id: last_updated},
        products=products,
    )
    return ParsedRecallIntake(evidence_records=records, assessment=assessment)


def reconstruct_recall_product_from_evidence(
    *,
    evidence: EvidenceRecord,
    document: SourceDocumentRecord,
) -> RecallProductIntelligence:
    """Rebuild a recall product from persisted evidence and verify its canonical projection."""
    if evidence.record_type != RECALL_EVIDENCE_RECORD_TYPE:
        raise DataValidationError("Evidence record is not an openFDA recall product.")
    if evidence.document_id != document.document_id or evidence.case_id != document.case_id:
        raise DataValidationError("Recall evidence and source document identity do not match.")
    if document.source_type != OPENFDA_DRUG_ENFORCEMENT_SOURCE_TYPE:
        raise DataValidationError("Recall source document has an unsupported source_type.")
    original = json.loads(evidence.original_payload_json)
    if not isinstance(original, dict):
        raise DataValidationError("Persisted recall original payload must be an object.")
    provenance = json.loads(evidence.provenance_json)
    api_last_updated = _normalize_last_updated(provenance.get("api_last_updated"))
    rebuilt, intelligence = _build_recall_product(
        product=original,
        result_index=_record_index_from_id(evidence.evidence_id, document.document_id),
        document=document,
        api_last_updated=api_last_updated,
    )
    if rebuilt.model_dump(mode="json") != evidence.model_dump(mode="json"):
        raise DataValidationError(
            "Persisted recall normalized payload/provenance differs from "
            "deterministic reconstruction."
        )
    return intelligence


def _record_index_from_id(evidence_id: str, document_id: str) -> int:
    prefix = f"{document_id}:product:"
    if not evidence_id.startswith(prefix):
        raise DataValidationError(
            "Recall evidence ID does not match the deterministic source-document key."
        )
    suffix = evidence_id[len(prefix):]
    if len(suffix) != 4 or not suffix.isdigit() or int(suffix) < 1:
        raise DataValidationError("Recall evidence ID contains an invalid result index.")
    return int(suffix) - 1
