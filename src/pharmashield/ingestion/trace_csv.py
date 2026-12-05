"""Strict CSV ingestion for source-backed normalized supply-chain relationships."""

from __future__ import annotations

import csv
import hashlib
import io

from pydantic import ValidationError

from pharmashield.domain.enums import EvidenceStatus
from pharmashield.domain.models import EvidenceRecord, EvidenceReference, SourceDocumentRecord
from pharmashield.domain.quantities import to_storage_quantity_pair
from pharmashield.domain.trace import TraceEdge
from pharmashield.exceptions import DataValidationError

MAX_RELATIONSHIP_CSV_BYTES = 10 * 1024 * 1024

REQUIRED_COLUMNS = frozenset(
    {
        "relationship_id",
        "relationship_type",
        "batch_id",
        "from_node_type",
        "from_node_id",
        "to_node_type",
        "to_node_id",
        "status",
    }
)
OPTIONAL_COLUMNS = frozenset({"quantity_text", "unit"})
ALLOWED_COLUMNS = REQUIRED_COLUMNS | OPTIONAL_COLUMNS

RECORD_TYPE_BY_RELATIONSHIP = {
    "RECEIPT": "receipt",
    "TRANSFER": "transfer",
    "DISTRIBUTION": "distribution",
}


def _required_cell(value: object, *, column: str, row_number: int) -> str:
    if not isinstance(value, str) or not value.strip():
        raise DataValidationError(
            f"CSV row {row_number}: required column {column!r} is empty."
        )
    return value.strip()


def parse_relationship_csv(
    content: bytes,
    *,
    document: SourceDocumentRecord,
    case_id: str,
    max_bytes: int = MAX_RELATIONSHIP_CSV_BYTES,
) -> list[EvidenceRecord]:
    """Parse canonical relationship CSV bytes into source-backed EvidenceRecords.

    The parser verifies the supplied bytes against the persisted SourceDocument SHA-256,
    requires exact headers, rejects unknown/duplicate columns, and validates every row
    through TraceEdge before returning. Any bad row aborts the entire parse; callers must
    not persist a partial import.

    Required columns:
      relationship_id, relationship_type, batch_id,
      from_node_type, from_node_id, to_node_type, to_node_id, status

    Optional columns must appear together:
      quantity_text, unit
    """
    if not isinstance(content, bytes):
        raise DataValidationError("Relationship CSV content must be bytes.")
    if not isinstance(max_bytes, int) or isinstance(max_bytes, bool) or max_bytes < 1:
        raise DataValidationError("max_bytes must be a positive integer.")
    if len(content) > max_bytes:
        raise DataValidationError(
            f"Relationship CSV exceeds the configured {max_bytes}-byte limit."
        )
    if document.case_id != case_id:
        raise DataValidationError(
            "Source document case_id does not match the requested ingestion case."
        )

    actual_sha256 = hashlib.sha256(content).hexdigest()
    if actual_sha256 != document.sha256:
        raise DataValidationError(
            "Relationship CSV bytes do not match the persisted source document SHA-256."
        )

    try:
        text = content.decode("utf-8-sig", errors="strict")
    except UnicodeDecodeError as exc:
        raise DataValidationError("Relationship CSV must be valid UTF-8 text.") from exc

    reader = csv.DictReader(io.StringIO(text, newline=""), strict=True)
    fieldnames = reader.fieldnames
    if not fieldnames:
        raise DataValidationError("Relationship CSV is empty or has no header row.")
    if len(fieldnames) != len(set(fieldnames)):
        raise DataValidationError("Relationship CSV contains duplicate column headers.")

    actual_columns = set(fieldnames)
    missing_columns = sorted(REQUIRED_COLUMNS - actual_columns)
    unknown_columns = sorted(actual_columns - ALLOWED_COLUMNS)
    quantity_column_present = "quantity_text" in actual_columns
    unit_column_present = "unit" in actual_columns
    if missing_columns or unknown_columns:
        raise DataValidationError(
            "Relationship CSV header mismatch: "
            f"missing={missing_columns}, unknown={unknown_columns}."
        )
    if quantity_column_present != unit_column_present:
        raise DataValidationError(
            "Optional quantity_text and unit columns must either both be present or both absent."
        )

    records: list[EvidenceRecord] = []
    try:
        for row_number, row in enumerate(reader, start=2):
            if None in row:
                raise DataValidationError(
                    f"CSV row {row_number}: contains more values than header columns."
                )
            if any(value is None for value in row.values()):
                raise DataValidationError(
                    f"CSV row {row_number}: contains fewer values than header columns."
                )

            raw_payload = {column: row[column] for column in fieldnames}
            normalized = {
                column: _required_cell(row.get(column), column=column, row_number=row_number)
                for column in sorted(REQUIRED_COLUMNS)
            }

            if quantity_column_present:
                raw_quantity = row.get("quantity_text")
                raw_unit = row.get("unit")
                quantity_text = raw_quantity.strip() if isinstance(raw_quantity, str) else None
                unit = raw_unit.strip() if isinstance(raw_unit, str) else None
                if quantity_text == "":
                    quantity_text = None
                if unit == "":
                    unit = None
                normalized_quantity, normalized_unit = to_storage_quantity_pair(
                    quantity_text,
                    unit,
                )
                normalized["quantity_text"] = normalized_quantity
                normalized["unit"] = normalized_unit
            else:
                normalized["quantity_text"] = None
                normalized["unit"] = None

            relationship_type = normalized["relationship_type"]
            record_type = RECORD_TYPE_BY_RELATIONSHIP.get(relationship_type)
            if record_type is None:
                raise DataValidationError(
                    f"CSV row {row_number}: unsupported relationship_type "
                    f"{relationship_type!r}."
                )

            try:
                status = EvidenceStatus(normalized["status"])
            except ValueError as exc:
                raise DataValidationError(
                    f"CSV row {row_number}: unsupported evidence status "
                    f"{normalized['status']!r}."
                ) from exc

            evidence_id = f"{document.document_id}:row:{row_number}"
            source_label = document.filename
            locator = f"row:{row_number}"
            reference = EvidenceReference(
                evidence_id=evidence_id,
                document_id=document.document_id,
                record_type=record_type,
                source_label=source_label,
                locator=locator,
                content_sha256=document.sha256,
            )

            try:
                edge = TraceEdge(
                    relationship_id=normalized["relationship_id"],
                    relationship_type=relationship_type,
                    batch_id=normalized["batch_id"],
                    from_node={
                        "node_type": normalized["from_node_type"],
                        "node_id": normalized["from_node_id"],
                    },
                    to_node={
                        "node_type": normalized["to_node_type"],
                        "node_id": normalized["to_node_id"],
                    },
                    status=status,
                    quantity_text=normalized["quantity_text"],
                    unit=normalized["unit"],
                    evidence_refs=[reference],
                )
            except (ValidationError, DataValidationError) as exc:
                raise DataValidationError(
                    f"CSV row {row_number}: invalid relationship: {exc}"
                ) from exc

            normalized_payload = {
                "relationship_id": edge.relationship_id,
                "relationship_type": edge.relationship_type,
                "batch_id": edge.batch_id,
                "from_node_type": edge.from_node.node_type,
                "from_node_id": edge.from_node.node_id,
                "to_node_type": edge.to_node.node_type,
                "to_node_id": edge.to_node.node_id,
                "status": edge.status.value,
                "quantity_text": edge.quantity_text,
                "unit": edge.unit,
            }
            records.append(
                EvidenceRecord(
                    evidence_id=evidence_id,
                    case_id=case_id,
                    document_id=document.document_id,
                    record_type=record_type,
                    original_payload_json=raw_payload,
                    normalized_payload_json=normalized_payload,
                    provenance_json={
                        "source_label": source_label,
                        "locator": locator,
                    },
                    created_at=document.imported_at,
                )
            )
    except csv.Error as exc:
        raise DataValidationError(f"Malformed relationship CSV: {exc}") from exc

    if not records:
        raise DataValidationError("Relationship CSV contains no data rows.")
    return records
