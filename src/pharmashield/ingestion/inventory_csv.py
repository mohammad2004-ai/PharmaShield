"""Strict SHA-verified CSV ingestion for point-in-time inventory balances."""

from __future__ import annotations

import csv
import hashlib
import io

from pydantic import ValidationError

from pharmashield.domain.enums import EvidenceStatus
from pharmashield.domain.inventory import InventoryObservation
from pharmashield.domain.models import EvidenceRecord, EvidenceReference, SourceDocumentRecord
from pharmashield.domain.utils import normalize_utc_iso8601
from pharmashield.exceptions import DataValidationError

MAX_INVENTORY_CSV_BYTES = 10 * 1024 * 1024
REQUIRED_COLUMNS = frozenset(
    {
        "balance_id",
        "batch_id",
        "facility_id",
        "observed_at",
        "status",
        "quantity_text",
        "unit",
    }
)


def parse_inventory_balance_csv(
    content: bytes,
    *,
    document: SourceDocumentRecord,
    case_id: str,
    max_bytes: int = MAX_INVENTORY_CSV_BYTES,
) -> list[EvidenceRecord]:
    """Parse an all-or-nothing inventory CSV into source-backed EvidenceRecords.

    Rows describe on-hand balances at an observation time. They are not receipts,
    transfers, shipments, sales, or cumulative movements. Quantity and unit may both
    be blank to represent an unknown amount; only one blank is rejected.
    """
    if not isinstance(content, bytes):
        raise DataValidationError("Inventory CSV content must be bytes.")
    if not isinstance(max_bytes, int) or isinstance(max_bytes, bool) or max_bytes < 1:
        raise DataValidationError("max_bytes must be a positive integer.")
    if len(content) > max_bytes:
        raise DataValidationError(
            f"Inventory CSV exceeds the configured {max_bytes}-byte limit."
        )
    if document.case_id != case_id:
        raise DataValidationError(
            "Source document case_id does not match the requested inventory case."
        )
    if hashlib.sha256(content).hexdigest() != document.sha256:
        raise DataValidationError(
            "Inventory CSV bytes do not match the persisted source document SHA-256."
        )
    try:
        decoded = content.decode("utf-8-sig", errors="strict")
    except UnicodeDecodeError as exc:
        raise DataValidationError("Inventory CSV must be valid UTF-8 text.") from exc

    reader = csv.DictReader(io.StringIO(decoded, newline=""), strict=True)
    headers = reader.fieldnames
    if not headers:
        raise DataValidationError("Inventory CSV is empty or has no header row.")
    if len(headers) != len(set(headers)):
        raise DataValidationError("Inventory CSV contains duplicate column headers.")
    if set(headers) != REQUIRED_COLUMNS:
        raise DataValidationError(
            "Inventory CSV header mismatch: "
            f"missing={sorted(REQUIRED_COLUMNS - set(headers))}, "
            f"unknown={sorted(set(headers) - REQUIRED_COLUMNS)}."
        )

    records: list[EvidenceRecord] = []
    seen_balance_ids: set[str] = set()
    try:
        for row_number, row in enumerate(reader, start=2):
            if None in row or any(value is None for value in row.values()):
                raise DataValidationError(
                    f"CSV row {row_number}: field count does not match the header."
                )
            raw_payload = {column: row[column] for column in headers}
            required = {
                key: row[key].strip()
                for key in ("balance_id", "batch_id", "facility_id", "observed_at", "status")
            }
            if any(not value for value in required.values()):
                raise DataValidationError(
                    f"CSV row {row_number}: required inventory fields must be non-empty."
                )
            balance_id = required["balance_id"]
            if balance_id in seen_balance_ids:
                raise DataValidationError(
                    f"CSV row {row_number}: duplicate balance_id {balance_id!r}."
                )
            seen_balance_ids.add(balance_id)
            try:
                status = EvidenceStatus(required["status"])
                observed_at = normalize_utc_iso8601(required["observed_at"])
            except (DataValidationError, ValueError) as exc:
                raise DataValidationError(
                    f"CSV row {row_number}: unsupported inventory status or timestamp."
                ) from exc

            quantity_text = row["quantity_text"].strip() or None
            unit = row["unit"].strip() or None
            evidence_id = f"{document.document_id}:row:{row_number}"
            locator = f"row:{row_number}"
            reference = EvidenceReference(
                evidence_id=evidence_id,
                document_id=document.document_id,
                record_type="inventory_balance",
                source_label=document.filename,
                locator=locator,
                content_sha256=document.sha256,
            )
            try:
                observation = InventoryObservation(
                    balance_id=balance_id,
                    batch_id=required["batch_id"],
                    facility_id=required["facility_id"],
                    observed_at=observed_at,
                    status=status,
                    quantity_text=quantity_text,
                    unit=unit,
                    evidence_refs=[reference],
                )
            except (DataValidationError, ValidationError) as exc:
                raise DataValidationError(
                    f"CSV row {row_number}: invalid inventory balance: {exc}"
                ) from exc

            records.append(
                EvidenceRecord(
                    evidence_id=evidence_id,
                    case_id=case_id,
                    document_id=document.document_id,
                    record_type="inventory_balance",
                    original_payload_json=raw_payload,
                    normalized_payload_json={
                        "balance_id": observation.balance_id,
                        "batch_id": observation.batch_id,
                        "facility_id": observation.facility_id,
                        "observed_at": observation.observed_at,
                        "status": observation.status.value,
                        "quantity_text": observation.quantity_text,
                        "unit": observation.unit,
                    },
                    provenance_json={
                        "source_label": document.filename,
                        "locator": locator,
                    },
                    created_at=document.imported_at,
                )
            )
    except csv.Error as exc:
        raise DataValidationError(f"Malformed inventory CSV: {exc}") from exc

    if not records:
        raise DataValidationError("Inventory CSV contains no data rows.")
    return records
