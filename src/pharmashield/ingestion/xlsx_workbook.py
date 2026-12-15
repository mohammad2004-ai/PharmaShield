"""Strict SHA-verified XLSX workbook evidence extraction using openpyxl."""

from __future__ import annotations

import csv
import hashlib
import io
import json
from datetime import date, datetime
from typing import Any

import openpyxl

from pharmashield.domain.models import EvidenceRecord, SourceDocumentRecord
from pharmashield.exceptions import DataValidationError
from pharmashield.ingestion.inventory_csv import (
    REQUIRED_COLUMNS as INVENTORY_COLUMNS,
)
from pharmashield.ingestion.inventory_csv import (
    parse_inventory_balance_csv,
)
from pharmashield.ingestion.trace_csv import (
    REQUIRED_COLUMNS as TRACE_REQUIRED_COLUMNS,
)
from pharmashield.ingestion.trace_csv import (
    parse_relationship_csv,
)

MAX_XLSX_BYTES = 25 * 1024 * 1024


def _cell_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, date):
        return value.isoformat()
    return str(value).strip()


def _sheet_to_csv_bytes(headers: list[str], rows: list[list[str]]) -> bytes:
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(headers)
    writer.writerows(rows)
    return buffer.getvalue().encode("utf-8")


def parse_xlsx_workbook(
    content: bytes,
    *,
    document: SourceDocumentRecord,
    case_id: str,
    max_bytes: int = MAX_XLSX_BYTES,
) -> list[EvidenceRecord]:
    """Extract sheet/row-indexed records from a SHA-256-verified XLSX workbook."""
    if not isinstance(content, bytes) or not content:
        raise DataValidationError("XLSX content must be non-empty bytes.")
    if not isinstance(max_bytes, int) or isinstance(max_bytes, bool) or max_bytes < 1:
        raise DataValidationError("max_bytes must be a positive integer.")
    if len(content) > max_bytes:
        raise DataValidationError(f"XLSX exceeds the configured {max_bytes}-byte limit.")
    if document.case_id != case_id:
        raise DataValidationError("Source document case_id does not match the requested case.")
    if hashlib.sha256(content).hexdigest() != document.sha256:
        raise DataValidationError("XLSX bytes do not match the persisted source document SHA-256.")

    try:
        workbook = openpyxl.load_workbook(io.BytesIO(content), read_only=True, data_only=True)
    except Exception as exc:
        raise DataValidationError(f"Unreadable or malformed XLSX workbook: {exc}") from exc

    records: list[EvidenceRecord] = []
    try:
        for sheet_name in workbook.sheetnames:
            sheet = workbook[sheet_name]
            raw_rows = list(sheet.iter_rows(values_only=True))
            if not raw_rows:
                continue
            headers = [_cell_text(cell) for cell in raw_rows[0]]
            if not any(headers):
                continue
            if any(not h for h in headers):
                raise DataValidationError(
                    f"XLSX sheet {sheet_name!r} contains blank header column names."
                )
            if len(headers) != len(set(headers)):
                raise DataValidationError(
                    f"XLSX sheet {sheet_name!r} contains duplicate column headers."
                )

            data_rows = [
                [_cell_text(row[idx] if idx < len(row) else None) for idx in range(len(headers))]
                for row in raw_rows[1:]
            ]
            non_empty_rows = [
                (row_idx, row)
                for row_idx, row in enumerate(data_rows, start=2)
                if any(cell for cell in row)
            ]
            if not non_empty_rows:
                continue

            header_set = set(headers)
            if header_set == INVENTORY_COLUMNS or TRACE_REQUIRED_COLUMNS.issubset(header_set):
                csv_bytes = _sheet_to_csv_bytes(headers, [row for _, row in non_empty_rows])
                synthetic_doc = document.model_copy(
                    update={"sha256": hashlib.sha256(csv_bytes).hexdigest()}
                )
                typed_rows = (
                    parse_inventory_balance_csv(csv_bytes, document=synthetic_doc, case_id=case_id)
                    if header_set == INVENTORY_COLUMNS
                    else parse_relationship_csv(csv_bytes, document=synthetic_doc, case_id=case_id)
                )
                for idx, row_record in enumerate(typed_rows):
                    actual_row_num = non_empty_rows[idx][0]
                    locator = f"{sheet_name}!row:{actual_row_num}"
                    evidence_id = f"{document.document_id}:{sheet_name}:row:{actual_row_num}"
                    orig = json.loads(row_record.original_payload_json)
                    norm = json.loads(row_record.normalized_payload_json)
                    canonical_content = json.dumps(
                        {"normalized": norm, "original": orig},
                        ensure_ascii=False,
                        sort_keys=True,
                        separators=(",", ":"),
                    )
                    content_sha256 = hashlib.sha256(canonical_content.encode("utf-8")).hexdigest()
                    records.append(
                        EvidenceRecord(
                            evidence_id=evidence_id,
                            case_id=case_id,
                            document_id=document.document_id,
                            record_type=row_record.record_type,
                            original_payload_json=orig,
                            normalized_payload_json=norm,
                            provenance_json={
                                "source_label": document.filename,
                                "locator": locator,
                                "source_document_sha256": document.sha256,
                                "evidence_content_sha256": content_sha256,
                            },
                            created_at=document.imported_at,
                        )
                    )
                continue

            for row_num, values in non_empty_rows:
                row_dict = dict(zip(headers, values, strict=True))
                locator = f"{sheet_name}!row:{row_num}"
                evidence_id = f"{document.document_id}:{sheet_name}:row:{row_num}"
                canonical_content = json.dumps(
                    {"normalized": row_dict, "original": row_dict},
                    ensure_ascii=False,
                    sort_keys=True,
                    separators=(",", ":"),
                )
                content_sha256 = hashlib.sha256(canonical_content.encode("utf-8")).hexdigest()
                records.append(
                    EvidenceRecord(
                        evidence_id=evidence_id,
                        case_id=case_id,
                        document_id=document.document_id,
                        record_type="spreadsheet_row",
                        original_payload_json=row_dict,
                        normalized_payload_json=row_dict,
                        provenance_json={
                            "source_label": document.filename,
                            "locator": locator,
                            "source_document_sha256": document.sha256,
                            "evidence_content_sha256": content_sha256,
                        },
                        created_at=document.imported_at,
                    )
                )
    finally:
        workbook.close()

    if not records:
        raise DataValidationError("XLSX workbook contains no non-empty data rows.")
    return records
