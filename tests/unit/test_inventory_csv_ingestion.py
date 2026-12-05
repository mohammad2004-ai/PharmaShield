"""Strict tests for source-backed point-in-time inventory CSV ingestion."""

from __future__ import annotations

import hashlib

import pytest

from pharmashield.domain.models import SourceDocumentRecord
from pharmashield.domain.utils import utc_now_iso
from pharmashield.exceptions import DataValidationError
from pharmashield.ingestion.inventory_csv import parse_inventory_balance_csv


HEADER = (
    b"balance_id,batch_id,facility_id,observed_at,status,quantity_text,unit\n"
)


def _document(content: bytes, *, case_id: str = "case-inventory-csv") -> SourceDocumentRecord:
    return SourceDocumentRecord(
        document_id="doc-inventory-csv",
        case_id=case_id,
        source_type="synthetic_csv",
        source_uri="data/scenarios/inventory.csv",
        filename="inventory.csv",
        sha256=hashlib.sha256(content).hexdigest(),
        media_type="text/csv",
        imported_at=utc_now_iso(),
    )


def test_parse_inventory_csv_preserves_provenance_and_normalizes_timestamp() -> None:
    content = HEADER + (
        b"balance-1,LOT-1,FAC-1,2026-12-01T10:00:00+00:00,CONFIRMED,12,boxes\n"
    )
    document = _document(content)

    records = parse_inventory_balance_csv(
        content,
        document=document,
        case_id=document.case_id,
    )

    assert len(records) == 1
    record = records[0]
    assert record.record_type == "inventory_balance"
    assert record.normalized_payload_json == (
        '{"balance_id":"balance-1","batch_id":"LOT-1","facility_id":"FAC-1",'
        '"observed_at":"2026-12-01T10:00:00.000000Z","quantity_text":"12","status":"CONFIRMED",'
        '"unit":"boxes"}'
    )
    assert record.provenance_json == '{"locator":"row:2","source_label":"inventory.csv"}'


def test_parse_inventory_csv_allows_unknown_quantity_only_as_null_pair() -> None:
    content = HEADER + b"balance-1,LOT-1,FAC-1,2026-12-01T10:00:00Z,UNRESOLVED,,\n"
    document = _document(content)

    records = parse_inventory_balance_csv(
        content,
        document=document,
        case_id=document.case_id,
    )

    assert records[0].normalized_payload_json.endswith(
        '"quantity_text":null,"status":"UNRESOLVED","unit":null}'
    )


def test_parse_inventory_csv_rejects_partial_quantity_unit_pair() -> None:
    content = HEADER + b"balance-1,LOT-1,FAC-1,2026-12-01T10:00:00Z,CONFIRMED,12,\n"
    document = _document(content)

    with pytest.raises(DataValidationError, match="Quantity"):
        parse_inventory_balance_csv(content, document=document, case_id=document.case_id)


def test_parse_inventory_csv_rejects_content_hash_mismatch() -> None:
    content = HEADER + b"balance-1,LOT-1,FAC-1,2026-12-01T10:00:00Z,CONFIRMED,12,boxes\n"
    document = _document(content)
    tampered = content.replace(b"12,boxes", b"13,boxes")

    with pytest.raises(DataValidationError, match="SHA-256"):
        parse_inventory_balance_csv(tampered, document=document, case_id=document.case_id)


def test_parse_inventory_csv_rejects_cross_case_document() -> None:
    content = HEADER + b"balance-1,LOT-1,FAC-1,2026-12-01T10:00:00Z,CONFIRMED,12,boxes\n"
    document = _document(content)

    with pytest.raises(DataValidationError, match="case_id"):
        parse_inventory_balance_csv(content, document=document, case_id="another-case")


@pytest.mark.parametrize(
    "content",
    [
        b"balance_id,batch_id,batch_id,facility_id,observed_at,status,quantity_text,unit\n",
        HEADER.replace(b"unit", b"unknown_unit")
        + b"balance-1,LOT-1,FAC-1,2026-12-01T10:00:00Z,CONFIRMED,12,boxes\n",
        b"balance_id,batch_id,facility_id,observed_at,status,quantity_text\n",
    ],
)
def test_parse_inventory_csv_rejects_duplicate_missing_or_unknown_headers(
    content: bytes,
) -> None:
    document = _document(content)

    with pytest.raises(DataValidationError):
        parse_inventory_balance_csv(content, document=document, case_id=document.case_id)


def test_parse_inventory_csv_rejects_duplicate_balance_ids() -> None:
    content = HEADER + (
        b"balance-1,LOT-1,FAC-1,2026-12-01T10:00:00Z,CONFIRMED,12,boxes\n"
        b"balance-1,LOT-1,FAC-1,2026-12-02T10:00:00Z,CONFIRMED,10,boxes\n"
    )
    document = _document(content)

    with pytest.raises(DataValidationError, match="duplicate balance_id"):
        parse_inventory_balance_csv(content, document=document, case_id=document.case_id)


def test_parse_inventory_csv_rejects_invalid_timestamp_and_status() -> None:
    content = HEADER + b"balance-1,LOT-1,FAC-1,not-a-time,CONFIRMED,12,boxes\n"
    document = _document(content)

    with pytest.raises(DataValidationError, match="timestamp"):
        parse_inventory_balance_csv(content, document=document, case_id=document.case_id)

    invalid_status = HEADER + b"balance-1,LOT-1,FAC-1,2026-12-01T10:00:00Z,UNKNOWN,12,boxes\n"
    document = _document(invalid_status)
    with pytest.raises(DataValidationError, match="status"):
        parse_inventory_balance_csv(
            invalid_status,
            document=document,
            case_id=document.case_id,
        )


def test_parse_inventory_csv_enforces_byte_limit() -> None:
    content = HEADER + b"balance-1,LOT-1,FAC-1,2026-12-01T10:00:00Z,CONFIRMED,12,boxes\n"
    document = _document(content)

    with pytest.raises(DataValidationError, match="byte limit"):
        parse_inventory_balance_csv(
            content,
            document=document,
            case_id=document.case_id,
            max_bytes=len(content) - 1,
        )



def test_inventory_assessment_rejects_invalid_fingerprints() -> None:
    from pharmashield.domain.inventory import InventoryReconciliationAssessment

    with pytest.raises(DataValidationError, match="SHA-256"):
        InventoryReconciliationAssessment(
            case_id="case-inventory",
            input_snapshot_sha256="not-a-sha256",
            assessment_sha256="0" * 64,
        )
