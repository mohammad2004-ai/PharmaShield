"""SQLite-backed inventory reconciliation tests with source-linked trace evidence."""

from __future__ import annotations

import hashlib
from pathlib import Path

from pharmashield.config import StorageConfig
from pharmashield.domain import CaseRecord, CaseStatus, SourceDocumentRecord, utc_now_iso
from pharmashield.ingestion.inventory_csv import parse_inventory_balance_csv
from pharmashield.ingestion.trace_csv import parse_relationship_csv
from pharmashield.services import InventoryReconciliationService
from pharmashield.storage import initialize_database

TRACE_HEADER = (
    b"relationship_id,relationship_type,batch_id,from_node_type,from_node_id,"
    b"to_node_type,to_node_id,status,quantity_text,unit\n"
)
INVENTORY_HEADER = (
    b"balance_id,batch_id,facility_id,observed_at,status,quantity_text,unit\n"
)


def _assess_case(
    tmp_path: Path,
    *,
    trace_status: str = "CONFIRMED",
    inventory_rows: bytes | None = None,
    inventory_facility: str = "FAC-1",
):
    trace_content = TRACE_HEADER + (
        "receipt-1,RECEIPT,LOT-1,SUPPLIER,SUP-1,FACILITY,FAC-1,"
        f"{trace_status},500,boxes\n"
    ).encode()
    if inventory_rows is None:
        inventory_rows = (
            b"balance-old,LOT-1,"
            + inventory_facility.encode("utf-8")
            + b",2026-12-01T10:00:00Z,CONFIRMED,20,boxes\n"
            + b"balance-new,LOT-1,"
            + inventory_facility.encode("utf-8")
            + b",2026-12-04T10:00:00Z,CONFIRMED,12,boxes\n"
        )
    inventory_content = INVENTORY_HEADER + inventory_rows

    storage = initialize_database(
        StorageConfig(db_path=tmp_path / "inventory-reconciliation.db")
    )
    now = utc_now_iso()
    case = storage.cases.create(
        CaseRecord(
            case_id="case-inventory-reconciliation",
            title="Synthetic inventory reconciliation",
            status=CaseStatus.INVESTIGATING,
            created_at=now,
            updated_at=now,
        )
    )
    trace_document = storage.source_documents.create(
        SourceDocumentRecord(
            document_id="doc-trace",
            case_id=case.case_id,
            source_type="synthetic_csv",
            source_uri="data/scenarios/trace.csv",
            filename="trace.csv",
            sha256=hashlib.sha256(trace_content).hexdigest(),
            media_type="text/csv",
            imported_at=now,
        )
    )
    inventory_document = storage.source_documents.create(
        SourceDocumentRecord(
            document_id="doc-inventory",
            case_id=case.case_id,
            source_type="synthetic_csv",
            source_uri="data/scenarios/inventory.csv",
            filename="inventory.csv",
            sha256=hashlib.sha256(inventory_content).hexdigest(),
            media_type="text/csv",
            imported_at=now,
        )
    )
    trace_records = parse_relationship_csv(
        trace_content,
        document=trace_document,
        case_id=case.case_id,
    )
    inventory_records = parse_inventory_balance_csv(
        inventory_content,
        document=inventory_document,
        case_id=case.case_id,
    )
    for record in [*trace_records, *inventory_records]:
        storage.evidence_records.create(record)

    assessment = InventoryReconciliationService(storage).assess_case(case_id=case.case_id)
    return storage, case, assessment


def test_inventory_reconciliation_uses_latest_balance_not_receipt_quantity(
    tmp_path: Path,
) -> None:
    _, _, assessment = _assess_case(tmp_path)

    assert len(assessment.balances) == 1
    balance = assessment.balances[0]
    assert balance.status == "CONFIRMED"
    assert balance.trace_status == "CONFIRMED"
    assert balance.quantity_text == "12"
    assert balance.unit == "boxes"
    assert len(balance.inventory_evidence_refs) == 1
    assert len(balance.trace_evidence_refs) == 1

    assert assessment.impact_assessment is not None
    line = assessment.impact_assessment.lines[0]
    assert line.confirmed_quantity_text == "12"
    assert line.potential_quantity_text is None
    assert line.unknown_quantity is False


def test_equally_recent_conflicting_inventory_snapshots_remain_unknown(
    tmp_path: Path,
) -> None:
    rows = (
        b"balance-a,LOT-1,FAC-1,2026-12-04T10:00:00Z,CONFIRMED,12,boxes\n"
        b"balance-b,LOT-1,FAC-1,2026-12-04T10:00:00Z,CONFIRMED,10,boxes\n"
    )
    _, _, assessment = _assess_case(tmp_path, inventory_rows=rows)

    balance = assessment.balances[0]
    assert balance.status == "CONFLICTING"
    assert balance.quantity_text is None
    assert balance.unit is None
    assert assessment.impact_assessment is not None
    line = assessment.impact_assessment.lines[0]
    assert line.confirmed_quantity_text is None
    assert line.unknown_quantity is True
    assert line.unknown_contribution_count == 1


def test_potential_trace_produces_potential_not_confirmed_impact(
    tmp_path: Path,
) -> None:
    _, _, assessment = _assess_case(tmp_path, trace_status="POTENTIAL")

    balance = assessment.balances[0]
    assert balance.trace_status == "POTENTIAL"
    assert balance.status == "POTENTIAL"
    assert assessment.impact_assessment is not None
    line = assessment.impact_assessment.lines[0]
    assert line.confirmed_quantity_text is None
    assert line.potential_quantity_text == "12"


def test_inventory_without_a_supplier_to_facility_path_is_unresolved(
    tmp_path: Path,
) -> None:
    _, _, assessment = _assess_case(tmp_path, inventory_facility="FAC-UNTRACED")

    balance = assessment.balances[0]
    assert balance.trace_status == "UNRESOLVED"
    assert balance.status == "UNRESOLVED"
    assert balance.quantity_text == "12"
    assert assessment.impact_assessment is not None
    line = assessment.impact_assessment.lines[0]
    assert line.confirmed_quantity_text is None
    assert line.unknown_quantity is True
