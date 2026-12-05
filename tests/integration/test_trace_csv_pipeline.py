"""CSV-to-SQLite-to-trace vertical-slice integration test."""

from __future__ import annotations

import hashlib
from pathlib import Path

from pharmashield.config import StorageConfig
from pharmashield.domain import CaseRecord, CaseStatus, SourceDocumentRecord, TraceNode, utc_now_iso
from pharmashield.ingestion.trace_csv import parse_relationship_csv
from pharmashield.services import TraceService
from pharmashield.storage import initialize_database


def test_relationship_csv_can_be_ingested_persisted_and_traced(tmp_path: Path) -> None:
    content = (
        "relationship_id,relationship_type,batch_id,from_node_type,from_node_id,"
        "to_node_type,to_node_id,status,quantity_text,unit\n"
        "rel-r,RECEIPT,LOT-VERTICAL-01,SUPPLIER,SUP-VERTICAL,FACILITY,WH-VERTICAL,"
        "CONFIRMED,20,boxes\n"
        "rel-t,TRANSFER,LOT-VERTICAL-01,FACILITY,WH-VERTICAL,FACILITY,PH-VERTICAL,"
        "CONFIRMED,12,boxes\n"
    ).encode("utf-8")

    context = initialize_database(StorageConfig(db_path=tmp_path / "csv-trace.db"))
    now = utc_now_iso()
    case = context.cases.create(
        CaseRecord(
            case_id="case-csv-vertical",
            title="Synthetic CSV trace vertical slice",
            status=CaseStatus.INVESTIGATING,
            created_at=now,
            updated_at=now,
        )
    )
    document = context.source_documents.create(
        SourceDocumentRecord(
            document_id="doc-csv-vertical",
            case_id=case.case_id,
            source_type="synthetic_csv",
            source_uri="data/scenarios/trace-vertical.csv",
            filename="trace-vertical.csv",
            sha256=hashlib.sha256(content).hexdigest(),
            media_type="text/csv",
            imported_at=now,
        )
    )

    evidence_records = parse_relationship_csv(
        content,
        document=document,
        case_id=case.case_id,
    )
    for record in evidence_records:
        context.evidence_records.create(record)

    service = TraceService(context)
    result = service.trace_batch(
        case_id=case.case_id,
        batch_id="LOT-VERTICAL-01",
        source_node=TraceNode(node_type="SUPPLIER", node_id="SUP-VERTICAL"),
        target_node=TraceNode(node_type="FACILITY", node_id="PH-VERTICAL"),
    )

    assert result.status == "CONFIRMED"
    assert len(result.confirmed_paths) == 1
    assert [node.node_id for node in result.confirmed_paths[0].nodes] == [
        "SUP-VERTICAL",
        "WH-VERTICAL",
        "PH-VERTICAL",
    ]
    assert len(result.confirmed_paths[0].evidence_refs) == 2
