"""Integration tests for tracing directly from persisted SQLite evidence."""

from __future__ import annotations

from pathlib import Path

from pharmashield.config import StorageConfig
from pharmashield.domain import (
    CaseRecord,
    CaseStatus,
    EvidenceRecord,
    SourceDocumentRecord,
    TraceNode,
    sha256_text,
    utc_now_iso,
)
from pharmashield.services import TraceService
from pharmashield.storage import initialize_database


def _persisted_edge(
    *,
    evidence_id: str,
    relationship_id: str,
    relationship_type: str,
    record_type: str,
    from_node_type: str,
    from_node_id: str,
    to_node_id: str,
    locator: str,
    document: SourceDocumentRecord,
    created_at: str,
) -> EvidenceRecord:
    return EvidenceRecord(
        evidence_id=evidence_id,
        case_id=document.case_id,
        document_id=document.document_id,
        record_type=record_type,
        original_payload_json={"source_event": relationship_id},
        normalized_payload_json={
            "relationship_id": relationship_id,
            "relationship_type": relationship_type,
            "batch_id": "LOT-SQLITE-01",
            "from_node_type": from_node_type,
            "from_node_id": from_node_id,
            "to_node_type": "FACILITY",
            "to_node_id": to_node_id,
            "status": "CONFIRMED",
            "quantity_text": "10",
            "unit": "boxes",
        },
        provenance_json={
            "source_label": document.filename,
            "locator": locator,
        },
        created_at=created_at,
    )


def test_trace_service_reads_persisted_case_records_and_returns_provenance(
    tmp_path: Path,
) -> None:
    context = initialize_database(StorageConfig(db_path=tmp_path / "trace-service.db"))
    now = utc_now_iso()
    case = context.cases.create(
        CaseRecord(
            case_id="case-trace-service",
            title="Synthetic trace-service integration",
            status=CaseStatus.INVESTIGATING,
            created_at=now,
            updated_at=now,
        )
    )
    document = context.source_documents.create(
        SourceDocumentRecord(
            document_id="doc-trace-service",
            case_id=case.case_id,
            source_type="synthetic_csv",
            source_uri="data/scenarios/trace-service.csv",
            filename="trace-service.csv",
            sha256=sha256_text("synthetic-persisted-trace-source"),
            media_type="text/csv",
            imported_at=now,
        )
    )
    receipt = _persisted_edge(
        evidence_id="ev-persisted-receipt",
        relationship_id="rel-persisted-receipt",
        relationship_type="RECEIPT",
        record_type="receipt",
        from_node_type="SUPPLIER",
        from_node_id="SUP-SQLITE",
        to_node_id="WH-SQLITE",
        locator="Receipts!row:2",
        document=document,
        created_at=now,
    )
    transfer = _persisted_edge(
        evidence_id="ev-persisted-transfer",
        relationship_id="rel-persisted-transfer",
        relationship_type="TRANSFER",
        record_type="transfer",
        from_node_type="FACILITY",
        from_node_id="WH-SQLITE",
        to_node_id="PH-SQLITE",
        locator="Transfers!row:4",
        document=document,
        created_at=now,
    )
    context.evidence_records.create(receipt)
    context.evidence_records.create(transfer)

    service = TraceService(context)
    graph = service.build_graph(case_id=case.case_id)
    result = service.trace_batch(
        case_id=case.case_id,
        batch_id="LOT-SQLITE-01",
        source_node=TraceNode(node_type="SUPPLIER", node_id="SUP-SQLITE"),
        target_node=TraceNode(node_type="FACILITY", node_id="PH-SQLITE"),
    )

    assert graph.case_id == case.case_id
    assert len(graph.edges) == 2
    assert result.case_id == case.case_id
    assert result.status == "CONFIRMED"
    assert len(result.confirmed_paths) == 1
    assert {ref.evidence_id for ref in result.confirmed_paths[0].evidence_refs} == {
        "ev-persisted-receipt",
        "ev-persisted-transfer",
    }
    assert all(
        ref.content_sha256 == document.sha256
        for ref in result.confirmed_paths[0].evidence_refs
    )


def test_trace_service_is_case_isolated(tmp_path: Path) -> None:
    context = initialize_database(StorageConfig(db_path=tmp_path / "trace-isolation.db"))
    now = utc_now_iso()
    cases = [
        context.cases.create(
            CaseRecord(
                case_id=case_id,
                title=f"Synthetic {case_id}",
                status=CaseStatus.INVESTIGATING,
                created_at=now,
                updated_at=now,
            )
        )
        for case_id in ("case-trace-a", "case-trace-b")
    ]
    documents = [
        context.source_documents.create(
            SourceDocumentRecord(
                document_id=f"doc-{case.case_id}",
                case_id=case.case_id,
                source_type="synthetic_csv",
                source_uri=f"data/scenarios/{case.case_id}.csv",
                filename=f"{case.case_id}.csv",
                sha256=sha256_text(case.case_id),
                media_type="text/csv",
                imported_at=now,
            )
        )
        for case in cases
    ]
    for case, document in zip(cases, documents, strict=True):
        record = _persisted_edge(
            evidence_id=f"ev-{case.case_id}",
            relationship_id=f"rel-{case.case_id}",
            relationship_type="TRANSFER",
            record_type="transfer",
            from_node_type="FACILITY",
            from_node_id="WH-SHARED",
            to_node_id="PH-SHARED",
            locator="Transfers!row:1",
            document=document,
            created_at=now,
        )
        context.evidence_records.create(record)

    service = TraceService(context)
    graph_a = service.build_graph(case_id="case-trace-a")
    graph_b = service.build_graph(case_id="case-trace-b")

    assert {edge.relationship_id for edge in graph_a.edges} == {"rel-case-trace-a"}
    assert {edge.relationship_id for edge in graph_b.edges} == {"rel-case-trace-b"}
    assert graph_a.case_id != graph_b.case_id
