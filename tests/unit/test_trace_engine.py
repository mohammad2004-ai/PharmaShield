"""Tests for explicit source-backed batch tracing and certainty isolation."""

from __future__ import annotations

import pytest

from pharmashield.domain import EvidenceRecord, SourceDocumentRecord, sha256_text
from pharmashield.domain.trace import TraceNode, build_trace_graph, trace_batch
from pharmashield.domain.utils import utc_now_iso
from pharmashield.exceptions import DataValidationError

NOW = utc_now_iso()


def _document() -> SourceDocumentRecord:
    return SourceDocumentRecord(
        document_id="doc-trace",
        case_id="case-trace",
        source_type="synthetic_csv",
        source_uri="data/scenarios/trace.csv",
        filename="trace.csv",
        sha256=sha256_text("synthetic-trace-source"),
        media_type="text/csv",
        imported_at=NOW,
    )


def _evidence(
    evidence_id: str,
    *,
    relationship_id: str,
    relationship_type: str,
    record_type: str,
    batch_id: str = "LOT-TRACE-01",
    from_node_type: str = "FACILITY",
    from_node_id: str = "WH-1",
    to_node_type: str = "FACILITY",
    to_node_id: str = "PH-1",
    status: str = "CONFIRMED",
    quantity_text: str | None = "10",
    unit: str | None = "boxes",
    locator: str | None = None,
    document_id: str | None = "doc-trace",
    case_id: str = "case-trace",
) -> EvidenceRecord:
    document = _document()
    return EvidenceRecord(
        evidence_id=evidence_id,
        case_id=case_id,
        document_id=document_id,
        record_type=record_type,
        original_payload_json={"raw_relationship": relationship_id},
        normalized_payload_json={
            "relationship_id": relationship_id,
            "relationship_type": relationship_type,
            "batch_id": batch_id,
            "from_node_type": from_node_type,
            "from_node_id": from_node_id,
            "to_node_type": to_node_type,
            "to_node_id": to_node_id,
            "status": status,
            "quantity_text": quantity_text,
            "unit": unit,
        },
        provenance_json={
            "source_label": document.filename,
            "locator": locator or f"row:{evidence_id}",
        },
        created_at=NOW,
    )


def _node(node_type: str, node_id: str) -> TraceNode:
    return TraceNode(node_type=node_type, node_id=node_id)  # type: ignore[arg-type]


def test_confirmed_supplier_warehouse_pharmacy_path_is_source_backed() -> None:
    document = _document()
    records = [
        _evidence(
            "ev-receipt",
            relationship_id="rel-receipt-1",
            relationship_type="RECEIPT",
            record_type="receipt",
            from_node_type="SUPPLIER",
            from_node_id="SUP-1",
            to_node_id="WH-1",
        ),
        _evidence(
            "ev-transfer",
            relationship_id="rel-transfer-1",
            relationship_type="TRANSFER",
            record_type="transfer",
            from_node_id="WH-1",
            to_node_id="PH-1",
            quantity_text="6",
            locator="row:3",
        ),
    ]

    graph = build_trace_graph(records, [document], case_id="case-trace")
    result = trace_batch(
        graph,
        batch_id="LOT-TRACE-01",
        source_node=_node("SUPPLIER", "SUP-1"),
        target_node=_node("FACILITY", "PH-1"),
    )

    assert result.status == "CONFIRMED"
    assert len(result.confirmed_paths) == 1
    assert result.potential_paths == []
    path = result.confirmed_paths[0]
    assert [node.node_id for node in path.nodes] == ["SUP-1", "WH-1", "PH-1"]
    assert [edge.relationship_id for edge in path.edges] == [
        "rel-receipt-1",
        "rel-transfer-1",
    ]
    assert {ref.evidence_id for ref in path.evidence_refs} == {
        "ev-receipt",
        "ev-transfer",
    }


def test_potential_edge_never_becomes_a_confirmed_path() -> None:
    graph = build_trace_graph(
        [
            _evidence(
                "ev-potential",
                relationship_id="rel-potential",
                relationship_type="TRANSFER",
                record_type="transfer",
                status="POTENTIAL",
            )
        ],
        [_document()],
        case_id="case-trace",
    )
    result = trace_batch(
        graph,
        batch_id="LOT-TRACE-01",
        source_node=_node("FACILITY", "WH-1"),
        target_node=_node("FACILITY", "PH-1"),
    )

    assert result.status == "POTENTIAL"
    assert result.confirmed_paths == []
    assert len(result.potential_paths) == 1


def test_conflicting_duplicate_relationship_id_blocks_that_relationship() -> None:
    graph = build_trace_graph(
        [
            _evidence(
                "ev-conflict-a",
                relationship_id="rel-duplicate",
                relationship_type="TRANSFER",
                record_type="transfer",
                quantity_text="10",
                locator="row:1",
            ),
            _evidence(
                "ev-conflict-b",
                relationship_id="rel-duplicate",
                relationship_type="TRANSFER",
                record_type="transfer",
                quantity_text="12",
                locator="row:2",
            ),
        ],
        [_document()],
        case_id="case-trace",
    )
    result = trace_batch(
        graph,
        batch_id="LOT-TRACE-01",
        source_node=_node("FACILITY", "WH-1"),
        target_node=_node("FACILITY", "PH-1"),
    )

    assert result.status == "CONFLICTED"
    assert result.confirmed_paths == []
    assert result.potential_paths == []
    assert len(result.conflicts) == 1
    assert {ref.evidence_id for ref in result.conflicts[0].evidence_refs} == {
        "ev-conflict-a",
        "ev-conflict-b",
    }


def test_missing_or_unresolved_relationship_is_not_traversed() -> None:
    graph = build_trace_graph(
        [
            _evidence(
                "ev-unresolved",
                relationship_id="rel-unresolved",
                relationship_type="TRANSFER",
                record_type="transfer",
                status="UNRESOLVED",
            )
        ],
        [_document()],
        case_id="case-trace",
    )
    result = trace_batch(
        graph,
        batch_id="LOT-TRACE-01",
        source_node=_node("FACILITY", "WH-1"),
        target_node=_node("FACILITY", "PH-1"),
    )

    assert result.status == "UNRESOLVED"
    assert result.confirmed_paths == []
    assert result.potential_paths == []
    assert [item.relationship_id for item in result.unresolved_relationships] == [
        "rel-unresolved"
    ]


def test_wrong_batch_and_unconnected_nodes_do_not_create_a_path() -> None:
    graph = build_trace_graph(
        [
            _evidence(
                "ev-other-batch",
                relationship_id="rel-other-batch",
                relationship_type="TRANSFER",
                record_type="transfer",
                batch_id="LOT-OTHER",
            )
        ],
        [_document()],
        case_id="case-trace",
    )
    result = trace_batch(
        graph,
        batch_id="LOT-TRACE-01",
        source_node=_node("FACILITY", "WH-1"),
        target_node=_node("FACILITY", "PH-1"),
    )

    assert result.status == "NOT_FOUND"
    assert result.confirmed_paths == []
    assert result.potential_paths == []


def test_source_documents_from_another_case_are_rejected() -> None:
    record = _evidence(
        "ev-cross-case",
        relationship_id="rel-cross-case",
        relationship_type="TRANSFER",
        record_type="transfer",
    )
    cross_case_doc = _document().model_copy(update={"case_id": "another-case"})
    with pytest.raises(DataValidationError, match="does not belong to requested case"):
        build_trace_graph([record], [cross_case_doc], case_id="case-trace")


def test_evidence_records_from_another_case_are_rejected() -> None:
    record = _evidence(
        "ev-cross-case-row",
        relationship_id="rel-cross-case-row",
        relationship_type="TRANSFER",
        record_type="transfer",
        case_id="another-case",
    )
    with pytest.raises(DataValidationError, match="does not belong to requested case"):
        build_trace_graph([record], [_document()], case_id="case-trace")


def test_accepted_trace_edge_carries_source_document_sha256() -> None:
    document = _document()
    record = _evidence(
        "ev-source-hash",
        relationship_id="rel-source-hash",
        relationship_type="TRANSFER",
        record_type="transfer",
    )
    graph = build_trace_graph([record], [document], case_id="case-trace")
    assert len(graph.edges) == 1
    assert graph.edges[0].evidence_refs[0].content_sha256 == document.sha256


def test_relationship_type_must_match_record_type_and_direction() -> None:
    mismatched = _evidence(
        "ev-type-mismatch",
        relationship_id="rel-type-mismatch",
        relationship_type="RECEIPT",
        record_type="transfer",
        from_node_type="SUPPLIER",
    )
    bad_direction = _evidence(
        "ev-direction",
        relationship_id="rel-direction",
        relationship_type="RECEIPT",
        record_type="receipt",
        from_node_type="FACILITY",
    )
    graph = build_trace_graph([mismatched, bad_direction], [_document()], case_id="case-trace")
    assert graph.edges == []
    assert len(graph.extraction_issues) == 2


def test_duplicate_evidence_id_is_rejected_before_graph_construction() -> None:
    record = _evidence(
        "ev-duplicate",
        relationship_id="rel-duplicate",
        relationship_type="TRANSFER",
        record_type="transfer",
    )
    with pytest.raises(DataValidationError, match="Duplicate evidence ID"):
        build_trace_graph([record, record], [_document()], case_id="case-trace")


def test_cycles_are_not_traversed_and_depth_limit_is_reported() -> None:
    graph = build_trace_graph(
        [
            _evidence(
                "ev-a",
                relationship_id="rel-a",
                relationship_type="TRANSFER",
                record_type="transfer",
                from_node_id="WH-1",
                to_node_id="WH-2",
                locator="row:1",
            ),
            _evidence(
                "ev-cycle",
                relationship_id="rel-cycle",
                relationship_type="TRANSFER",
                record_type="transfer",
                from_node_id="WH-2",
                to_node_id="WH-1",
                locator="row:2",
            ),
            _evidence(
                "ev-b",
                relationship_id="rel-b",
                relationship_type="DISTRIBUTION",
                record_type="distribution",
                from_node_id="WH-2",
                to_node_id="PH-1",
                locator="row:3",
            ),
        ],
        [_document()],
        case_id="case-trace",
    )
    result = trace_batch(
        graph,
        batch_id="LOT-TRACE-01",
        source_node=_node("FACILITY", "WH-1"),
        target_node=_node("FACILITY", "PH-1"),
        max_depth=1,
    )
    assert result.confirmed_paths == []
    assert result.truncated is True


def test_depth_limit_does_not_truncate_when_only_cycle_remains() -> None:
    graph = build_trace_graph(
        [
            _evidence(
                "ev-cycle-a",
                relationship_id="rel-cycle-a",
                relationship_type="TRANSFER",
                record_type="transfer",
                from_node_id="WH-1",
                to_node_id="WH-2",
                locator="row:1",
            ),
            _evidence(
                "ev-cycle-b",
                relationship_id="rel-cycle-b",
                relationship_type="TRANSFER",
                record_type="transfer",
                from_node_id="WH-2",
                to_node_id="WH-1",
                locator="row:2",
            ),
        ],
        [_document()],
        case_id="case-trace",
    )
    result = trace_batch(
        graph,
        batch_id="LOT-TRACE-01",
        source_node=_node("FACILITY", "WH-1"),
        target_node=_node("FACILITY", "PH-1"),
        max_depth=1,
    )
    assert result.truncated is False


def test_invalid_quantity_unit_pair_is_reported_not_traversed() -> None:
    record = _evidence(
        "ev-quantity",
        relationship_id="rel-quantity",
        relationship_type="TRANSFER",
        record_type="transfer",
        quantity_text="4",
        unit=None,
    )
    graph = build_trace_graph([record], [_document()], case_id="case-trace")
    assert graph.edges == []
    assert len(graph.extraction_issues) == 1


def test_path_count_limit_marks_result_as_truncated() -> None:
    graph = build_trace_graph(
        [
            _evidence(
                "ev-path-a",
                relationship_id="rel-path-a",
                relationship_type="TRANSFER",
                record_type="transfer",
                to_node_id="PH-1",
                locator="row:1",
            ),
            _evidence(
                "ev-path-b",
                relationship_id="rel-path-b",
                relationship_type="TRANSFER",
                record_type="transfer",
                to_node_id="PH-1",
                quantity_text="8",
                locator="row:2",
            ),
        ],
        [_document()],
        case_id="case-trace",
    )
    result = trace_batch(
        graph,
        batch_id="LOT-TRACE-01",
        source_node=_node("FACILITY", "WH-1"),
        target_node=_node("FACILITY", "PH-1"),
        max_paths=1,
    )
    assert len(result.confirmed_paths) == 1
    assert result.truncated is True


def test_query_limits_and_same_node_queries_are_rejected() -> None:
    graph = build_trace_graph([], [], case_id="case-trace")
    node = _node("FACILITY", "WH-1")
    with pytest.raises(DataValidationError, match="must be different"):
        trace_batch(graph, batch_id="LOT", source_node=node, target_node=node)
    with pytest.raises(DataValidationError, match="max_depth"):
        trace_batch(
            graph,
            batch_id="LOT",
            source_node=node,
            target_node=_node("FACILITY", "PH-1"),
            max_depth=0,
        )
