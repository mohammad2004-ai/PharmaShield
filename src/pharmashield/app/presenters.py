"""Pure presentation helpers for formatting PharmaShield inspection models cleanly.

Zero SQL, zero repository access, zero quantity arithmetic, and zero certainty
promotion occur in this module. Values are formatted strictly verbatim from the
domain and application service outputs.
"""

from __future__ import annotations

from typing import Any

from pharmashield.domain.enums import EvidenceStatus
from pharmashield.domain.inventory import (
    InventoryReconciliationAssessment,
    ReconciledInventoryBalance,
)
from pharmashield.domain.models import EvidenceReference
from pharmashield.domain.recall import RecallIntelligenceAssessment
from pharmashield.domain.recall_matching import (
    RecallCandidateMatch,
    RecallSupplyChainAssessment,
)
from pharmashield.domain.trace import TraceEdge, TraceGraph
from pharmashield.services.workspace_service import (
    AuditEventRecord,
    CaseListItem,
    CaseWorkspaceSnapshot,
    PlanInspectionView,
)

UNKNOWN_QUANTITY_LABEL = "None (unknown — not zero)"


def format_evidence_ref(reference: EvidenceReference) -> str:
    """Format one typed EvidenceReference without truncating provenance identity."""
    doc_part = reference.document_id or "no-document"
    digest_prefix = reference.content_sha256[:12]
    return (
        f"{reference.evidence_id} | {reference.record_type} | "
        f"{doc_part} | {reference.source_label} @ {reference.locator} "
        f"[sha256:{digest_prefix}...]"
    )


def format_evidence_refs(references: list[EvidenceReference]) -> str:
    """Join one or more typed EvidenceReference objects for tabular display."""
    if not references:
        return "None"
    return "\n".join(format_evidence_ref(ref) for ref in references)


def format_optional_quantity(quantity_text: str | None, unit: str | None) -> str:
    """Display persisted decimal quantity verbatim while keeping None distinct from 0."""
    if quantity_text is None:
        return UNKNOWN_QUANTITY_LABEL
    if unit:
        return f"{quantity_text} {unit}"
    return quantity_text


def build_case_rows(cases: list[CaseListItem]) -> list[dict[str, Any]]:
    """Convert CaseListItem records into flat display rows."""
    return [
        {
            "case_id": item.case.case_id,
            "title": item.case.title,
            "status": str(item.case.status),
            "recall_source_id": item.case.recall_source_id or "None",
            "source_documents": item.source_document_count,
            "evidence_records": item.evidence_record_count,
            "investigations": item.investigation_count,
            "updated_at": item.case.updated_at,
        }
        for item in cases
    ]


def build_recall_product_rows(
    assessment: RecallIntelligenceAssessment,
) -> list[dict[str, Any]]:
    """Build product-level recall inspection rows preserving snapshot disclaimers."""
    return [
        {
            "evidence_id": product.evidence_id,
            "event_id": product.event_id,
            "recall_number": product.recall_number or "N/A",
            "product_description": product.product_description,
            "recalling_firm": product.recalling_firm or "N/A",
            "classification": product.classification or "N/A",
            "reported_status_snapshot": product.reported_status or "N/A",
            "product_quantity_text_descriptive": product.product_quantity_text or "N/A",
            "code_info": product.code_info or "N/A",
            "recall_initiation_date": product.recall_initiation_date or "N/A",
            "report_date": product.report_date or "N/A",
            "termination_date": product.termination_date or "N/A",
            "reason_for_recall": product.reason_for_recall or "N/A",
            "distribution_pattern": product.distribution_pattern or "N/A",
            "candidate_lot_count": len(product.candidate_lots),
            "source_ref": format_evidence_ref(product.source_ref),
        }
        for product in assessment.products
    ]


def build_recall_candidate_lot_rows(
    assessment: RecallIntelligenceAssessment,
) -> list[dict[str, Any]]:
    """Build literal code_info lot candidate rows (always POTENTIAL)."""
    return [
        {
            "candidate_id": candidate.candidate_id,
            "lot_value": candidate.lot_value,
            "status": str(candidate.status),
            "source_field": candidate.source_field,
            "source_excerpt": candidate.source_excerpt,
            "evidence_ref": format_evidence_ref(candidate.evidence_ref),
        }
        for candidate in assessment.candidate_lots
    ]


def split_trace_edges_by_certainty(
    graph: TraceGraph,
) -> tuple[list[TraceEdge], list[TraceEdge]]:
    """Separate CONFIRMED edges from POTENTIAL edges strictly by persisted status."""
    confirmed = [edge for edge in graph.edges if edge.status == EvidenceStatus.CONFIRMED]
    potential = [edge for edge in graph.edges if edge.status == EvidenceStatus.POTENTIAL]
    return confirmed, potential


def build_trace_edge_rows(edges: list[TraceEdge]) -> list[dict[str, Any]]:
    """Format explicit TraceEdge rows without aggregating or promoting certainty."""
    return [
        {
            "relationship_id": edge.relationship_id,
            "relationship_type": edge.relationship_type,
            "batch_id": edge.batch_id,
            "from_node": f"{edge.from_node.node_type}:{edge.from_node.node_id}",
            "to_node": f"{edge.to_node.node_type}:{edge.to_node.node_id}",
            "status": str(edge.status),
            "quantity": format_optional_quantity(edge.quantity_text, edge.unit),
            "evidence_refs": format_evidence_refs(edge.evidence_refs),
        }
        for edge in edges
    ]


def build_reconciled_balance_rows(
    balances: list[ReconciledInventoryBalance],
) -> list[dict[str, Any]]:
    """Format reconciled on-hand balances verbatim from InventoryReconciliationAssessment."""
    return [
        {
            "batch_id": bal.batch_id,
            "facility_id": bal.facility_id,
            "observed_at": bal.observed_at,
            "status": str(bal.status),
            "trace_status": bal.trace_status,
            "quantity_text": (
                bal.quantity_text
                if bal.quantity_text is not None
                else UNKNOWN_QUANTITY_LABEL
            ),
            "unit": bal.unit or "None",
            "reason": bal.reason or "N/A",
            "inventory_evidence_refs": format_evidence_refs(bal.inventory_evidence_refs),
            "trace_evidence_refs": format_evidence_refs(bal.trace_evidence_refs),
        }
        for bal in balances
    ]


def build_impact_line_rows(
    assessment: InventoryReconciliationAssessment,
) -> list[dict[str, Any]]:
    """Return impact lines verbatim from calculate_impact without any UI recalculation."""
    impact = assessment.impact_assessment
    if impact is None:
        return []
    return [
        {
            "batch_id": line.batch_id,
            "facility_id": line.facility_id,
            "unit": line.unit or "None",
            "confirmed_quantity_text": (
                line.confirmed_quantity_text
                if line.confirmed_quantity_text is not None
                else "None"
            ),
            "potential_quantity_text": (
                line.potential_quantity_text
                if line.potential_quantity_text is not None
                else "None"
            ),
            "unknown_quantity": line.unknown_quantity,
            "contribution_count": line.contribution_count,
            "unknown_contribution_count": line.unknown_contribution_count,
            "evidence_refs": format_evidence_refs(line.evidence_refs),
            "unknown_evidence_refs": format_evidence_refs(line.unknown_evidence_refs),
        }
        for line in impact.lines
    ]


def build_recall_matching_rows(
    assessment: RecallSupplyChainAssessment,
) -> list[dict[str, Any]]:
    """Format exact case-sensitive recall matches while keeping all findings POTENTIAL."""
    return [
        {
            "candidate_id": match.candidate_id,
            "lot_value": match.lot_value,
            "match_disposition": match.match_disposition,
            "evidence_status": match.evidence_status,
            "event_id": match.event_id,
            "recall_number": match.recall_number or "N/A",
            "product_description": match.product_description,
            "matched_trace_edges": len(match.matched_trace_edges),
            "matched_inventory_balances": len(match.matched_inventory_balances),
            "matched_conflicts": len(match.matched_trace_conflicts),
            "matched_unresolved": len(match.matched_unresolved_relationships),
            "matched_extraction_issues": (
                len(match.matched_trace_extraction_issues)
                + len(match.matched_inventory_extraction_issues)
            ),
            "source_excerpt": match.source_excerpt,
            "source_evidence_ref": format_evidence_ref(match.source_evidence_ref),
            "rationale": match.rationale,
        }
        for match in assessment.candidate_matches
    ]


def build_candidate_detail_summary(match: RecallCandidateMatch) -> dict[str, Any]:
    """Return structured drilldown tables for one RecallCandidateMatch."""
    return {
        "trace_edges": build_trace_edge_rows(match.matched_trace_edges),
        "inventory_balances": build_reconciled_balance_rows(match.matched_inventory_balances),
        "trace_conflicts": [
            {
                "relationship_id": item.relationship_id,
                "batch_ids": ", ".join(item.batch_ids),
                "reason": item.reason,
                "evidence_refs": format_evidence_refs(item.evidence_refs),
            }
            for item in match.matched_trace_conflicts
        ],
        "unresolved_relationships": [
            {
                "relationship_id": item.relationship_id,
                "batch_id": item.batch_id,
                "status": item.status,
                "evidence_refs": format_evidence_refs(item.evidence_refs),
            }
            for item in match.matched_unresolved_relationships
        ],
        "trace_extraction_issues": [
            item.model_dump(mode="json") for item in match.matched_trace_extraction_issues
        ],
        "inventory_extraction_issues": [
            item.model_dump(mode="json") for item in match.matched_inventory_extraction_issues
        ],
    }


def build_plan_action_rows(plan_view: PlanInspectionView) -> list[dict[str, Any]]:
    """Format actions extracted from plan_json for read-only inspection."""
    rows: list[dict[str, Any]] = []
    for action in plan_view.actions:
        raw_refs = action.get("evidence_refs")
        ref_count = len(raw_refs) if isinstance(raw_refs, list) else 0
        rows.append(
            {
                "action_key": action.get("action_key", "N/A"),
                "action_type": action.get("action_type", "N/A"),
                "target_batch_id": action.get("target_batch_id", "N/A"),
                "target_facility_id": action.get("target_facility_id", "N/A"),
                "quantity_text": action.get("quantity_text")
                if action.get("quantity_text") is not None
                else "None",
                "unit": action.get("unit") or "None",
                "rationale": action.get("rationale") or "N/A",
                "evidence_ref_count": ref_count,
            }
        )
    return rows


def build_audit_event_rows(events: list[AuditEventRecord]) -> list[dict[str, Any]]:
    """Format verified hash-chained audit ledger records for display."""
    return [
        {
            "sequence": event.sequence,
            "event_id": event.event_id,
            "timestamp_utc": event.timestamp_utc,
            "actor_id": event.actor_id,
            "action": event.action,
            "case_id": event.case_id,
            "investigation_id": event.investigation_id,
            "plan_id": event.plan_id,
            "plan_version": event.plan_version,
            "result": event.result,
            "error_code": event.error_code or "None",
            "previous_hash": event.previous_hash,
            "event_hash": event.event_hash,
            "target_refs": event.target_refs,
        }
        for event in events
    ]


def collect_trace_query_options(
    snapshot: CaseWorkspaceSnapshot,
) -> list[tuple[str, str, str, str, str]]:
    """Return unique (batch_id, from_type, from_id, to_type, to_id) pairs present in trace_graph."""
    if snapshot.trace_graph is None:
        return []
    seen: set[tuple[str, str, str, str, str]] = set()
    options: list[tuple[str, str, str, str, str]] = []
    for edge in snapshot.trace_graph.edges:
        key = (
            edge.batch_id,
            edge.from_node.node_type,
            edge.from_node.node_id,
            edge.to_node.node_type,
            edge.to_node.node_id,
        )
        if key not in seen:
            seen.add(key)
            options.append(key)
    return sorted(options)
