"""Exact, case-scoped matching between recall lot candidates and local evidence.

An exact batch-ID hit is an investigation lead, not proof that the local item is the
recalled product. Every result therefore remains POTENTIAL and preserves source references.
"""

from __future__ import annotations

import hmac
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from pharmashield.domain.inventory import (
    InventoryExtractionIssue,
    InventoryReconciliationAssessment,
    ReconciledInventoryBalance,
)
from pharmashield.domain.models import EvidenceReference
from pharmashield.domain.recall import RecallIntelligenceAssessment
from pharmashield.domain.trace import (
    TraceConflict,
    TraceEdge,
    TraceExtractionIssue,
    TraceGraph,
    TraceUnresolvedRelationship,
)
from pharmashield.domain.utils import sha256_canonical_json, validate_sha256_hex
from pharmashield.exceptions import DataValidationError

RECALL_SUPPLY_CHAIN_MATCHING_VERSION = "pharmashield-recall-supply-chain-matching/1.0"

MatchDisposition = Literal["EXACT_BATCH_ID_PRESENT", "NO_EXACT_BATCH_ID_EVIDENCE"]


def _required_text(value: str, info: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        raise DataValidationError(f"{info.field_name} must be a non-empty string.")
    return value.strip()


class RecallCandidateMatch(BaseModel):
    """One recall candidate correlated against exact batch IDs in the same case."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    candidate_id: str
    recall_product_evidence_id: str
    event_id: str
    recall_number: str | None = None
    product_description: str
    lot_value: str
    source_excerpt: str
    source_evidence_ref: EvidenceReference
    match_disposition: MatchDisposition
    evidence_status: Literal["POTENTIAL"] = "POTENTIAL"
    matched_trace_edges: list[TraceEdge] = Field(default_factory=list)
    matched_trace_conflicts: list[TraceConflict] = Field(default_factory=list)
    matched_unresolved_relationships: list[TraceUnresolvedRelationship] = Field(
        default_factory=list
    )
    matched_trace_extraction_issues: list[TraceExtractionIssue] = Field(default_factory=list)
    matched_inventory_balances: list[ReconciledInventoryBalance] = Field(default_factory=list)
    matched_inventory_extraction_issues: list[InventoryExtractionIssue] = Field(
        default_factory=list
    )
    rationale: str

    @field_validator(
        "candidate_id",
        "recall_product_evidence_id",
        "event_id",
        "product_description",
        "lot_value",
        "source_excerpt",
        "rationale",
    )
    @classmethod
    def _validate_required_text(cls, value: str, info: Any) -> str:
        return _required_text(value, info)

    @field_validator("recall_number")
    @classmethod
    def _validate_optional_recall_number(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return value.strip() or None

    @model_validator(mode="after")
    def _validate_exact_match_boundary(self) -> RecallCandidateMatch:
        if self.source_evidence_ref.evidence_id != self.recall_product_evidence_id:
            raise DataValidationError(
                "Recall candidate source reference must identify its recall_product evidence."
            )

        exact_evidence_found = bool(
            self.matched_trace_edges
            or self.matched_trace_conflicts
            or self.matched_unresolved_relationships
            or self.matched_trace_extraction_issues
            or self.matched_inventory_balances
            or self.matched_inventory_extraction_issues
        )
        if (self.match_disposition == "EXACT_BATCH_ID_PRESENT") != exact_evidence_found:
            raise DataValidationError(
                "Match disposition must agree with the presence of exact batch-ID evidence."
            )

        if any(edge.batch_id != self.lot_value for edge in self.matched_trace_edges):
            raise DataValidationError("Trace edges must use the exact recall lot value.")
        if any(
            self.lot_value not in conflict.batch_ids
            for conflict in self.matched_trace_conflicts
        ):
            raise DataValidationError("Trace conflicts must include the exact recall lot value.")
        if any(
            item.batch_id != self.lot_value
            for item in self.matched_unresolved_relationships
        ):
            raise DataValidationError(
                "Unresolved trace relationships must use the exact recall lot value."
            )
        if any(
            item.batch_id != self.lot_value
            for item in self.matched_trace_extraction_issues
        ):
            raise DataValidationError(
                "Trace extraction issues must use the exact recall lot value."
            )
        if any(
            item.batch_id != self.lot_value
            for item in self.matched_inventory_balances
        ):
            raise DataValidationError(
                "Inventory balances must use the exact recall lot value."
            )
        if any(
            item.batch_id != self.lot_value
            for item in self.matched_inventory_extraction_issues
        ):
            raise DataValidationError(
                "Inventory extraction issues must use the exact recall lot value."
            )
        return self


class RecallSupplyChainAssessment(BaseModel):
    """Deterministic candidate-to-local-evidence report for one case snapshot."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    case_id: str
    matching_version: str = RECALL_SUPPLY_CHAIN_MATCHING_VERSION
    evidence_snapshot_sha256: str
    recall_source_document_sha256: dict[str, str]
    candidate_matches: list[RecallCandidateMatch] = Field(default_factory=list)
    assessment_sha256: str

    @field_validator("case_id", "matching_version")
    @classmethod
    def _validate_identity_text(cls, value: str, info: Any) -> str:
        return _required_text(value, info)

    @field_validator("evidence_snapshot_sha256", "assessment_sha256")
    @classmethod
    def _validate_hash(cls, value: str, info: Any) -> str:
        return validate_sha256_hex(value, field_name=info.field_name)

    @field_validator("recall_source_document_sha256")
    @classmethod
    def _validate_source_hashes(cls, value: dict[str, str]) -> dict[str, str]:
        return {
            document_id: validate_sha256_hex(
                digest,
                field_name=f"recall_source_document_sha256[{document_id}]",
            )
            for document_id, digest in value.items()
        }

    @model_validator(mode="after")
    def _verify_assessment_digest(self) -> RecallSupplyChainAssessment:
        expected = sha256_canonical_json(
            {
                "case_id": self.case_id,
                "matching_version": self.matching_version,
                "evidence_snapshot_sha256": self.evidence_snapshot_sha256,
                "recall_source_document_sha256": self.recall_source_document_sha256,
                "candidate_matches": [
                    item.model_dump(mode="json") for item in self.candidate_matches
                ],
            }
        )
        if not hmac.compare_digest(expected, self.assessment_sha256):
            raise DataValidationError(
                "Recall supply-chain assessment SHA-256 does not match its content."
            )
        return self

    @property
    def candidate_count(self) -> int:
        return len(self.candidate_matches)

    @property
    def exact_batch_id_candidate_count(self) -> int:
        return sum(
            item.match_disposition == "EXACT_BATCH_ID_PRESENT"
            for item in self.candidate_matches
        )


def investigate_recall_candidates(
    recall_assessment: RecallIntelligenceAssessment,
    inventory_assessment: InventoryReconciliationAssessment,
    trace_graph: TraceGraph,
) -> RecallSupplyChainAssessment:
    """Match literal recall lot candidates to same-case local records by exact string only.

    No case folding, punctuation stripping, substring search, fuzzy matching, range expansion,
    or promotion to CONFIRMED is permitted. A no-hit result is not proof that stock is absent;
    it only describes the current evidence snapshot.
    """
    case_id = recall_assessment.case_id
    if inventory_assessment.case_id != case_id or trace_graph.case_id != case_id:
        raise DataValidationError(
            "Recall, inventory, and trace evidence must belong to the same case."
        )

    matches: list[RecallCandidateMatch] = []
    for product in recall_assessment.products:
        for candidate in product.candidate_lots:
            lot_value = candidate.lot_value
            trace_edges = sorted(
                (edge for edge in trace_graph.edges if edge.batch_id == lot_value),
                key=lambda item: (
                    item.relationship_id,
                    item.from_node.node_type,
                    item.from_node.node_id,
                    item.to_node.node_type,
                    item.to_node.node_id,
                ),
            )
            trace_conflicts = sorted(
                (item for item in trace_graph.conflicts if lot_value in item.batch_ids),
                key=lambda item: item.relationship_id,
            )
            unresolved = sorted(
                (
                    item
                    for item in trace_graph.unresolved_relationships
                    if item.batch_id == lot_value
                ),
                key=lambda item: item.relationship_id,
            )
            trace_issues = sorted(
                (
                    item
                    for item in trace_graph.extraction_issues
                    if item.batch_id == lot_value
                ),
                key=lambda item: item.evidence_id,
            )
            balances = sorted(
                (
                    item
                    for item in inventory_assessment.balances
                    if item.batch_id == lot_value
                ),
                key=lambda item: (item.facility_id, item.observed_at),
            )
            inventory_issues = sorted(
                (
                    item
                    for item in inventory_assessment.extraction_issues
                    if item.batch_id == lot_value
                ),
                key=lambda item: item.evidence_id,
            )

            has_exact_evidence = bool(
                trace_edges
                or trace_conflicts
                or unresolved
                or trace_issues
                or balances
                or inventory_issues
            )
            disposition: MatchDisposition = (
                "EXACT_BATCH_ID_PRESENT"
                if has_exact_evidence
                else "NO_EXACT_BATCH_ID_EVIDENCE"
            )
            rationale = (
                "An exact batch_id string appears in same-case trace or inventory evidence. "
                "This does not establish that the local product is the recalled product; "
                "the finding remains POTENTIAL pending product-identity review."
                if has_exact_evidence
                else "No exact batch_id string appears in the current same-case trace or "
                "inventory evidence. This is not proof of absence because source coverage "
                "may be incomplete; the finding remains POTENTIAL."
            )
            matches.append(
                RecallCandidateMatch(
                    candidate_id=candidate.candidate_id,
                    recall_product_evidence_id=product.evidence_id,
                    event_id=product.event_id,
                    recall_number=product.recall_number,
                    product_description=product.product_description,
                    lot_value=lot_value,
                    source_excerpt=candidate.source_excerpt,
                    source_evidence_ref=candidate.evidence_ref,
                    match_disposition=disposition,
                    matched_trace_edges=trace_edges,
                    matched_trace_conflicts=trace_conflicts,
                    matched_unresolved_relationships=unresolved,
                    matched_trace_extraction_issues=trace_issues,
                    matched_inventory_balances=balances,
                    matched_inventory_extraction_issues=inventory_issues,
                    rationale=rationale,
                )
            )

    payload = {
        "case_id": case_id,
        "matching_version": RECALL_SUPPLY_CHAIN_MATCHING_VERSION,
        "evidence_snapshot_sha256": inventory_assessment.input_snapshot_sha256,
        "recall_source_document_sha256": dict(
            sorted(recall_assessment.source_document_sha256.items())
        ),
        "candidate_matches": [item.model_dump(mode="json") for item in matches],
    }
    return RecallSupplyChainAssessment(
        **payload,
        assessment_sha256=sha256_canonical_json(payload),
    )
