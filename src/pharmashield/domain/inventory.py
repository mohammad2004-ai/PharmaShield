"""Deterministic inventory snapshot reconciliation linked to source-backed batch traces."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from pharmashield.domain.enums import EvidenceStatus
from pharmashield.domain.impact import (
    IMPACT_CALCULATOR_VERSION,
    ImpactAssessment,
    ImpactContribution,
    calculate_impact,
)
from pharmashield.domain.models import (
    EvidenceRecord,
    EvidenceReference,
    SourceDocumentRecord,
    compute_evidence_snapshot_sha256,
)
from pharmashield.domain.quantities import to_storage_quantity_pair
from pharmashield.domain.trace import TraceGraph, TraceNode, build_trace_graph, trace_batch
from pharmashield.domain.utils import (
    canonical_json_dumps,
    normalize_utc_iso8601,
    parse_json_object_or_array,
    sha256_canonical_json,
    validate_sha256_hex,
)
from pharmashield.exceptions import DataValidationError

INVENTORY_RECONCILIATION_VERSION = "pharmashield-inventory-reconciliation/1.0"
TraceSupportStatus = Literal["CONFIRMED", "POTENTIAL", "CONFLICTED", "UNRESOLVED"]


def _non_empty(value: object, *, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise DataValidationError(f"{field_name} must be a non-empty string.")
    return value.strip()


def _unique_references(
    references: Iterable[EvidenceReference],
) -> list[EvidenceReference]:
    unique = {
        canonical_json_dumps(reference.model_dump(mode="json")): reference
        for reference in references
    }
    return sorted(
        unique.values(),
        key=lambda item: (item.evidence_id, item.document_id or "", item.locator),
    )


class InventoryObservation(BaseModel):
    """One source-backed point-in-time on-hand inventory observation."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    balance_id: str
    batch_id: str
    facility_id: str
    observed_at: str
    status: EvidenceStatus
    quantity_text: str | None = None
    unit: str | None = None
    evidence_refs: list[EvidenceReference] = Field(min_length=1)

    @field_validator("balance_id", "batch_id", "facility_id")
    @classmethod
    def _validate_identifiers(cls, value: str, info: Any) -> str:
        return _non_empty(value, field_name=info.field_name)

    @field_validator("observed_at", mode="before")
    @classmethod
    def _normalize_observed_at(cls, value: object) -> str:
        return normalize_utc_iso8601(value)  # type: ignore[arg-type]

    @model_validator(mode="before")
    @classmethod
    def _normalize_quantity_pair(cls, data: Any) -> Any:
        if isinstance(data, dict):
            quantity_text, unit = to_storage_quantity_pair(
                data.get("quantity_text"),
                data.get("unit"),
            )
            normalized = dict(data)
            normalized["quantity_text"] = quantity_text
            normalized["unit"] = unit
            return normalized
        return data


class InventoryExtractionIssue(BaseModel):
    """A persisted inventory row that could not be safely interpreted."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    evidence_id: str
    batch_id: str | None = None
    facility_id: str | None = None
    reason: str


class ReconciledInventoryBalance(BaseModel):
    """Latest reconciled on-hand balance for one exact batch/facility pair."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    batch_id: str
    facility_id: str
    observed_at: str
    status: EvidenceStatus
    trace_status: TraceSupportStatus
    quantity_text: str | None = None
    unit: str | None = None
    inventory_evidence_refs: list[EvidenceReference] = Field(min_length=1)
    trace_evidence_refs: list[EvidenceReference] = Field(default_factory=list)
    reason: str | None = None

    @field_validator("batch_id", "facility_id")
    @classmethod
    def _validate_ids(cls, value: str, info: Any) -> str:
        return _non_empty(value, field_name=info.field_name)

    @field_validator("observed_at", mode="before")
    @classmethod
    def _normalize_timestamp(cls, value: object) -> str:
        return normalize_utc_iso8601(value)  # type: ignore[arg-type]

    @model_validator(mode="before")
    @classmethod
    def _normalize_quantity_pair(cls, data: Any) -> Any:
        if isinstance(data, dict):
            quantity_text, unit = to_storage_quantity_pair(
                data.get("quantity_text"),
                data.get("unit"),
            )
            normalized = dict(data)
            normalized["quantity_text"] = quantity_text
            normalized["unit"] = unit
            return normalized
        return data

    @property
    def evidence_refs(self) -> list[EvidenceReference]:
        """Return inventory and trace provenance as one deterministic reference set."""
        return _unique_references([*self.inventory_evidence_refs, *self.trace_evidence_refs])


class InventoryReconciliationAssessment(BaseModel):
    """Reproducible reconciliation and impact result over one persisted case snapshot."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    case_id: str
    reconciliation_version: str = INVENTORY_RECONCILIATION_VERSION
    calculator_version: str = IMPACT_CALCULATOR_VERSION
    input_snapshot_sha256: str
    assessment_sha256: str
    balances: list[ReconciledInventoryBalance] = Field(default_factory=list)
    extraction_issues: list[InventoryExtractionIssue] = Field(default_factory=list)
    impact_assessment: ImpactAssessment | None = None

    @field_validator("case_id")
    @classmethod
    def _validate_case_id(cls, value: str) -> str:
        return _non_empty(value, field_name="case_id")

    @field_validator("input_snapshot_sha256", "assessment_sha256")
    @classmethod
    def _validate_assessment_hashes(cls, value: str, info: Any) -> str:
        return validate_sha256_hex(value, field_name=info.field_name)


class PlanImpactBinding(BaseModel):
    """Hash-only plan binding; verification recomputes every value from live evidence."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    reconciliation_version: str
    reconciliation_sha256: str
    evidence_snapshot_sha256: str
    calculator_version: str
    impact_input_sha256: str
    impact_assessment_sha256: str

    @classmethod
    def from_assessment(
        cls,
        assessment: InventoryReconciliationAssessment,
    ) -> PlanImpactBinding:
        """Create the exact fingerprint binding for a computed inventory assessment."""
        impact = assessment.impact_assessment
        if impact is None:
            raise DataValidationError(
                "Cannot bind a plan to an inventory assessment without an impact result."
            )
        return cls(
            reconciliation_version=assessment.reconciliation_version,
            reconciliation_sha256=assessment.assessment_sha256,
            evidence_snapshot_sha256=assessment.input_snapshot_sha256,
            calculator_version=assessment.calculator_version,
            impact_input_sha256=impact.input_sha256,
            impact_assessment_sha256=impact.assessment_sha256,
        )

    @field_validator("reconciliation_version", "calculator_version")
    @classmethod
    def _versions_non_empty(cls, value: str, info: Any) -> str:
        return _non_empty(value, field_name=info.field_name)

    @field_validator(
        "reconciliation_sha256",
        "evidence_snapshot_sha256",
        "impact_input_sha256",
        "impact_assessment_sha256",
    )
    @classmethod
    def _validate_hash(cls, value: str, info: Any) -> str:
        return validate_sha256_hex(value, field_name=info.field_name)


def _source_status(members: list[InventoryObservation]) -> EvidenceStatus:
    statuses = {item.status for item in members}
    if EvidenceStatus.CONFLICTING in statuses:
        return EvidenceStatus.CONFLICTING
    if EvidenceStatus.MISSING in statuses:
        return EvidenceStatus.MISSING
    if EvidenceStatus.UNRESOLVED in statuses:
        return EvidenceStatus.UNRESOLVED
    if EvidenceStatus.POTENTIAL in statuses:
        return EvidenceStatus.POTENTIAL
    return EvidenceStatus.CONFIRMED


def _trace_support_for_facility(
    graph: TraceGraph,
    *,
    batch_id: str,
    facility_id: str,
) -> tuple[TraceSupportStatus, list[EvidenceReference]]:
    """Require a source-to-facility path; a merely adjacent edge is insufficient."""
    if any(batch_id in conflict.batch_ids for conflict in graph.conflicts):
        return "CONFLICTED", []

    suppliers = sorted(
        {
            edge.from_node
            for edge in graph.edges
            if edge.batch_id == batch_id and edge.from_node.node_type == "SUPPLIER"
        },
        key=lambda node: node.node_id,
    )
    if not suppliers:
        return "UNRESOLVED", []

    target = TraceNode(node_type="FACILITY", node_id=facility_id)
    confirmed_refs: list[EvidenceReference] = []
    potential_refs: list[EvidenceReference] = []
    conflicted = False
    unresolved = False

    for supplier in suppliers:
        result = trace_batch(
            graph,
            batch_id=batch_id,
            source_node=supplier,
            target_node=target,
            max_depth=64,
            max_paths=1000,
        )
        for path in result.confirmed_paths:
            confirmed_refs.extend(path.evidence_refs)
        for path in result.potential_paths:
            potential_refs.extend(path.evidence_refs)
        conflicted = conflicted or result.status == "CONFLICTED"
        unresolved = unresolved or result.status == "UNRESOLVED" or result.truncated

    if confirmed_refs:
        return "CONFIRMED", _unique_references(confirmed_refs)
    if potential_refs and not unresolved:
        return "POTENTIAL", _unique_references(potential_refs)
    if conflicted:
        return "CONFLICTED", []
    return "UNRESOLVED", []


def reconcile_inventory_balances(
    *,
    case_id: str,
    evidence_records: Iterable[EvidenceRecord],
    source_documents: Iterable[SourceDocumentRecord],
) -> InventoryReconciliationAssessment:
    """Reconcile latest source-backed balances and calculate trace-linked impact.

    Only inventory_balance records are used as on-hand quantities. Receipt and transfer
    quantities are never interpreted as current stock. The latest observation wins;
    equally recent disagreement, missing data, or absent confirmed trace support remains
    explicitly uncertain. Quantities are never summed across snapshots or units.
    """
    cleaned_case_id = _non_empty(case_id, field_name="case_id")
    records = list(evidence_records)
    documents = list(source_documents)
    snapshot_sha256 = compute_evidence_snapshot_sha256(
        case_id=cleaned_case_id,
        source_documents=documents,
        evidence_records=records,
    )
    graph = build_trace_graph(records, documents, case_id=cleaned_case_id)
    documents_by_id = {item.document_id: item for item in documents}

    observations: list[InventoryObservation] = []
    issues: list[InventoryExtractionIssue] = []

    for evidence in records:
        if evidence.record_type != "inventory_balance":
            continue
        batch_id: str | None = None
        facility_id: str | None = None
        try:
            payload = parse_json_object_or_array(
                evidence.normalized_payload_json,
                field_name=f"evidence[{evidence.evidence_id}].normalized_payload_json",
            )
            if not isinstance(payload, dict):
                raise DataValidationError("Normalized inventory payload must be an object.")
            batch_id = _non_empty(payload.get("batch_id"), field_name="batch_id")
            facility_id = _non_empty(payload.get("facility_id"), field_name="facility_id")
            if evidence.document_id is None:
                raise DataValidationError("Inventory evidence is not bound to a source document.")
            document = documents_by_id.get(evidence.document_id)
            if document is None or document.case_id != cleaned_case_id:
                raise DataValidationError(
                    "Inventory source document is missing or belongs to another case."
                )
            provenance = parse_json_object_or_array(
                evidence.provenance_json,
                field_name=f"evidence[{evidence.evidence_id}].provenance_json",
            )
            if not isinstance(provenance, dict):
                raise DataValidationError("Inventory provenance must be a JSON object.")
            source_label = _non_empty(provenance.get("source_label"), field_name="source_label")
            locator = _non_empty(provenance.get("locator"), field_name="locator")
            if source_label != document.filename:
                raise DataValidationError(
                    "Inventory source_label does not match the source document filename."
                )
            reference = EvidenceReference(
                evidence_id=evidence.evidence_id,
                document_id=document.document_id,
                record_type=evidence.record_type,
                source_label=source_label,
                locator=locator,
                content_sha256=document.sha256,
            )
            observations.append(
                InventoryObservation(
                    balance_id=payload.get("balance_id"),
                    batch_id=batch_id,
                    facility_id=facility_id,
                    observed_at=payload.get("observed_at"),
                    status=payload.get("status"),
                    quantity_text=payload.get("quantity_text"),
                    unit=payload.get("unit"),
                    evidence_refs=[reference],
                )
            )
        except (DataValidationError, ValidationError, ValueError, TypeError) as exc:
            issues.append(
                InventoryExtractionIssue(
                    evidence_id=evidence.evidence_id,
                    batch_id=batch_id,
                    facility_id=facility_id,
                    reason=str(exc),
                )
            )

    by_balance_id: dict[str, list[InventoryObservation]] = defaultdict(list)
    for observation in observations:
        by_balance_id[observation.balance_id].append(observation)
    duplicate_conflicts = {
        balance_id
        for balance_id, members in by_balance_id.items()
        if len(
            {
                (
                    item.batch_id,
                    item.facility_id,
                    item.observed_at,
                    item.quantity_text,
                    item.unit,
                    item.status.value,
                )
                for item in members
            }
        ) > 1
    }

    by_location: dict[tuple[str, str], list[InventoryObservation]] = defaultdict(list)
    for observation in observations:
        by_location[(observation.batch_id, observation.facility_id)].append(observation)

    balances: list[ReconciledInventoryBalance] = []
    contributions: list[ImpactContribution] = []

    for (batch_id, facility_id), members in sorted(by_location.items()):
        latest_at = max(item.observed_at for item in members)
        latest = [item for item in members if item.observed_at == latest_at]
        signatures = {(item.quantity_text, item.unit) for item in latest}
        duplicate_id_conflict = any(item.balance_id in duplicate_conflicts for item in latest)
        quantity_conflict = len(signatures) > 1 or duplicate_id_conflict
        inventory_refs = _unique_references(
            reference for item in latest for reference in item.evidence_refs
        )

        if quantity_conflict:
            quantity_text = None
            unit = None
            source_status = EvidenceStatus.CONFLICTING
            reason = (
                "Equally recent inventory observations disagree on quantity, unit, "
                "or balance identity."
            )
        else:
            quantity_text, unit = next(iter(signatures))
            source_status = _source_status(latest)
            reason = None

        trace_status, trace_refs = _trace_support_for_facility(
            graph,
            batch_id=batch_id,
            facility_id=facility_id,
        )
        if source_status in {
            EvidenceStatus.CONFLICTING,
            EvidenceStatus.MISSING,
            EvidenceStatus.UNRESOLVED,
        }:
            final_status = source_status
        elif trace_status == "CONFIRMED":
            final_status = source_status
        elif trace_status == "POTENTIAL":
            final_status = EvidenceStatus.POTENTIAL
            reason = reason or "Inventory row is linked only by a potential supply-chain path."
        elif trace_status == "CONFLICTED":
            final_status = EvidenceStatus.CONFLICTING
            reason = reason or "Supply-chain trace contains conflicting relationships."
        else:
            final_status = EvidenceStatus.UNRESOLVED
            reason = reason or (
                "No source-backed supplier-to-facility path supports this inventory balance."
            )

        balance = ReconciledInventoryBalance(
            batch_id=batch_id,
            facility_id=facility_id,
            observed_at=latest_at,
            status=final_status,
            trace_status=trace_status,
            quantity_text=quantity_text,
            unit=unit,
            inventory_evidence_refs=inventory_refs,
            trace_evidence_refs=trace_refs,
            reason=reason,
        )
        balances.append(balance)
        contribution_id = sha256_canonical_json(
            [cleaned_case_id, batch_id, facility_id, latest_at]
        )
        contributions.append(
            ImpactContribution(
                contribution_id=f"inventory:{contribution_id}",
                batch_id=batch_id,
                facility_id=facility_id,
                status=final_status,
                quantity_text=quantity_text,
                unit=unit,
                evidence_refs=balance.evidence_refs,
            )
        )

    impact_assessment = calculate_impact(contributions) if contributions else None
    result_payload = {
        "case_id": cleaned_case_id,
        "reconciliation_version": INVENTORY_RECONCILIATION_VERSION,
        "calculator_version": IMPACT_CALCULATOR_VERSION,
        "input_snapshot_sha256": snapshot_sha256,
        "balances": [item.model_dump(mode="json") for item in balances],
        "extraction_issues": [item.model_dump(mode="json") for item in issues],
        "impact_assessment_sha256": (
            impact_assessment.assessment_sha256 if impact_assessment is not None else None
        ),
    }
    return InventoryReconciliationAssessment(
        case_id=cleaned_case_id,
        input_snapshot_sha256=snapshot_sha256,
        balances=balances,
        extraction_issues=issues,
        impact_assessment=impact_assessment,
        assessment_sha256=sha256_canonical_json(result_payload),
    )
