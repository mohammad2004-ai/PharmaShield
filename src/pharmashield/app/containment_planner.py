"""Shared deterministic schema-v2 containment plan builder and verifier."""

from __future__ import annotations

import uuid
from typing import Any

from pharmashield.domain import (
    CaseStatus,
    PlanImpactBinding,
    PlanRecord,
    sha256_canonical_json,
    utc_now_iso,
)
from pharmashield.exceptions import DataValidationError
from pharmashield.services import (
    InventoryReconciliationService,
    RecallSupplyChainMatchingService,
)


def build_containment_plan_payload(
    storage: Any,
    *,
    case_id: str,
    version: int = 1,
    extra_fields: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], Any, Any]:
    """Compute exact recall matching, inventory impact, and schema-v2 plan payload."""
    matching = RecallSupplyChainMatchingService(storage).assess_case(case_id=case_id)
    inventory = InventoryReconciliationService(storage).assess_case(case_id=case_id)
    targets = {
        (balance.batch_id, balance.facility_id)
        for match in matching.candidate_matches
        if match.match_disposition == "EXACT_BATCH_ID_PRESENT"
        for balance in match.matched_inventory_balances
    }
    impact = inventory.impact_assessment
    actions: list[dict[str, Any]] = []
    for line in impact.lines if impact else []:
        if (
            (line.batch_id, line.facility_id) in targets
            and line.confirmed_quantity_text is not None
            and line.potential_quantity_text is None
            and not line.unknown_quantity
        ):
            actions.append(
                {
                    "action_key": (
                        f"synthetic-hold:{case_id}:{line.batch_id}:{line.facility_id}"
                    ),
                    "action_type": "HOLD_TASK",
                    "target_batch_id": line.batch_id,
                    "target_facility_id": line.facility_id,
                    "quantity_text": line.confirmed_quantity_text,
                    "unit": line.unit,
                    "rationale": "SYNTHETIC hold; recall match remains POTENTIAL.",
                    "evidence_refs": [
                        ref.model_dump(mode="json") for ref in line.evidence_refs
                    ],
                }
            )
    if not actions:
        raise DataValidationError("No matched, fully reconciled synthetic inventory to hold.")

    payload: dict[str, Any] = {
        "schema_version": 2,
        "version": version,
        "impact_binding": PlanImpactBinding.from_assessment(inventory).model_dump(mode="json"),
        "recall_matching_sha256": matching.assessment_sha256,
        "actions": actions,
    }
    if extra_fields:
        payload.update(extra_fields)
    return payload, matching, inventory


def persist_and_verify_plan(
    storage: Any,
    *,
    case_id: str,
    investigation_id: str,
    version: int,
    payload: dict[str, Any],
    evidence_snapshot_sha256: str,
    conn: Any,
) -> tuple[PlanRecord, Any]:
    """Persist a schema-v2 plan, verify it deterministically, and update case status."""
    now = utc_now_iso()
    plan = storage.plans.create(
        PlanRecord(
            plan_id=str(uuid.uuid4()),
            investigation_id=investigation_id,
            version=version,
            plan_json=payload,
            plan_sha256=sha256_canonical_json(payload),
            evidence_snapshot_sha256=evidence_snapshot_sha256,
            verification_status="PENDING",
            created_at=now,
        ),
        conn=conn,
    )
    verification = storage.verification.verify_plan(plan.plan_id, conn=conn)
    if verification.result != "PASSED":
        raise DataValidationError("Synthetic plan verification failed closed.")
    storage.cases.update_status(case_id, CaseStatus.AWAITING_APPROVAL, conn=conn)
    return storage.plans.get_by_id(plan.plan_id, conn=conn), verification
