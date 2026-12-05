"""Deterministic policy/provenance/quantity/hash verification for persisted plans."""

from __future__ import annotations

from typing import Any

from pydantic import ValidationError

from pharmashield.domain.impact import IMPACT_CALCULATOR_VERSION
from pharmashield.domain.inventory import (
    INVENTORY_RECONCILIATION_VERSION,
    PlanImpactBinding,
    reconcile_inventory_balances,
)
from pharmashield.domain.models import (
    PlanContainmentAction,
    PlanRecord,
    extract_containment_actions_from_plan,
    verify_containment_action_evidence,
)
from pharmashield.domain.utils import (
    canonical_json_dumps,
    parse_json_object_or_array,
    sha256_text,
    utc_now_iso,
)
from pharmashield.exceptions import DataValidationError, IntegrityViolationError
from pharmashield.storage._verification_grant import execute_verified_plan_verification
from pharmashield.storage.connection import DatabaseManager
from pharmashield.storage.repositories import (
    EvidenceRecordRepository,
    PlanRepository,
    SourceDocumentRepository,
    _rebuild_case_evidence_snapshot_sha256,
)

VERIFIER_VERSION = "pharmashield-deterministic-plan-verifier/2.0"
ALLOWED_ACTION_TYPES = frozenset(
    {
        "HOLD_TASK",
        "QUARANTINE_TASK",
        "NOTIFICATION_DRAFT",
        "REQUEST_EVIDENCE",
    }
)


def _verify_action_impact_alignment(
    actions: dict[str, PlanContainmentAction],
    *,
    assessment: Any,
) -> tuple[bool, str]:
    """Require every containment action to equal a confirmed reconciled balance."""
    if not actions:
        return True, "No executable containment action is present in this plan."
    impact = assessment.impact_assessment
    if impact is None:
        return False, "No impact assessment could be calculated from persisted inventory."
    seen_targets: set[tuple[str, str, str | None]] = set()
    for action in actions.values():
        target = (action.target_batch_id, action.target_facility_id, action.unit)
        if target in seen_targets:
            return (
                False,
                "Multiple containment actions target the same batch/facility/unit balance.",
            )
        seen_targets.add(target)
        target_lines = [
            line
            for line in impact.lines
            if line.batch_id == action.target_batch_id
            and line.facility_id == action.target_facility_id
        ]
        if len(target_lines) != 1 or target_lines[0].unit != action.unit:
            return (
                False,
                f"Action {action.action_key!r} does not map to exactly one "
                "unambiguous batch/facility/unit balance.",
            )
        line = target_lines[0]
        if (
            line.confirmed_quantity_text is None
            or line.potential_quantity_text is not None
            or line.unknown_quantity
        ):
            return (
                False,
                f"Action {action.action_key!r} is not backed by a fully confirmed, "
                "known inventory amount.",
            )
        if action.quantity_text != line.confirmed_quantity_text:
            return (
                False,
                f"Action {action.action_key!r} quantity does not equal the "
                "recomputed confirmed balance.",
            )
        line_refs = {
            canonical_json_dumps(reference.model_dump(mode="json"))
            for reference in line.evidence_refs
        }
        action_refs = {
            canonical_json_dumps(reference.model_dump(mode="json"))
            for reference in action.evidence_refs
        }
        if not line_refs.issubset(action_refs):
            return (
                False,
                f"Action {action.action_key!r} omits one or more inventory/trace "
                "evidence references.",
            )
    return (
        True,
        "Every containment action exactly matches a confirmed source-backed inventory balance.",
    )


class PlanVerificationService:
    """Fixed deterministic verifier; callers cannot inject a custom PASS callback."""

    verifier_version = VERIFIER_VERSION

    def __init__(
        self,
        db: DatabaseManager,
        plans: PlanRepository,
    ) -> None:
        self.db = db
        self.plans = plans

    def verify_plan(self, plan_id: str, *, conn: Any | None = None):
        """Evaluate a persisted plan and append a sealed verification attestation."""
        return execute_verified_plan_verification(self, plan_id, conn=conn)

    def _evaluate(
        self,
        plan_id: str,
        conn: Any,
    ) -> tuple[PlanRecord, str, str, str]:
        plan = self.plans.get_by_id(plan_id, conn=conn)
        if plan is None:
            raise IntegrityViolationError(f"Plan {plan_id!r} does not exist.")
        verified_at = utc_now_iso()

        issues: list[dict[str, str]] = []
        checks: list[dict[str, Any]] = []

        def add_check(name: str, passed: bool, details: str) -> None:
            checks.append({"check": name, "passed": passed, "details": details})
            if not passed:
                issues.append({"check": name, "reason": details})

        computed_plan_sha = sha256_text(plan.plan_json)
        add_check(
            "plan_hash",
            computed_plan_sha == plan.plan_sha256,
            "Canonical persisted plan hash matches."
            if computed_plan_sha == plan.plan_sha256
            else "Persisted plan hash does not match plan_json.",
        )

        latest_row = conn.execute(
            """
            SELECT MAX(version) AS latest_version
            FROM plans
            WHERE investigation_id = ?;
            """,
            (plan.investigation_id,),
        ).fetchone()
        latest_version = int(latest_row["latest_version"]) if latest_row else 0
        latest = plan.version == latest_version
        add_check(
            "latest_plan_version",
            latest,
            "Plan is the latest investigation version."
            if latest
            else f"Plan version {plan.version} is superseded by version {latest_version}.",
        )

        inv_row = conn.execute(
            "SELECT case_id FROM investigations WHERE investigation_id = ?;",
            (plan.investigation_id,),
        ).fetchone()
        if inv_row is None:
            raise IntegrityViolationError(
                f"Investigation {plan.investigation_id!r} for plan {plan.plan_id!r} does not exist."
            )
        case_id = str(inv_row["case_id"])

        try:
            live_snapshot = _rebuild_case_evidence_snapshot_sha256(conn, case_id)
            snapshot_matches = live_snapshot == plan.evidence_snapshot_sha256
            add_check(
                "evidence_snapshot",
                snapshot_matches,
                "Live evidence snapshot matches the plan."
                if snapshot_matches
                else "Live evidence snapshot does not match the plan's evidence_snapshot_sha256.",
            )
        except IntegrityViolationError as exc:
            live_snapshot = ""
            add_check("evidence_snapshot", False, str(exc))

        plan_schema_version: int | None = None
        impact_binding_report: dict[str, str] | None = None
        try:
            parsed = parse_json_object_or_array(plan.plan_json, field_name="plan_json")
            if not isinstance(parsed, dict):
                raise DataValidationError("plan_json root must be an object.")
            raw_actions = parsed.get("actions")
            if not isinstance(raw_actions, list) or not raw_actions:
                raise DataValidationError("plan_json must contain a non-empty actions list.")

            action_keys: set[str] = set()
            action_types_valid = True
            action_shape_valid = True
            for raw_action in raw_actions:
                if not isinstance(raw_action, dict):
                    action_shape_valid = False
                    continue
                action_type = raw_action.get("action_type")
                action_key = raw_action.get("action_key")
                if not isinstance(action_type, str) or action_type not in ALLOWED_ACTION_TYPES:
                    action_types_valid = False
                if not isinstance(action_key, str) or not action_key.strip():
                    action_shape_valid = False
                elif action_key in action_keys:
                    action_shape_valid = False
                else:
                    action_keys.add(action_key)

            add_check(
                "action_schema",
                action_shape_valid and action_types_valid,
                "Every action has a unique action_key and an allowed action_type."
                if action_shape_valid and action_types_valid
                else (
                    "Actions contain a missing/duplicate key, non-object entry, "
                    "or unsupported type."
                ),
            )

            raw_schema_version = parsed.get("schema_version", 1)
            if type(raw_schema_version) is int and raw_schema_version in {1, 2}:
                plan_schema_version = raw_schema_version
                add_check(
                    "plan_schema_version",
                    True,
                    f"Supported plan schema version {plan_schema_version}.",
                )
            else:
                add_check(
                    "plan_schema_version",
                    False,
                    "plan_json.schema_version must be integer 1 (legacy) or 2 (impact-bound).",
                )

            containment_actions, _ = extract_containment_actions_from_plan(plan)
            docs = SourceDocumentRepository(self.db).list_by_case(case_id, conn=conn)
            evidence = EvidenceRecordRepository(self.db).list_by_case(case_id, conn=conn)

            provenance_all_passed = True
            for action in containment_actions.values():
                try:
                    verify_containment_action_evidence(
                        action,
                        case_id=case_id,
                        evidence_records=evidence,
                        source_documents=docs,
                    )
                except DataValidationError as exc:
                    provenance_all_passed = False
                    issues.append(
                        {
                            "check": f"provenance:{action.action_key}",
                            "reason": str(exc),
                        }
                    )
            add_check(
                "containment_provenance",
                provenance_all_passed,
                "Every executable containment action has same-case source-backed evidence."
                if provenance_all_passed
                else (
                    "At least one executable containment action has missing or "
                    "unsupported provenance."
                ),
            )

            quantity_pairs_valid = True
            for action in containment_actions.values():
                try:
                    PlanContainmentAction.model_validate(action.model_dump())
                except (DataValidationError, ValidationError):
                    quantity_pairs_valid = False
            quantity_details = (
                "Executable action quantities are valid decimal/unit pairs; "
                "unknown values remain null."
                if quantity_pairs_valid
                else "An executable action contains an invalid quantity/unit pair."
            )
            add_check(
                "quantity_representation",
                quantity_pairs_valid,
                quantity_details,
            )

            if plan_schema_version == 1:
                legacy_details = (
                    "Legacy schema version 1 is retained for compatibility; it does not "
                    "recompute inventory impact and must not be used for new containment plans."
                )
                add_check("inventory_reconciliation", True, legacy_details)
                add_check("impact_binding", True, legacy_details)
                add_check("containment_impact_alignment", True, legacy_details)
            elif plan_schema_version == 2:
                try:
                    binding = PlanImpactBinding.model_validate(parsed.get("impact_binding"))
                    assessment = reconcile_inventory_balances(
                        case_id=case_id,
                        evidence_records=evidence,
                        source_documents=docs,
                    )
                    inventory_ok = (
                        bool(assessment.balances)
                        and not assessment.extraction_issues
                        and assessment.impact_assessment is not None
                    )
                    add_check(
                        "inventory_reconciliation",
                        inventory_ok,
                        (
                            "Latest persisted inventory balances were reconciled against "
                            "source-backed trace paths."
                            if inventory_ok
                            else (
                                "Inventory records are missing or contain extraction issues; "
                                "impact cannot be verified safely."
                            )
                        ),
                    )
                    impact = assessment.impact_assessment
                    binding_matches = (
                        impact is not None
                        and binding.reconciliation_version == assessment.reconciliation_version
                        and binding.reconciliation_sha256 == assessment.assessment_sha256
                        and binding.evidence_snapshot_sha256 == assessment.input_snapshot_sha256
                        and binding.evidence_snapshot_sha256 == live_snapshot
                        and binding.calculator_version == assessment.calculator_version
                        and binding.impact_input_sha256 == impact.input_sha256
                        and binding.impact_assessment_sha256 == impact.assessment_sha256
                    )
                    add_check(
                        "impact_binding",
                        binding_matches,
                        (
                            "Plan impact hashes match an independent recomputation from live "
                            "case evidence."
                            if binding_matches
                            else (
                                "Plan impact binding does not match the independently "
                                "recomputed live assessment."
                            )
                        ),
                    )
                    alignment_ok, alignment_details = _verify_action_impact_alignment(
                        containment_actions,
                        assessment=assessment,
                    )
                    add_check(
                        "containment_impact_alignment",
                        inventory_ok and binding_matches and alignment_ok,
                        alignment_details
                        if inventory_ok and binding_matches and alignment_ok
                        else alignment_details
                        if not alignment_ok
                        else (
                            "Containment alignment is blocked because inventory or "
                            "impact binding did not pass."
                        ),
                    )
                    impact_binding_report = {
                        "reconciliation_version": INVENTORY_RECONCILIATION_VERSION,
                        "calculator_version": IMPACT_CALCULATOR_VERSION,
                        "reconciliation_sha256": assessment.assessment_sha256,
                        "impact_input_sha256": impact.input_sha256 if impact else "",
                        "impact_assessment_sha256": impact.assessment_sha256 if impact else "",
                    }
                except (DataValidationError, ValidationError, ValueError, TypeError) as exc:
                    details = f"Impact-bound verification failed closed: {exc}"
                    add_check("inventory_reconciliation", False, details)
                    add_check("impact_binding", False, details)
                    add_check("containment_impact_alignment", False, details)
            else:
                add_check("inventory_reconciliation", False, "Unsupported plan schema version.")
                add_check("impact_binding", False, "Unsupported plan schema version.")
                add_check(
                    "containment_impact_alignment",
                    False,
                    "Unsupported plan schema version.",
                )
        except (DataValidationError, ValueError, TypeError) as exc:
            add_check("action_schema", False, str(exc))
            add_check(
                "containment_provenance",
                False,
                "Cannot verify provenance because action parsing failed.",
            )
            add_check(
                "quantity_representation",
                False,
                "Cannot verify quantities because action parsing failed.",
            )
            add_check(
                "inventory_reconciliation",
                False,
                "Cannot load plan evidence for reconciliation.",
            )
            add_check("impact_binding", False, "Cannot load plan evidence for impact verification.")
            add_check(
                "containment_impact_alignment",
                False,
                "Cannot align containment actions with inventory impact.",
            )

        passed = all(item["passed"] for item in checks)
        report = {
            "schema_version": 1,
            "plan_schema_version": plan_schema_version,
            "verifier_version": self.verifier_version,
            "plan_id": plan.plan_id,
            "plan_version": plan.version,
            "plan_sha256": plan.plan_sha256,
            "evidence_snapshot_sha256": plan.evidence_snapshot_sha256,
            "live_evidence_snapshot_sha256": live_snapshot,
            "impact_binding": impact_binding_report,
            "case_id": case_id,
            "result": "PASSED" if passed else "FAILED",
            "checks": checks,
            "issues": issues,
            "safety_note": (
                "Schema version 2 independently recomputes point-in-time inventory "
                "reconciliation and impact from persisted evidence and requires every "
                "containment quantity to match a confirmed balance. Schema version 1 "
                "is legacy compatibility only and does not provide this impact guarantee. "
                "Neither version replaces qualified human review."
            ),
        }
        return (
            plan,
            "PASSED" if passed else "FAILED",
            canonical_json_dumps(report),
            verified_at,
        )
