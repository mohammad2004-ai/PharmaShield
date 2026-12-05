"""Deterministic policy/provenance/quantity/hash verification for persisted plans."""

from __future__ import annotations

from typing import Any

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

VERIFIER_VERSION = "pharmashield-deterministic-plan-verifier/1.0"
ALLOWED_ACTION_TYPES = frozenset(
    {
        "HOLD_TASK",
        "QUARANTINE_TASK",
        "NOTIFICATION_DRAFT",
        "REQUEST_EVIDENCE",
    }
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
            "Canonical persisted plan hash matches." if computed_plan_sha == plan.plan_sha256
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
            "Plan is the latest investigation version." if latest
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
                "Live evidence snapshot matches the plan." if snapshot_matches
                else "Live evidence snapshot does not match the plan's evidence_snapshot_sha256.",
            )
        except IntegrityViolationError as exc:
            live_snapshot = ""
            add_check("evidence_snapshot", False, str(exc))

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

            # PlanContainmentAction validates quantity/unit as an inseparable exact
            # decimal pair. Unknown remains (None, None); it is never coerced to zero.
            quantity_pairs_valid = True
            for action in containment_actions.values():
                try:
                    PlanContainmentAction.model_validate(action.model_dump())
                except DataValidationError:
                    quantity_pairs_valid = False
            add_check(
                "quantity_representation",
                quantity_pairs_valid,
                "Executable action quantities are valid decimal/unit pairs; "
                "unknown values remain null."
                if quantity_pairs_valid
                else "An executable action contains an invalid quantity/unit pair.",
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

        passed = all(item["passed"] for item in checks)
        report = {
            "schema_version": 1,
            "verifier_version": self.verifier_version,
            "plan_id": plan.plan_id,
            "plan_version": plan.version,
            "plan_sha256": plan.plan_sha256,
            "evidence_snapshot_sha256": plan.evidence_snapshot_sha256,
            "live_evidence_snapshot_sha256": live_snapshot,
            "case_id": case_id,
            "result": "PASSED" if passed else "FAILED",
            "checks": checks,
            "issues": issues,
            "safety_note": (
                "This verifier validates persisted hashes, action structure, direct provenance, "
                "and exact quantity representation. It does not replace source-domain review "
                "or independently recalculate upstream supply-chain impact arithmetic."
            ),
        }
        return (
            plan,
            "PASSED" if passed else "FAILED",
            canonical_json_dumps(report),
            verified_at,
        )
