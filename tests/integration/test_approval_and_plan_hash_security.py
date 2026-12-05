"""Security and integrity tests for Plan SHA-256 verification and human approval gate."""

from __future__ import annotations

import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from pharmashield.config import StorageConfig
from pharmashield.domain import (
    ApprovalDecision,
    ApprovalRecord,
    ApprovalRequest,
    CaseRecord,
    CaseStatus,
    ContainmentTaskRecord,
    EvidenceRecord,
    InvestigationRecord,
    PlanRecord,
    SourceDocumentRecord,
    TaskStatus,
    sha256_canonical_json,
    sha256_text,
    utc_now_iso,
)
from pharmashield.exceptions import DataValidationError, IntegrityViolationError
from pharmashield.services import (
    ActorSource,
    ApprovalGateway,
    ApprovalSubmissionContext,
    AuthorizationCheckResult,
)
from pharmashield.storage import DatabaseManager, StorageContext, initialize_database


def _create_test_plan(
    storage: StorageContext,
    record: PlanRecord,
    *,
    conn: Any | None = None,
) -> PlanRecord:
    """Create a test plan and use the real verifier for any requested PASSED status."""
    if record.verification_status == "PASSED":
        pending_record = record.model_copy(update={"verification_status": "PENDING"})
        created = storage.plans.create(pending_record, conn=conn)
        storage.verification.verify_plan(created.plan_id, conn=conn)
        verified = storage.plans.get_by_id(created.plan_id, conn=conn)
        assert verified is not None
        return verified
    return storage.plans.create(record, conn=conn)




class _VerifiedSecurityTestApprover:
    """Test-only explicit human approver authorizer for V2 security regression tests."""

    def verify_approver(
        self,
        *,
        request: ApprovalRequest,
        context: ApprovalSubmissionContext,
    ) -> AuthorizationCheckResult:
        if request.approver_id in {"approver-demo", "human-approver-1"} and (
            context.session_id == "sec-test-session"
        ):
            return AuthorizationCheckResult(authorized=True, reason="Verified test approver.")
        return AuthorizationCheckResult(authorized=False, reason="Unauthorized test actor.")


def _submit_test_approval(
    ctx: StorageContext,
    plan: PlanRecord,
    *,
    approval_id: str,
    decision: ApprovalDecision,
    decided_at: str,
    approver_id: str = "approver-demo",
    reason: str | None = None,
) -> ApprovalRecord:
    gateway = ApprovalGateway(ctx, authorizer=_VerifiedSecurityTestApprover())
    return gateway.submit_decision(
        ApprovalRequest(
            approval_id=approval_id,
            plan_id=plan.plan_id,
            plan_sha256=plan.plan_sha256,
            evidence_snapshot_sha256=plan.evidence_snapshot_sha256,
            approver_id=approver_id,
            decision=decision,
            reason=reason,
        ),
        context=ApprovalSubmissionContext(
            actor_id=approver_id,
            actor_source=ActorSource.HUMAN_SESSION,
            session_id="sec-test-session",
        ),
        decided_at=decided_at,
    )


def _setup_base_investigation(
    ctx: StorageContext,
    *,
    ts: str,
    case_id: str = "case-sec-1",
    inv_id: str = "inv-sec-1",
) -> tuple[CaseRecord, InvestigationRecord, str]:
    case = ctx.cases.create(
        CaseRecord(
            case_id=case_id,
            title="Synthetic Recall Security Case",
            recall_source_id="FDA-SYNTH-SEC-01",
            status=CaseStatus.INVESTIGATING,
            created_at=ts,
            updated_at=ts,
        )
    )
    source_doc = ctx.source_documents.create(
        SourceDocumentRecord(
            document_id=f"doc-{case_id}-1",
            case_id=case.case_id,
            source_type="synthetic_csv",
            source_uri="data/scenarios/security_fixture.csv",
            filename="security_fixture.csv",
            sha256=sha256_text(f"security-fixture-{case_id}"),
            media_type="text/csv",
            imported_at=ts,
        )
    )
    ctx.evidence_records.create(
        EvidenceRecord(
            evidence_id=f"ev-{case_id}-1",
            case_id=case.case_id,
            document_id=source_doc.document_id,
            record_type="receipt",
            original_payload_json={"lot": "LOT-SEC-01", "qty": "20 boxes"},
            normalized_payload_json={
                "batch_id": "LOT-SEC-01",
                "lot": "LOT-SEC-01",
                "facility_id": "FAC-SYNTH-01",
                "quantity_text": "20",
                "unit": "boxes",
            },
            provenance_json={"source_label": source_doc.filename, "locator": "row:1"},
            created_at=ts,
        )
    )
    inv = ctx.investigations.create(
        InvestigationRecord(
            investigation_id=inv_id,
            case_id=case.case_id,
            status="PLANNING",
            graph_thread_id=f"thread-{inv_id}",
            state_version=0,
            state_json={"stage": "plan"},
            created_at=ts,
            updated_at=ts,
        )
    )
    ev_sha = ctx.source_documents.compute_case_evidence_snapshot_sha256(case.case_id)
    return case, inv, ev_sha


def _plan_payload(
    plan_id: str,
    *,
    suffix: str = "1",
    extra_tag: str | None = None,
    case_id: str = "case-sec-1",
) -> dict[str, object]:
    payload: dict[str, object] = {
        "actions": [
            {
                "action_key": f"hold:{plan_id}:{suffix}",
                "action_type": "HOLD_TASK",
                "target_batch_id": "LOT-SEC-01",
                "target_facility_id": "FAC-SYNTH-01",
                "quantity_text": "20",
                "unit": "boxes",
                "evidence_refs": [{
                    "evidence_id": f"ev-{case_id}-1",
                    "document_id": f"doc-{case_id}-1",
                    "record_type": "receipt",
                    "source_label": "security_fixture.csv",
                    "locator": "row:1",
                    "content_sha256": sha256_text(f"security-fixture-{case_id}"),
                }],
            }
        ]
    }
    if extra_tag is not None:
        payload["tag"] = extra_tag
    return payload


# ---------------------------------------------------------------------------
# Issue 1: Plan SHA-256 verification tests
# ---------------------------------------------------------------------------


def test_plan_record_accepts_valid_canonical_sha256_and_key_reordering() -> None:
    now = utc_now_iso()
    payload_a = {"action": "hold", "target": {"facility": "FAC-1", "batch": "LOT-1"}}
    payload_b = {"target": {"batch": "LOT-1", "facility": "FAC-1"}, "action": "hold"}
    payload_raw_ws = (
        '  { "target" : { "batch" : "LOT-1", "facility" : "FAC-1" } , '
        '"action" : "hold" } '
    )

    hash_a = sha256_canonical_json(payload_a)
    hash_b = sha256_canonical_json(payload_b)
    hash_ws = sha256_canonical_json(payload_raw_ws)
    assert hash_a == hash_b == hash_ws

    rec_a = PlanRecord(
        plan_id="plan-valid-a",
        investigation_id="inv-1",
        version=1,
        plan_json=payload_a,
        evidence_snapshot_sha256="e" * 64,
        plan_sha256=hash_a,
        verification_status="PASSED",
        created_at=now,
    )
    rec_ws = PlanRecord(
        plan_id="plan-valid-ws",
        investigation_id="inv-1",
        version=1,
        plan_json=payload_raw_ws,
        evidence_snapshot_sha256="e" * 64,
        plan_sha256=hash_a,
        verification_status="PASSED",
        created_at=now,
    )
    assert rec_a.plan_json == rec_ws.plan_json
    assert rec_a.plan_sha256 == rec_ws.plan_sha256


def test_plan_record_rejects_random_hash_and_modified_content_with_old_hash() -> None:
    now = utc_now_iso()
    original_payload = {"action": "hold"}
    original_hash = sha256_canonical_json(original_payload)

    # Random 64-char hex hash must be rejected
    with pytest.raises(DataValidationError, match="plan_sha256 does not match"):
        PlanRecord(
            plan_id="plan-bad-random",
            investigation_id="inv-1",
            version=1,
            plan_json=original_payload,
            evidence_snapshot_sha256="e" * 64,
            plan_sha256="0123456789abcdef" * 4,
            verification_status="PASSED",
            created_at=now,
        )

    # Modifying plan content while keeping old hash must be rejected
    modified_payload = {"action": "quarantine"}
    with pytest.raises(DataValidationError, match="plan_sha256 does not match"):
        PlanRecord(
            plan_id="plan-tampered",
            investigation_id="inv-1",
            version=1,
            plan_json=modified_payload,
            evidence_snapshot_sha256="e" * 64,
            plan_sha256=original_hash,
            verification_status="PASSED",
            created_at=now,
        )


@pytest.mark.parametrize(
    "bad_plan_json",
    [
        None,
        "",
        "   ",
        "null",
        123,
        True,
        ["not", "an", "object"],
        b'{"action":"hold"}',
        {"bad_set": {1, 2, 3}},
        {"bad_tuple": (1, 2)},
        {1: "non_string_key"},
        '{"nan_val": NaN}',
        {"inf_val": float("inf")},
    ],
)
def test_plan_json_rejects_null_empty_and_unsupported_types_explicitly(
    bad_plan_json: object,
) -> None:
    now = utc_now_iso()
    with pytest.raises(DataValidationError):
        PlanRecord(
            plan_id="plan-invalid-type",
            investigation_id="inv-1",
            version=1,
            plan_json=bad_plan_json,  # type: ignore[arg-type]
            evidence_snapshot_sha256="e" * 64,
            plan_sha256="f" * 64,
            verification_status="PASSED",
            created_at=now,
        )


def test_plan_repository_detects_direct_sqlite_plan_tampering(tmp_path: Path) -> None:
    ctx = initialize_database(StorageConfig(db_path=tmp_path / "tamper.db"))
    now = utc_now_iso()
    _, inv, ev_sha = _setup_base_investigation(ctx, ts=now)
    payload = {"action": "hold", "batch": "LOT-SEC-01"}
    plan = _create_test_plan(ctx, 
        PlanRecord(
            plan_id="plan-1",
            investigation_id=inv.investigation_id,
            version=1,
            plan_json=payload,
            evidence_snapshot_sha256=ev_sha,
            plan_sha256=sha256_canonical_json(payload),
            verification_status="PASSED",
            created_at=now,
        )
    )

    # Simulate direct SQLite tampering of plan_json without updating plan_sha256
    with ctx.db.transaction() as conn:
        conn.execute(
            "UPDATE plans SET plan_json = ? WHERE plan_id = ?;",
            ('{"action":"tampered","batch":"LOT-SEC-01"}', plan.plan_id),
        )

    with pytest.raises(DataValidationError, match="plan_sha256 does not match"):
        ctx.plans.get_by_id(plan.plan_id)


# ---------------------------------------------------------------------------
# Issue 2: Human approval enforcement tests on containment_tasks.create()
# ---------------------------------------------------------------------------


def _make_task(plan_id: str, *, ts: str, suffix: str = "1") -> ContainmentTaskRecord:
    return ContainmentTaskRecord(
        task_id=f"task-{suffix}",
        plan_id=plan_id,
        action_key=f"hold:{plan_id}:{suffix}",
        target_batch_id="LOT-SEC-01",
        target_facility_id="FAC-SYNTH-01",
        quantity_text="20",
        unit="boxes",
        status=TaskStatus.PENDING,
        created_at=ts,
        created_by="executor-demo",
    )


def test_containment_task_blocked_without_approval(tmp_path: Path) -> None:
    ctx = initialize_database(StorageConfig(db_path=tmp_path / "no_approval.db"))
    now = utc_now_iso()
    _, inv, ev_sha = _setup_base_investigation(ctx, ts=now)
    payload = _plan_payload("plan-no-appr")
    plan = _create_test_plan(ctx, 
        PlanRecord(
            plan_id="plan-no-appr",
            investigation_id=inv.investigation_id,
            version=1,
            plan_json=payload,
            evidence_snapshot_sha256=ev_sha,
            plan_sha256=sha256_canonical_json(payload),
            verification_status="PASSED",
            created_at=now,
        )
    )

    with pytest.raises(IntegrityViolationError, match="no active approval"):
        ctx.containment_tasks.create(
            _make_task(plan.plan_id, ts=now),
            verify_approver=lambda appr: appr.approver_id == "approver-demo",
        )
    assert ctx.containment_tasks.list_by_plan(plan.plan_id) == []


@pytest.mark.parametrize(
    "decision",
    [ApprovalDecision.REJECT, ApprovalDecision.REQUEST_MORE_EVIDENCE],
)
def test_containment_task_blocked_for_non_approve_decisions(
    tmp_path: Path,
    decision: ApprovalDecision,
) -> None:
    ctx = initialize_database(StorageConfig(db_path=tmp_path / f"{decision.value.lower()}.db"))
    now = utc_now_iso()
    _, inv, ev_sha = _setup_base_investigation(ctx, ts=now)
    payload = _plan_payload("plan-non-approve")
    plan = _create_test_plan(ctx, 
        PlanRecord(
            plan_id="plan-non-approve",
            investigation_id=inv.investigation_id,
            version=1,
            plan_json=payload,
            evidence_snapshot_sha256=ev_sha,
            plan_sha256=sha256_canonical_json(payload),
            verification_status="PASSED",
            created_at=now,
        )
    )
    _submit_test_approval(
        ctx,
        plan,
        approval_id=f"appr-{decision.value}",
        decision=decision,
        decided_at=now,
        reason="Not approved",
    )

    # get_active_for_plan returns the decision record, yet execution must stay blocked!
    active = ctx.approvals.get_active_for_plan(plan.plan_id)
    assert active is not None and active.decision == decision

    with pytest.raises(IntegrityViolationError, match="explicit 'APPROVE' is required"):
        ctx.containment_tasks.create(
            _make_task(plan.plan_id, ts=now),
            verify_approver=lambda appr: appr.approver_id == "approver-demo",
        )
    assert ctx.containment_tasks.list_by_plan(plan.plan_id) == []


def test_containment_task_blocked_when_approval_invalidated_or_superseded_by_reject(
    tmp_path: Path,
) -> None:
    ctx = initialize_database(StorageConfig(db_path=tmp_path / "invalidated.db"))
    t1 = "2026-12-04T12:00:00Z"
    t2 = "2026-12-04T12:01:00Z"
    _, inv, ev_sha = _setup_base_investigation(ctx, ts=t1)
    payload = _plan_payload("plan-inv", suffix="after-inv")
    plan = _create_test_plan(ctx, 
        PlanRecord(
            plan_id="plan-inv",
            investigation_id=inv.investigation_id,
            version=1,
            plan_json=payload,
            evidence_snapshot_sha256=ev_sha,
            plan_sha256=sha256_canonical_json(payload),
            verification_status="PASSED",
            created_at=t1,
        )
    )
    appr = _submit_test_approval(
        ctx,
        plan,
        approval_id="appr-1",
        decision=ApprovalDecision.APPROVE,
        decided_at=t1,
    )
    ctx.approvals.invalidate(appr.approval_id, invalidated_at=t2)

    with pytest.raises(IntegrityViolationError, match="invalidated"):
        ctx.containment_tasks.create(
            _make_task(plan.plan_id, ts=t2, suffix="after-inv"),
            verify_approver=lambda appr: appr.approver_id == "approver-demo",
        )

    # Also test APPROVE followed later by REJECT on the same plan
    _submit_test_approval(
        ctx,
        plan,
        approval_id="appr-2-approve",
        decision=ApprovalDecision.APPROVE,
        decided_at="2026-12-04T12:02:00Z",
    )
    _submit_test_approval(
        ctx,
        plan,
        approval_id="appr-3-reject",
        decision=ApprovalDecision.REJECT,
        decided_at="2026-12-04T12:03:00Z",
        reason="Revoked before execution",
    )
    with pytest.raises(IntegrityViolationError, match="REJECT"):
        ctx.containment_tasks.create(
            _make_task(plan.plan_id, ts=t2, suffix="after-rej"),
            verify_approver=lambda appr: appr.approver_id == "approver-demo",
        )


def test_containment_task_blocked_when_approval_belongs_to_another_plan(tmp_path: Path) -> None:
    ctx = initialize_database(StorageConfig(db_path=tmp_path / "other_plan.db"))
    now = utc_now_iso()
    _, inv1, ev_sha1 = _setup_base_investigation(ctx, ts=now, case_id="c1", inv_id="inv1")
    _, inv2, ev_sha2 = _setup_base_investigation(ctx, ts=now, case_id="c2", inv_id="inv2")

    payload1 = _plan_payload("plan-1", case_id="c1")
    payload2 = _plan_payload("plan-2", case_id="c2")
    plan1 = _create_test_plan(ctx, 
        PlanRecord(
            plan_id="plan-1",
            investigation_id=inv1.investigation_id,
            version=1,
            plan_json=payload1,
            evidence_snapshot_sha256=ev_sha1,
            plan_sha256=sha256_canonical_json(payload1),
            verification_status="PASSED",
            created_at=now,
        )
    )
    plan2 = _create_test_plan(ctx, 
        PlanRecord(
            plan_id="plan-2",
            investigation_id=inv2.investigation_id,
            version=1,
            plan_json=payload2,
            evidence_snapshot_sha256=ev_sha2,
            plan_sha256=sha256_canonical_json(payload2),
            verification_status="PASSED",
            created_at=now,
        )
    )
    # Approve only plan-1
    _submit_test_approval(
        ctx,
        plan1,
        approval_id="appr-plan1-only",
        decision=ApprovalDecision.APPROVE,
        decided_at=now,
    )

    with pytest.raises(IntegrityViolationError, match="no active approval"):
        ctx.containment_tasks.create(
            _make_task(plan2.plan_id, ts=now),
            verify_approver=lambda appr: appr.approver_id == "approver-demo",
        )


def test_containment_task_blocked_when_plan_hash_diverges_from_approval(tmp_path: Path) -> None:
    ctx = initialize_database(StorageConfig(db_path=tmp_path / "hash_diverge.db"))
    now = utc_now_iso()
    _, inv, ev_sha = _setup_base_investigation(ctx, ts=now)
    payload = _plan_payload("plan-hash-test")
    plan = _create_test_plan(ctx, 
        PlanRecord(
            plan_id="plan-hash-test",
            investigation_id=inv.investigation_id,
            version=1,
            plan_json=payload,
            evidence_snapshot_sha256=ev_sha,
            plan_sha256=sha256_canonical_json(payload),
            verification_status="PASSED",
            created_at=now,
        )
    )
    _submit_test_approval(
        ctx,
        plan,
        approval_id="appr-hash-test",
        decision=ApprovalDecision.APPROVE,
        decided_at=now,
    )

    # Case A: plan_json changed in DB without updating plan_sha256
    with ctx.db.transaction() as conn:
        conn.execute(
            "UPDATE plans SET plan_json = ? WHERE plan_id = ?;",
            ('{"action":"destroy"}', plan.plan_id),
        )
    with pytest.raises(IntegrityViolationError, match="failed integrity check"):
        ctx.containment_tasks.create(
            _make_task(plan.plan_id, ts=now, suffix="a"),
            verify_approver=lambda appr: appr.approver_id == "approver-demo",
        )

    # Case B: both plan_json AND plan_sha256 updated in DB, leaving approval with old plan_sha256
    new_payload = {"action": "quarantine"}
    with ctx.db.transaction() as conn:
        conn.execute(
            "UPDATE plans SET plan_json = ?, plan_sha256 = ? WHERE plan_id = ?;",
            ('{"action":"quarantine"}', sha256_canonical_json(new_payload), plan.plan_id),
        )
    with pytest.raises(IntegrityViolationError, match="plan_sha256 does not match"):
        ctx.containment_tasks.create(
            _make_task(plan.plan_id, ts=now, suffix="b"),
            verify_approver=lambda appr: appr.approver_id == "approver-demo",
        )


def test_containment_task_blocked_when_evidence_changes_after_approval(tmp_path: Path) -> None:
    ctx = initialize_database(StorageConfig(db_path=tmp_path / "evidence_changed.db"))
    t1 = "2026-12-04T12:00:00Z"
    t2 = "2026-12-04T12:05:00Z"
    case, inv, ev_sha = _setup_base_investigation(ctx, ts=t1)
    payload = _plan_payload("plan-ev-test")
    plan = _create_test_plan(ctx, 
        PlanRecord(
            plan_id="plan-ev-test",
            investigation_id=inv.investigation_id,
            version=1,
            plan_json=payload,
            evidence_snapshot_sha256=ev_sha,
            plan_sha256=sha256_canonical_json(payload),
            verification_status="PASSED",
            created_at=t1,
        )
    )
    appr = _submit_test_approval(
        ctx,
        plan,
        approval_id="appr-ev-test",
        decision=ApprovalDecision.APPROVE,
        decided_at=t1,
    )

    # New evidence added after approval must invalidate approval and block task creation
    ctx.evidence_records.create(
        EvidenceRecord(
            evidence_id="ev-late-2",
            case_id=case.case_id,
            document_id=None,
            record_type="transfer",
            original_payload_json={"qty": "50 boxes"},
            normalized_payload_json={"quantity_text": "50", "unit": "boxes"},
            provenance_json={"source_label": "late_csv", "locator": "row:9"},
            created_at=t2,
        )
    )
    reloaded_appr = ctx.approvals.get_by_id(appr.approval_id)
    assert reloaded_appr is not None and reloaded_appr.invalidated_at is not None

    with pytest.raises(IntegrityViolationError, match="invalidated"):
        ctx.containment_tasks.create(
            _make_task(plan.plan_id, ts=t2, suffix="ev1"),
            verify_approver=lambda appr: appr.approver_id == "approver-demo",
        )

    # Even if invalidated_at were manually cleared in SQLite, timestamp check blocks late evidence
    with ctx.db.transaction() as conn:
        conn.execute(
            "UPDATE approvals SET invalidated_at = NULL WHERE approval_id = ?;",
            (appr.approval_id,),
        )
    with pytest.raises(IntegrityViolationError, match="evidence .* added after approval"):
        ctx.containment_tasks.create(
            _make_task(plan.plan_id, ts=t2, suffix="ev2"),
            verify_approver=lambda appr: appr.approver_id == "approver-demo",
        )

    # Also test adding a new source_document after a fresh approval
    t3 = "2026-12-04T12:10:00Z"
    t4 = "2026-12-04T12:15:00Z"
    new_ev_sha = ctx.source_documents.compute_case_evidence_snapshot_sha256(case.case_id)
    payload_v2 = _plan_payload("plan-ev-v2", suffix="doc")
    plan_v2 = _create_test_plan(ctx, 
        PlanRecord(
            plan_id="plan-ev-v2",
            investigation_id=inv.investigation_id,
            version=2,
            plan_json=payload_v2,
            evidence_snapshot_sha256=new_ev_sha,
            plan_sha256=sha256_canonical_json(payload_v2),
            verification_status="PASSED",
            created_at=t3,
        )
    )
    _submit_test_approval(
        ctx,
        plan_v2,
        approval_id="appr-ev-v2",
        decision=ApprovalDecision.APPROVE,
        decided_at=t3,
    )
    ctx.source_documents.create(
        SourceDocumentRecord(
            document_id="doc-late",
            case_id=case.case_id,
            source_type="synthetic_csv",
            source_uri="data/scenarios/late.csv",
            filename="late.csv",
            sha256=sha256_text("late-doc"),
            media_type="text/csv",
            imported_at=t4,
        )
    )
    with pytest.raises(IntegrityViolationError, match="invalidated"):
        ctx.containment_tasks.create(
            _make_task(plan_v2.plan_id, ts=t4, suffix="doc"),
            verify_approver=lambda appr: appr.approver_id == "approver-demo",
        )


def test_containment_task_blocked_when_reusing_old_approval_after_new_plan_version(
    tmp_path: Path,
) -> None:
    ctx = initialize_database(StorageConfig(db_path=tmp_path / "version_superseded.db"))
    t1 = "2026-12-04T12:00:00Z"
    t2 = "2026-12-04T12:05:00Z"
    _, inv, ev_sha = _setup_base_investigation(ctx, ts=t1)
    payload_v1 = _plan_payload("plan-v1", suffix="v1")
    plan_v1 = _create_test_plan(ctx, 
        PlanRecord(
            plan_id="plan-v1",
            investigation_id=inv.investigation_id,
            version=1,
            plan_json=payload_v1,
            evidence_snapshot_sha256=ev_sha,
            plan_sha256=sha256_canonical_json(payload_v1),
            verification_status="PASSED",
            created_at=t1,
        )
    )
    appr_v1 = _submit_test_approval(
        ctx,
        plan_v1,
        approval_id="appr-v1",
        decision=ApprovalDecision.APPROVE,
        decided_at=t1,
    )

    # Create Plan v2 for the same investigation
    payload_v2 = _plan_payload("plan-v2", suffix="v2", extra_tag="v2")
    plan_v2 = _create_test_plan(ctx, 
        PlanRecord(
            plan_id="plan-v2",
            investigation_id=inv.investigation_id,
            version=2,
            plan_json=payload_v2,
            evidence_snapshot_sha256=ev_sha,
            plan_sha256=sha256_canonical_json(payload_v2),
            verification_status="PASSED",
            created_at=t2,
        )
    )

    # Approval on v1 must be invalidated automatically, and executing v1 or v2 must fail
    reloaded_v1_appr = ctx.approvals.get_by_id(appr_v1.approval_id)
    assert reloaded_v1_appr is not None and reloaded_v1_appr.invalidated_at is not None

    with pytest.raises(IntegrityViolationError):
        ctx.containment_tasks.create(
            _make_task(plan_v1.plan_id, ts=t2, suffix="v1"),
            verify_approver=lambda appr: appr.approver_id == "approver-demo",
        )
    with pytest.raises(IntegrityViolationError, match="no active approval"):
        ctx.containment_tasks.create(
            _make_task(plan_v2.plan_id, ts=t2, suffix="v2"),
            verify_approver=lambda appr: appr.approver_id == "approver-demo",
        )

    # Even if invalidated_at on v1 were cleared directly in SQL, v1 is superseded by v2
    with ctx.db.transaction() as conn:
        conn.execute(
            "UPDATE approvals SET invalidated_at = NULL WHERE approval_id = ?;",
            (appr_v1.approval_id,),
        )
    with pytest.raises(IntegrityViolationError, match="superseded"):
        ctx.containment_tasks.create(
            _make_task(plan_v1.plan_id, ts=t2, suffix="v1-reused"),
            verify_approver=lambda appr: appr.approver_id == "approver-demo",
        )


def test_containment_task_succeeds_with_valid_matching_human_approval(tmp_path: Path) -> None:
    ctx = initialize_database(StorageConfig(db_path=tmp_path / "valid_approval.db"))
    base_dt = datetime(2026, 12, 4, 12, 0, 0, tzinfo=UTC)
    t1 = base_dt.isoformat().replace("+00:00", "Z")
    t2 = (base_dt + timedelta(seconds=10)).isoformat().replace("+00:00", "Z")
    t3 = (base_dt + timedelta(seconds=20)).isoformat().replace("+00:00", "Z")

    _, inv, ev_sha = _setup_base_investigation(ctx, ts=t1)
    payload = _plan_payload("plan-approved", suffix="ok")
    plan = _create_test_plan(ctx, 
        PlanRecord(
            plan_id="plan-approved",
            investigation_id=inv.investigation_id,
            version=1,
            plan_json=payload,
            evidence_snapshot_sha256=ev_sha,
            plan_sha256=sha256_canonical_json(payload),
            verification_status="PASSED",
            created_at=t2,
        )
    )
    _submit_test_approval(
        ctx,
        plan,
        approval_id="appr-approved",
        decision=ApprovalDecision.APPROVE,
        decided_at=t3,
        approver_id="human-approver-1",
        reason="Verified batch match and quantity",
    )

    task = ctx.containment_tasks.create(
        _make_task(plan.plan_id, ts=t3, suffix="ok"),
        verify_approver=lambda appr: appr.approver_id == "human-approver-1",
    )
    persisted = ctx.containment_tasks.get_by_id(task.task_id)
    assert persisted == task


def test_concurrent_invalidation_and_containment_task_creation_preserve_invariant(
    tmp_path: Path,
) -> None:
    """Verify serialized BEGIN IMMEDIATE transactions prevent TOCTOU bypasses."""
    db_file = tmp_path / "concurrent_gate.db"
    ctx = initialize_database(StorageConfig(db_path=db_file, busy_timeout_ms=5000))
    now = utc_now_iso()
    _, inv, ev_sha = _setup_base_investigation(ctx, ts=now)
    payload = _plan_payload("plan-race", suffix="race")
    plan = _create_test_plan(ctx, 
        PlanRecord(
            plan_id="plan-race",
            investigation_id=inv.investigation_id,
            version=1,
            plan_json=payload,
            evidence_snapshot_sha256=ev_sha,
            plan_sha256=sha256_canonical_json(payload),
            verification_status="PASSED",
            created_at=now,
        )
    )
    appr = _submit_test_approval(
        ctx,
        plan,
        approval_id="appr-race",
        decision=ApprovalDecision.APPROVE,
        decided_at=now,
        approver_id="human-approver-1",
    )

    barrier = threading.Barrier(2)
    errors: list[Exception] = []
    task_created = False

    def create_task_worker() -> None:
        nonlocal task_created
        worker_ctx = StorageContext(DatabaseManager(StorageConfig(db_path=db_file)))
        barrier.wait()
        try:
            worker_ctx.containment_tasks.create(
                _make_task(plan.plan_id, ts=now, suffix="race"),
                verify_approver=lambda rec: rec.approver_id == "human-approver-1",
            )
            task_created = True
        except IntegrityViolationError:
            task_created = False
        except Exception as exc:  # pragma: no cover - unexpected failure guard
            errors.append(exc)

    def invalidate_worker() -> None:
        worker_ctx = StorageContext(DatabaseManager(StorageConfig(db_path=db_file)))
        barrier.wait()
        try:
            worker_ctx.approvals.invalidate(appr.approval_id, invalidated_at=utc_now_iso())
        except Exception as exc:  # pragma: no cover - unexpected failure guard
            errors.append(exc)

    t_create = threading.Thread(target=create_task_worker)
    t_invalidate = threading.Thread(target=invalidate_worker)
    t_create.start()
    t_invalidate.start()
    t_create.join(timeout=10)
    t_invalidate.join(timeout=10)

    assert errors == []
    final_appr = ctx.approvals.get_by_id(appr.approval_id)
    assert final_appr is not None and final_appr.invalidated_at is not None
    # Either task ran before invalidation (1 task) or after invalidation (0 tasks), never errors.
    tasks = ctx.containment_tasks.list_by_plan(plan.plan_id)
    assert len(tasks) == (1 if task_created else 0)
