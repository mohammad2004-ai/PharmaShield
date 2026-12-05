"""Security integration tests for V3: verification_status enforcement & approver authorization."""

from __future__ import annotations

import threading
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from pharmashield.config import StorageConfig
from pharmashield.domain import (
    PLAN_VERIFICATION_PASSED_STATUS,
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
from pharmashield.exceptions import ApprovalAuthorizationError, IntegrityViolationError
from pharmashield.services import (
    ActorSource,
    ApprovalGateway,
    ApprovalSubmissionContext,
    AuthorizationCheckResult,
    FailClosedApproverAuthorizer,
)
from pharmashield.storage import (
    DatabaseManager,
    StorageContext,
    _approval_grant,
    initialize_database,
)
from pharmashield.storage._approval_grant import ApprovalAuthorizationGrant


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




class _StrictSessionAuthorizer:
    """Test-only trusted authorizer validating explicit session credentials and role."""

    def __init__(self, authorized_sessions: dict[str, tuple[str, str]]) -> None:
        # Maps actor_id -> (expected_session_id, expected_credentials_token)
        self._sessions = authorized_sessions

    def verify_approver(
        self,
        *,
        request: ApprovalRequest,
        context: ApprovalSubmissionContext,
    ) -> AuthorizationCheckResult:
        entry = self._sessions.get(request.approver_id)
        if entry is None:
            return AuthorizationCheckResult(
                authorized=False,
                reason=f"Actor {request.approver_id!r} holds no approver role.",
            )
        expected_session, expected_token = entry
        if context.session_id != expected_session or context.credentials_token != expected_token:
            return AuthorizationCheckResult(
                authorized=False,
                reason="Invalid or expired human session credentials.",
            )
        return AuthorizationCheckResult(
            authorized=True,
            reason="Verified human approver session and permission.",
        )


def _seed_investigation(
    ctx: StorageContext,
    *,
    ts: str,
    suffix: str = "1",
) -> tuple[InvestigationRecord, str]:
    case = ctx.cases.create(
        CaseRecord(
            case_id=f"case-v3-{suffix}",
            title=f"V3 Security Case {suffix}",
            recall_source_id=f"FDA-V3-{suffix}",
            status=CaseStatus.AWAITING_APPROVAL,
            created_at=ts,
            updated_at=ts,
        )
    )
    source_doc = ctx.source_documents.create(
        SourceDocumentRecord(
            document_id=f"doc-v3-{suffix}",
            case_id=case.case_id,
            source_type="synthetic_csv",
            source_uri="data/scenarios/fixture.csv",
            filename="fixture.csv",
            sha256=sha256_text(f"fixture-v3-{suffix}"),
            media_type="text/csv",
            imported_at=ts,
        )
    )
    ctx.evidence_records.create(
        EvidenceRecord(
            evidence_id=f"ev-v3-{suffix}",
            case_id=case.case_id,
            document_id=source_doc.document_id,
            record_type="receipt",
            original_payload_json={"lot": "LOT-1", "qty": "10 boxes"},
            normalized_payload_json={
                "batch_id": "LOT-1", "lot": "LOT-1", "facility_id": "FAC-1",
                "quantity_text": "10", "unit": "boxes",
            },
            provenance_json={"source_label": source_doc.filename, "locator": "row:1"},
            created_at=ts,
        )
    )
    inv = ctx.investigations.create(
        InvestigationRecord(
            investigation_id=f"inv-v3-{suffix}",
            case_id=case.case_id,
            status="AWAITING_APPROVAL",
            graph_thread_id=f"thread-v3-{suffix}",
            state_version=1,
            state_json={"stage": "verification"},
            created_at=ts,
            updated_at=ts,
        )
    )
    return inv, ctx.source_documents.compute_case_evidence_snapshot_sha256(case.case_id)


def _change_v3_evidence_batch(
    ctx: StorageContext,
    batch_id: str,
    *,
    conn: Any | None = None,
) -> None:
    normalized_json = (
        '{"batch_id":"' + batch_id + '","facility_id":"FAC-1","lot":"' + batch_id
        + '","quantity_text":"10","unit":"boxes"}'
    )
    with ctx.db.transaction(conn) as tx:
        tx.execute(
            "UPDATE evidence_records SET normalized_payload_json = ? "
            "WHERE evidence_id = 'ev-v3-1';",
            (normalized_json,),
        )


def _make_plan(
    ctx: StorageContext,
    *,
    inv_id: str,
    ev_sha: str,
    verification_status: str,
    ts: str,
    plan_id: str = "plan-v3-1",
    version: int = 1,
    action_suffix: str = "1",
) -> PlanRecord:
    payload = {
        "actions": [
            {
                "action_key": f"hold:{plan_id}:{action_suffix}",
                "action_type": "HOLD_TASK",
                "target_batch_id": "LOT-1",
                "target_facility_id": "FAC-1",
                "quantity_text": "10",
                "unit": "boxes",
                "evidence_refs": [{
                    "evidence_id": "ev-v3-" + inv_id.removeprefix("inv-v3-"),
                    "document_id": "doc-v3-" + inv_id.removeprefix("inv-v3-"),
                    "record_type": "receipt",
                    "source_label": "fixture.csv",
                    "locator": "row:1",
                    "content_sha256": sha256_text(
                        "fixture-v3-" + inv_id.removeprefix("inv-v3-")
                    ),
                }],
            }
        ],
        "version": version,
    }
    return _create_test_plan(ctx,
        PlanRecord(
            plan_id=plan_id,
            investigation_id=inv_id,
            version=version,
            plan_json=payload,
            evidence_snapshot_sha256=ev_sha,
            plan_sha256=sha256_canonical_json(payload),
            verification_status=verification_status,
            created_at=ts,
        )
    )


def _make_task(plan_id: str, *, ts: str, suffix: str = "1") -> ContainmentTaskRecord:
    return ContainmentTaskRecord(
        task_id=f"task-v3-{suffix}",
        plan_id=plan_id,
        action_key=f"hold:{plan_id}:{suffix}",
        target_batch_id="LOT-1",
        target_facility_id="FAC-1",
        quantity_text="10",
        unit="boxes",
        status=TaskStatus.PENDING,
        created_at=ts,
        created_by="executor-demo",
    )


def _trusted_gateway(ctx: StorageContext) -> tuple[ApprovalGateway, ApprovalSubmissionContext]:
    authorizer = _StrictSessionAuthorizer(
        {"verified-pharmacist": ("sess-human-001", "cred-proof-xyz")}
    )
    gateway = ApprovalGateway(ctx, authorizer=authorizer)
    context = ApprovalSubmissionContext(
        actor_id="verified-pharmacist",
        actor_source=ActorSource.HUMAN_SESSION,
        session_id="sess-human-001",
        credentials_token="cred-proof-xyz",
    )
    return gateway, context


# ---------------------------------------------------------------------------
# 1 & 2 & 3. Verification status enforcement (PASSED only; FAILED/PENDING/unknown blocked)
# ---------------------------------------------------------------------------


def test_review_exploit_scenario_failed_plan_cannot_be_approved_or_executed(
    tmp_path: Path,
) -> None:
    """Reproduce V2 review exploit: FAILED plan -> APPROVE -> containment_task must fail."""
    ctx = initialize_database(StorageConfig(db_path=tmp_path / "exploit_failed.db"))
    now = utc_now_iso()
    inv, ev_sha = _seed_investigation(ctx, ts=now)
    failed_plan = _make_plan(
        ctx,
        inv_id=inv.investigation_id,
        ev_sha=ev_sha,
        verification_status="FAILED",
        ts=now,
    )

    gateway, human_ctx = _trusted_gateway(ctx)
    req = ApprovalRequest(
        approval_id="appr-failed-1",
        plan_id=failed_plan.plan_id,
        plan_sha256=failed_plan.plan_sha256,
        evidence_snapshot_sha256=failed_plan.evidence_snapshot_sha256,
        approver_id="verified-pharmacist",
        decision=ApprovalDecision.APPROVE,
    )

    with pytest.raises(IntegrityViolationError, match="verification_status"):
        gateway.submit_decision(req, context=human_ctx, decided_at=now)
    assert ctx.approvals.list_by_plan(failed_plan.plan_id) == []

    # Even if a bad APPROVE row were injected directly into SQLite, containment task stays blocked
    with ctx.db.transaction() as tx:
        tx.execute(
            """
            INSERT INTO approvals (
                approval_id, plan_id, plan_sha256, evidence_snapshot_sha256,
                approver_id, decision, reason, decided_at, invalidated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL);
            """,
            (
                "appr-forged-sql",
                failed_plan.plan_id,
                failed_plan.plan_sha256,
                failed_plan.evidence_snapshot_sha256,
                "verified-pharmacist",
                ApprovalDecision.APPROVE.value,
                None,
                now,
            ),
        )

    with pytest.raises(
        IntegrityViolationError,
        match="verification_status|no active approval|invalidated",
    ):
        ctx.containment_tasks.create(
            _make_task(failed_plan.plan_id, ts=now),
            verify_approver=lambda appr: appr.approver_id == "verified-pharmacist",
        )
    assert ctx.containment_tasks.list_by_plan(failed_plan.plan_id) == []


@pytest.mark.parametrize(
    "bad_status",
    ["FAILED", "PENDING", "UNKNOWN", "SKIPPED", "APPROVED", "ERROR", "passed", "Passed", "TRUE"],
)
def test_non_passed_verification_statuses_reject_approve_and_execution(
    tmp_path: Path,
    bad_status: str,
) -> None:
    ctx = initialize_database(StorageConfig(db_path=tmp_path / "status_check.db"))
    now = utc_now_iso()
    inv, ev_sha = _seed_investigation(ctx, ts=now)
    plan = _make_plan(
        ctx,
        inv_id=inv.investigation_id,
        ev_sha=ev_sha,
        verification_status=bad_status,
        ts=now,
    )
    gateway, human_ctx = _trusted_gateway(ctx)

    with pytest.raises(IntegrityViolationError, match="verification_status"):
        gateway.submit_decision(
            ApprovalRequest(
                approval_id="appr-bad-status",
                plan_id=plan.plan_id,
                plan_sha256=plan.plan_sha256,
                evidence_snapshot_sha256=plan.evidence_snapshot_sha256,
                approver_id="verified-pharmacist",
                decision=ApprovalDecision.APPROVE,
            ),
            context=human_ctx,
            decided_at=now,
        )
    assert ctx.approvals.list_by_plan(plan.plan_id) == []

    # Direct containment task attempt also fails
    with pytest.raises(IntegrityViolationError, match="no active approval|invalidated"):
        ctx.containment_tasks.create(
            _make_task(plan.plan_id, ts=now),
            verify_approver=lambda appr: appr.approver_id == "verified-pharmacist",
        )
    assert ctx.containment_tasks.list_by_plan(plan.plan_id) == []


def test_only_passed_plan_with_authorized_human_approve_allows_task_creation(
    tmp_path: Path,
) -> None:
    ctx = initialize_database(StorageConfig(db_path=tmp_path / "passed_ok.db"))
    now = utc_now_iso()
    inv, ev_sha = _seed_investigation(ctx, ts=now)

    # Start as PENDING -> reject APPROVE; then transition to PASSED -> accept end-to-end
    plan = _make_plan(
        ctx,
        inv_id=inv.investigation_id,
        ev_sha=ev_sha,
        verification_status="PENDING",
        ts=now,
    )
    gateway, human_ctx = _trusted_gateway(ctx)

    # Authorized human may record REJECT or REQUEST_MORE_EVIDENCE on a non-PASSED plan,
    # but it must never allow containment task creation.
    req_more = gateway.submit_decision(
        ApprovalRequest(
            approval_id="appr-req-more",
            plan_id=plan.plan_id,
            plan_sha256=plan.plan_sha256,
            evidence_snapshot_sha256=plan.evidence_snapshot_sha256,
            approver_id="verified-pharmacist",
            decision=ApprovalDecision.REQUEST_MORE_EVIDENCE,
            reason="Awaiting verification pass",
        ),
        context=human_ctx,
        decided_at=now,
    )
    assert req_more.decision == ApprovalDecision.REQUEST_MORE_EVIDENCE

    # Approve before verification passes must fail
    with pytest.raises(IntegrityViolationError, match="verification_status"):
        gateway.submit_decision(
            ApprovalRequest(
                approval_id="appr-premature",
                plan_id=plan.plan_id,
                plan_sha256=plan.plan_sha256,
                evidence_snapshot_sha256=plan.evidence_snapshot_sha256,
                approver_id="verified-pharmacist",
                decision=ApprovalDecision.APPROVE,
            ),
            context=human_ctx,
            decided_at=now,
        )

    # Update verification_status to exact PASSED
    verification = ctx.verification.verify_plan(plan.plan_id)
    assert verification.result == PLAN_VERIFICATION_PASSED_STATUS
    passed_plan = ctx.plans.get_by_id(plan.plan_id)
    assert passed_plan is not None
    assert passed_plan.verification_status == "PASSED"

    appr = gateway.submit_decision(
        ApprovalRequest(
            approval_id="appr-passed-ok",
            plan_id=passed_plan.plan_id,
            plan_sha256=passed_plan.plan_sha256,
            evidence_snapshot_sha256=passed_plan.evidence_snapshot_sha256,
            approver_id="verified-pharmacist",
            decision=ApprovalDecision.APPROVE,
            reason="Deterministic checks passed",
        ),
        context=human_ctx,
        decided_at=now,
    )
    task = ctx.containment_tasks.create(
        _make_task(passed_plan.plan_id, ts=now),
        verify_approver=lambda record: record.approver_id == "verified-pharmacist",
    )
    assert ctx.approvals.get_by_id(appr.approval_id) == appr
    assert ctx.containment_tasks.get_by_id(task.task_id) == task


def test_plan_transition_from_passed_to_failed_invalidates_approval_and_blocks_task(
    tmp_path: Path,
) -> None:
    ctx = initialize_database(StorageConfig(db_path=tmp_path / "passed_to_failed.db"))
    now = utc_now_iso()
    inv, ev_sha = _seed_investigation(ctx, ts=now)
    plan = _make_plan(
        ctx,
        inv_id=inv.investigation_id,
        ev_sha=ev_sha,
        verification_status="PASSED",
        ts=now,
        action_suffix="revoked-role",
    )
    gateway, human_ctx = _trusted_gateway(ctx)
    appr = gateway.submit_decision(
        ApprovalRequest(
            approval_id="appr-valid-1",
            plan_id=plan.plan_id,
            plan_sha256=plan.plan_sha256,
            evidence_snapshot_sha256=plan.evidence_snapshot_sha256,
            approver_id="verified-pharmacist",
            decision=ApprovalDecision.APPROVE,
        ),
        context=human_ctx,
        decided_at=now,
    )

    # A source change makes deterministic verification fail and invalidates approval.
    _change_v3_evidence_batch(ctx, "LOT-CHANGED")
    failed_verification = ctx.verification.verify_plan(plan.plan_id)
    assert failed_verification.result == "FAILED"
    reloaded = ctx.approvals.get_by_id(appr.approval_id)
    assert reloaded is not None and reloaded.invalidated_at is not None

    with pytest.raises(IntegrityViolationError, match="no active approval|invalidated"):
        ctx.containment_tasks.create(
            _make_task(plan.plan_id, ts=now, suffix="after-fail"),
            verify_approver=lambda record: record.approver_id == "verified-pharmacist",
        )
    assert ctx.containment_tasks.list_by_plan(plan.plan_id) == []

    # Restore the evidence and re-verify; the previous approval remains invalidated.
    _change_v3_evidence_batch(ctx, "LOT-1")
    verification = ctx.verification.verify_plan(plan.plan_id)
    assert verification.result == "PASSED"
    with pytest.raises(IntegrityViolationError, match="invalidated"):
        ctx.containment_tasks.create(
            _make_task(plan.plan_id, ts=now, suffix="revive-attempt"),
            verify_approver=lambda record: record.approver_id == "verified-pharmacist",
        )

    # Direct SQL cannot forge a status transition without a new matching attestation.
    with pytest.raises(Exception, match="latest verification attestation"):
        with ctx.db.transaction() as tx:
            tx.execute(
                "UPDATE plans SET verification_status = 'FAILED' WHERE plan_id = ?;",
                (plan.plan_id,),
            )
    with ctx.db.transaction() as tx:
        tx.execute(
            "UPDATE approvals SET invalidated_at = NULL WHERE approval_id = ?;",
            (appr.approval_id,),
        )
        tx.execute(
            "UPDATE evidence_records SET normalized_payload_json = ? "
            "WHERE evidence_id = 'ev-v3-1';",
            ('{"batch_id":"LOT-CHANGED","facility_id":"FAC-1","lot":"LOT-CHANGED",'
             '"quantity_text":"10","unit":"boxes"}',),
        )
    with pytest.raises(IntegrityViolationError, match="rebuilt case evidence snapshot hash"):
        ctx.containment_tasks.create(
            _make_task(plan.plan_id, ts=now, suffix="sql-flip"),
            verify_approver=lambda record: record.approver_id == "verified-pharmacist",
        )


def test_toctou_and_concurrent_verification_downgrade_cannot_bypass_task_gate(
    tmp_path: Path,
) -> None:
    """Verify verify_execution_approval + concurrent FAILED transition blocks bypass."""
    db_file = tmp_path / "toctou_verif.db"
    ctx = initialize_database(StorageConfig(db_path=db_file, busy_timeout_ms=5000))
    now = utc_now_iso()
    inv, ev_sha = _seed_investigation(ctx, ts=now)
    plan = _make_plan(
        ctx,
        inv_id=inv.investigation_id,
        ev_sha=ev_sha,
        verification_status="PASSED",
        ts=now,
        action_suffix="race-tx",
    )
    gateway, human_ctx = _trusted_gateway(ctx)
    appr = gateway.submit_decision(
        ApprovalRequest(
            approval_id="appr-race-verif",
            plan_id=plan.plan_id,
            plan_sha256=plan.plan_sha256,
            evidence_snapshot_sha256=plan.evidence_snapshot_sha256,
            approver_id="verified-pharmacist",
            decision=ApprovalDecision.APPROVE,
        ),
        context=human_ctx,
        decided_at=now,
    )

    # Sequential TOCTOU simulation: standalone check passes, then status flips before create()
    checked = ctx.approvals.verify_execution_approval(
        plan.plan_id,
        verify_approver=lambda record: record.approver_id == "verified-pharmacist",
    )
    assert checked.approval_id == appr.approval_id
    _change_v3_evidence_batch(ctx, "LOT-CHANGED")
    failed_verification = ctx.verification.verify_plan(plan.plan_id)
    assert failed_verification.result == "FAILED"
    with pytest.raises(IntegrityViolationError, match="no active approval|invalidated"):
        ctx.containment_tasks.create(
            _make_task(plan.plan_id, ts=now, suffix="seq-toctou"),
            verify_approver=lambda record: record.approver_id == "verified-pharmacist",
        )
    assert ctx.containment_tasks.list_by_plan(plan.plan_id) == []

    # Restore evidence and obtain a new PASSED attestation before re-approval.
    _change_v3_evidence_batch(ctx, "LOT-1")
    passed_again = ctx.verification.verify_plan(plan.plan_id)
    assert passed_again.result == "PASSED"
    appr2 = gateway.submit_decision(
        ApprovalRequest(
            approval_id="appr-race-verif-2",
            plan_id=plan.plan_id,
            plan_sha256=plan.plan_sha256,
            evidence_snapshot_sha256=plan.evidence_snapshot_sha256,
            approver_id="verified-pharmacist",
            decision=ApprovalDecision.APPROVE,
        ),
        context=human_ctx,
        decided_at=utc_now_iso(),
    )

    barrier = threading.Barrier(2)
    unexpected_errors: list[Exception] = []
    created_during_race = False

    def create_worker() -> None:
        nonlocal created_during_race
        worker_ctx = StorageContext(DatabaseManager(StorageConfig(db_path=db_file)))
        barrier.wait()
        try:
            worker_ctx.containment_tasks.create(
                _make_task(plan.plan_id, ts=now, suffix="race-tx"),
                verify_approver=lambda record: record.approver_id == "verified-pharmacist",
            )
            created_during_race = True
        except IntegrityViolationError:
            created_during_race = False
        except Exception as exc:  # pragma: no cover
            unexpected_errors.append(exc)

    def fail_worker() -> None:
        worker_ctx = StorageContext(DatabaseManager(StorageConfig(db_path=db_file)))
        barrier.wait()
        try:
            with worker_ctx.db.transaction() as tx:
                _change_v3_evidence_batch(worker_ctx, "LOT-CHANGED", conn=tx)
                result = worker_ctx.verification.verify_plan(plan.plan_id, conn=tx)
                assert result.result == "FAILED"
        except Exception as exc:  # pragma: no cover
            unexpected_errors.append(exc)

    t1 = threading.Thread(target=create_worker)
    t2 = threading.Thread(target=fail_worker)
    t1.start()
    t2.start()
    t1.join(timeout=10)
    t2.join(timeout=10)

    assert unexpected_errors == []
    final_plan = ctx.plans.get_by_id(plan.plan_id)
    final_appr = ctx.approvals.get_by_id(appr2.approval_id)
    assert final_plan is not None and final_plan.verification_status == "FAILED"
    assert final_appr is not None and final_appr.invalidated_at is not None
    expected_count = 1 if created_during_race else 0
    assert len(ctx.containment_tasks.list_by_plan(plan.plan_id)) == expected_count

    # Regardless of race outcome, NO further tasks may ever succeed after FAILED
    with pytest.raises(IntegrityViolationError, match="no active approval|invalidated"):
        ctx.containment_tasks.create(
            _make_task(plan.plan_id, ts=now, suffix="after-race"),
            verify_approver=lambda record: record.approver_id == "verified-pharmacist",
        )


# ---------------------------------------------------------------------------
# 4, 5, 6, 7. Approver Authorization, Gateway Enforcement, Random ID, and LLM Blocks
# ---------------------------------------------------------------------------


def test_default_approval_gateway_fails_closed_when_auth_absent(tmp_path: Path) -> None:
    ctx = initialize_database(StorageConfig(db_path=tmp_path / "fail_closed.db"))
    now = utc_now_iso()
    inv, ev_sha = _seed_investigation(ctx, ts=now)
    plan = _make_plan(
        ctx,
        inv_id=inv.investigation_id,
        ev_sha=ev_sha,
        verification_status="PASSED",
        ts=now,
        action_suffix="revoked-role",
    )

    # Default ApprovalGateway(ctx) must instantiate FailClosedApproverAuthorizer and reject
    default_gateway = ApprovalGateway(ctx)
    assert isinstance(default_gateway._authorizer, FailClosedApproverAuthorizer)

    req = ApprovalRequest(
        approval_id="appr-default-fail",
        plan_id=plan.plan_id,
        plan_sha256=plan.plan_sha256,
        evidence_snapshot_sha256=plan.evidence_snapshot_sha256,
        approver_id="anyone",
        decision=ApprovalDecision.APPROVE,
    )
    with pytest.raises(ApprovalAuthorizationError, match="Fail-closed"):
        default_gateway.submit_decision(
            req,
            context=ApprovalSubmissionContext(
                actor_id="anyone",
                actor_source=ActorSource.HUMAN_SESSION,
                session_id="any-session",
            ),
            decided_at=now,
        )

    # Missing context or empty session/actor must also fail closed
    gateway, _ = _trusted_gateway(ctx)
    with pytest.raises(
        ApprovalAuthorizationError,
        match="Missing trusted ApprovalSubmissionContext",
    ):
        gateway.submit_decision(req, context=None, decided_at=now)

    with pytest.raises(ApprovalAuthorizationError, match="HUMAN_SESSION"):
        gateway.submit_decision(req, context=ApprovalSubmissionContext(), decided_at=now)

    with pytest.raises(ApprovalAuthorizationError, match="session_id"):
        gateway.submit_decision(
            req,
            context=ApprovalSubmissionContext(
                actor_id="verified-pharmacist",
                actor_source=ActorSource.HUMAN_SESSION,
                session_id="   ",
            ),
            decided_at=now,
        )
    assert ctx.approvals.list_by_plan(plan.plan_id) == []


def test_direct_repository_bypass_and_forged_or_replayed_grants_are_rejected(
    tmp_path: Path,
) -> None:
    ctx = initialize_database(StorageConfig(db_path=tmp_path / "bypass_blocked.db"))
    now = utc_now_iso()
    inv, ev_sha = _seed_investigation(ctx, ts=now)
    plan = _make_plan(
        ctx,
        inv_id=inv.investigation_id,
        ev_sha=ev_sha,
        verification_status="PASSED",
        ts=now,
        action_suffix="revoked-role",
    )

    rec = ApprovalRecord(
        approval_id="appr-direct-bypass",
        plan_id=plan.plan_id,
        plan_sha256=plan.plan_sha256,
        evidence_snapshot_sha256=plan.evidence_snapshot_sha256,
        approver_id="random-approver",
        decision=ApprovalDecision.APPROVE,
        decided_at=now,
    )

    # Direct call to ApprovalRepository.create() bypassing ApprovalGateway fails closed
    with pytest.raises(ApprovalAuthorizationError, match="ApprovalGateway"):
        ctx.approvals.create(rec)

    # Forged grants / raw values fail
    for forged in ("authorized", True, {"authorized": True}, object()):
        with pytest.raises(ApprovalAuthorizationError, match="ApprovalGateway"):
            ctx.approvals.create(rec, authorization_grant=forged)

    # Standalone issue/claim helpers must not exist on _approval_grant
    assert not hasattr(_approval_grant, "issue_gateway_approval_grant")
    assert not hasattr(_approval_grant, "claim_gateway_grant_issuer")

    # Direct instantiation of ApprovalAuthorizationGrant outside vault fails
    with pytest.raises(ApprovalAuthorizationError, match="cannot be instantiated"):
        ApprovalAuthorizationGrant(
            grant_id="g1",
            nonce="n",
            signature="s",
            issued_at=now,
            record=rec,
            _seal=b"fake-seal",
        )

    # Capture a genuine grant from an authorized gateway path before consuming it
    gateway, human_ctx = _trusted_gateway(ctx)
    captured_grant: ApprovalAuthorizationGrant | None = None
    orig_create = ctx.approvals.create

    class _GrantCapturedAbort(Exception):
        pass

    def _intercept_create(
        record: ApprovalRecord,
        *,
        authorization_grant: object | None = None,
        conn: object | None = None,
    ) -> ApprovalRecord:
        nonlocal captured_grant
        assert isinstance(authorization_grant, ApprovalAuthorizationGrant)
        captured_grant = authorization_grant
        raise _GrantCapturedAbort

    ctx.approvals.create = _intercept_create  # type: ignore[method-assign]
    with pytest.raises(_GrantCapturedAbort):
        gateway.submit_decision(
            ApprovalRequest(
                approval_id="appr-real-req",
                plan_id=plan.plan_id,
                plan_sha256=plan.plan_sha256,
                evidence_snapshot_sha256=plan.evidence_snapshot_sha256,
                approver_id="verified-pharmacist",
                decision=ApprovalDecision.APPROVE,
            ),
            context=human_ctx,
            decided_at=now,
        )
    ctx.approvals.create = orig_create  # type: ignore[method-assign]
    assert captured_grant is not None
    # Note: submit_decision's finally already cleaned up the aborted grant nonce
    with pytest.raises(ApprovalAuthorizationError, match="already been consumed"):
        ctx.approvals.create(rec, authorization_grant=captured_grant)
    assert ctx.approvals.list_by_plan(plan.plan_id) == []


def test_random_approver_id_and_actor_spoofing_are_rejected(tmp_path: Path) -> None:
    ctx = initialize_database(StorageConfig(db_path=tmp_path / "random_id.db"))
    now = utc_now_iso()
    inv, ev_sha = _seed_investigation(ctx, ts=now)
    plan = _make_plan(
        ctx,
        inv_id=inv.investigation_id,
        ev_sha=ev_sha,
        verification_status="PASSED",
        ts=now,
        action_suffix="revoked-role",
    )
    gateway, _ = _trusted_gateway(ctx)

    # Arbitrary non-empty approver_id not holding authorization fails
    with pytest.raises(ApprovalAuthorizationError, match="not authorized"):
        gateway.submit_decision(
            ApprovalRequest(
                approval_id="appr-rand",
                plan_id=plan.plan_id,
                plan_sha256=plan.plan_sha256,
                evidence_snapshot_sha256=plan.evidence_snapshot_sha256,
                approver_id="random-user-9999",
                decision=ApprovalDecision.APPROVE,
            ),
            context=ApprovalSubmissionContext(
                actor_id="random-user-9999",
                actor_source=ActorSource.HUMAN_SESSION,
                session_id="sess-human-001",
                credentials_token="cred-proof-xyz",
            ),
            decided_at=now,
        )

    # Wrong credentials for an otherwise known approver_id fails
    with pytest.raises(ApprovalAuthorizationError, match="not authorized"):
        gateway.submit_decision(
            ApprovalRequest(
                approval_id="appr-bad-token",
                plan_id=plan.plan_id,
                plan_sha256=plan.plan_sha256,
                evidence_snapshot_sha256=plan.evidence_snapshot_sha256,
                approver_id="verified-pharmacist",
                decision=ApprovalDecision.APPROVE,
            ),
            context=ApprovalSubmissionContext(
                actor_id="verified-pharmacist",
                actor_source=ActorSource.HUMAN_SESSION,
                session_id="sess-human-001",
                credentials_token="wrong-token",
            ),
            decided_at=now,
        )

    # Spoofing request.approver_id different from authenticated context.actor_id fails
    with pytest.raises(ApprovalAuthorizationError, match="does not match"):
        gateway.submit_decision(
            ApprovalRequest(
                approval_id="appr-spoof",
                plan_id=plan.plan_id,
                plan_sha256=plan.plan_sha256,
                evidence_snapshot_sha256=plan.evidence_snapshot_sha256,
                approver_id="verified-pharmacist",
                decision=ApprovalDecision.APPROVE,
            ),
            context=ApprovalSubmissionContext(
                actor_id="unprivileged-operator",
                actor_source=ActorSource.HUMAN_SESSION,
                session_id="sess-human-001",
                credentials_token="cred-proof-xyz",
            ),
            decided_at=now,
        )
    assert ctx.approvals.list_by_plan(plan.plan_id) == []


@pytest.mark.parametrize(
    "untrusted_source",
    [ActorSource.LLM_AGENT, ActorSource.AUTOMATED_SYSTEM, ActorSource.UNTRUSTED_INPUT],
)
def test_llm_and_untrusted_actor_sources_cannot_create_approvals_even_with_permissive_policy(
    tmp_path: Path,
    untrusted_source: ActorSource,
) -> None:
    """Gateway hard-blocks non-human sources before consulting any authorizer."""
    ctx = initialize_database(StorageConfig(db_path=tmp_path / "llm_blocked.db"))
    now = utc_now_iso()
    inv, ev_sha = _seed_investigation(ctx, ts=now)
    plan = _make_plan(
        ctx,
        inv_id=inv.investigation_id,
        ev_sha=ev_sha,
        verification_status="PASSED",
        ts=now,
        action_suffix="revoked-role",
    )

    class _MisconfiguredPermissiveAuthorizer:
        def verify_approver(
            self,
            *,
            request: ApprovalRequest,
            context: ApprovalSubmissionContext,
        ) -> AuthorizationCheckResult:
            return AuthorizationCheckResult(authorized=True, reason="Should never override gateway")

    gateway = ApprovalGateway(ctx, authorizer=_MisconfiguredPermissiveAuthorizer())
    with pytest.raises(ApprovalAuthorizationError, match="Untrusted actor_source"):
        gateway.submit_decision(
            ApprovalRequest(
                approval_id="appr-llm",
                plan_id=plan.plan_id,
                plan_sha256=plan.plan_sha256,
                evidence_snapshot_sha256=plan.evidence_snapshot_sha256,
                approver_id="local-ollama-agent",
                decision=ApprovalDecision.APPROVE,
            ),
            context=ApprovalSubmissionContext(
                actor_id="local-ollama-agent",
                actor_source=untrusted_source,
                session_id="agent-thread-1",
                credentials_token="any",
            ),
            decided_at=now,
        )

    # Extra injected fields from LLM JSON payloads must also fail schema boundary
    with pytest.raises(ValidationError):
        ApprovalRequest(
            approval_id="appr-llm-extra",
            plan_id=plan.plan_id,
            plan_sha256=plan.plan_sha256,
            evidence_snapshot_sha256=plan.evidence_snapshot_sha256,
            approver_id="local-ollama-agent",
            decision=ApprovalDecision.APPROVE,
            authorized=True,  # type: ignore[call-arg]
        )
    assert ctx.approvals.list_by_plan(plan.plan_id) == []


def test_execution_time_verify_approver_callback_blocks_revoked_actor_role(
    tmp_path: Path,
) -> None:
    ctx = initialize_database(StorageConfig(db_path=tmp_path / "live_role.db"))
    now = utc_now_iso()
    inv, ev_sha = _seed_investigation(ctx, ts=now)
    plan = _make_plan(
        ctx,
        inv_id=inv.investigation_id,
        ev_sha=ev_sha,
        verification_status="PASSED",
        ts=now,
        action_suffix="revoked-role",
    )
    gateway, human_ctx = _trusted_gateway(ctx)

    gateway.submit_decision(
        ApprovalRequest(
            approval_id="appr-live-check",
            plan_id=plan.plan_id,
            plan_sha256=plan.plan_sha256,
            evidence_snapshot_sha256=plan.evidence_snapshot_sha256,
            approver_id="verified-pharmacist",
            decision=ApprovalDecision.APPROVE,
        ),
        context=human_ctx,
        decided_at=now,
    )

    active_approvers: set[str] = set()  # Role revoked prior to containment task execution
    with pytest.raises(
        ApprovalAuthorizationError,
        match="failed live execution-time authorization",
    ):
        ctx.containment_tasks.create(
            _make_task(plan.plan_id, ts=now, suffix="revoked-role"),
            verify_approver=lambda appr: appr.approver_id in active_approvers,
        )
    assert ctx.containment_tasks.list_by_plan(plan.plan_id) == []
