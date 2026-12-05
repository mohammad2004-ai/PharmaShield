"""V4 security tests: mandatory live execution approver check & closed grant issuance."""

from __future__ import annotations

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
from pharmashield.exceptions import ApprovalAuthorizationError, IntegrityViolationError
from pharmashield.services import (
    ActorSource,
    ApprovalGateway,
    ApprovalSubmissionContext,
    AuthorizationCheckResult,
    FailClosedExecutionApproverVerifier,
)
from pharmashield.storage import StorageContext, initialize_database
from pharmashield.storage import _approval_grant as approval_grant_module
from pharmashield.storage._approval_grant import (
    ApprovalAuthorizationGrant,
    execute_verified_gateway_approval,
)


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




class _RoleRegistryAuthorizer:
    """Test application session/role store supporting both approval-time & live checks."""

    def __init__(self, active_approvers: dict[str, tuple[str, str]]) -> None:
        self.active_approvers = active_approvers

    def verify_approver(
        self,
        *,
        request: ApprovalRequest,
        context: ApprovalSubmissionContext,
    ) -> AuthorizationCheckResult:
        entry = self.active_approvers.get(request.approver_id)
        if entry is None:
            return AuthorizationCheckResult(authorized=False, reason="Approver role absent.")
        expected_sess, expected_tok = entry
        if context.session_id != expected_sess or context.credentials_token != expected_tok:
            return AuthorizationCheckResult(authorized=False, reason="Session credentials invalid.")
        return AuthorizationCheckResult(authorized=True, reason="Verified active approver.")

    def is_approver_currently_authorized(self, approval: ApprovalRecord) -> bool:
        return approval.approver_id in self.active_approvers


def _seed_approved_passed_plan(
    ctx: StorageContext,
    *,
    ts: str,
    approver_id: str = "pharmacist-alice",
    suffix: str = "1",
) -> tuple[CaseRecord, InvestigationRecord, PlanRecord, ApprovalRecord, _RoleRegistryAuthorizer]:
    case = ctx.cases.create(
        CaseRecord(
            case_id=f"case-v4-{suffix}",
            title=f"V4 Case {suffix}",
            recall_source_id=f"FDA-V4-{suffix}",
            status=CaseStatus.AWAITING_APPROVAL,
            created_at=ts,
            updated_at=ts,
        )
    )
    source_doc = ctx.source_documents.create(
        SourceDocumentRecord(
            document_id=f"doc-v4-{suffix}",
            case_id=case.case_id,
            source_type="synthetic_csv",
            source_uri="data/scenarios/fixture.csv",
            filename="fixture.csv",
            sha256=sha256_text(f"fixture-v4-{suffix}"),
            media_type="text/csv",
            imported_at=ts,
        )
    )
    ctx.evidence_records.create(
        EvidenceRecord(
            evidence_id=f"ev-v4-{suffix}",
            case_id=case.case_id,
            document_id=source_doc.document_id,
            record_type="receipt",
            original_payload_json={"lot": "LOT-1", "qty": "25 boxes"},
            normalized_payload_json={
                "batch_id": "LOT-1", "lot": "LOT-1", "facility_id": "FAC-1",
                "quantity_text": "25", "unit": "boxes",
            },
            provenance_json={"source_label": source_doc.filename, "locator": "row:1"},
            created_at=ts,
        )
    )
    inv = ctx.investigations.create(
        InvestigationRecord(
            investigation_id=f"inv-v4-{suffix}",
            case_id=case.case_id,
            status="AWAITING_APPROVAL",
            graph_thread_id=f"thread-v4-{suffix}",
            state_version=1,
            state_json={"stage": "ready"},
            created_at=ts,
            updated_at=ts,
        )
    )
    payload = {
        "actions": [
            {
                "action_key": f"hold:plan-v4-{suffix}:1",
                "action_type": "HOLD_TASK",
                "target_batch_id": "LOT-1",
                "target_facility_id": "FAC-1",
                "quantity_text": "25",
                "unit": "boxes",
                "evidence_refs": [{
                    "evidence_id": "ev-v4-" + suffix,
                    "document_id": "doc-v4-" + suffix,
                    "record_type": "receipt",
                    "source_label": "fixture.csv",
                    "locator": "row:1",
                    "content_sha256": sha256_text(f"fixture-v4-{suffix}"),
                }],
            }
        ]
    }
    plan = _create_test_plan(ctx, 
        PlanRecord(
            plan_id=f"plan-v4-{suffix}",
            investigation_id=inv.investigation_id,
            version=1,
            plan_json=payload,
            evidence_snapshot_sha256=ctx.source_documents.compute_case_evidence_snapshot_sha256(
                case.case_id
            ),
            plan_sha256=sha256_canonical_json(payload),
            verification_status="PASSED",
            created_at=ts,
        )
    )
    registry = _RoleRegistryAuthorizer({approver_id: ("sess-alice", "tok-alice")})
    gateway = ApprovalGateway(ctx, authorizer=registry)
    appr = gateway.submit_decision(
        ApprovalRequest(
            approval_id=f"appr-v4-{suffix}",
            plan_id=plan.plan_id,
            plan_sha256=plan.plan_sha256,
            evidence_snapshot_sha256=plan.evidence_snapshot_sha256,
            approver_id=approver_id,
            decision=ApprovalDecision.APPROVE,
            reason="Verified batch & quantities",
        ),
        context=ApprovalSubmissionContext(
            actor_id=approver_id,
            actor_source=ActorSource.HUMAN_SESSION,
            session_id="sess-alice",
            credentials_token="tok-alice",
        ),
        decided_at=ts,
    )
    return case, inv, plan, appr, registry


def _make_task(
    plan_id: str,
    *,
    ts: str,
    suffix: str = "1",
    action_suffix: str = "1",
) -> ContainmentTaskRecord:
    return ContainmentTaskRecord(
        task_id=f"task-v4-{suffix}",
        plan_id=plan_id,
        action_key=f"hold:{plan_id}:{action_suffix}",
        target_batch_id="LOT-1",
        target_facility_id="FAC-1",
        quantity_text="25",
        unit="boxes",
        status=TaskStatus.PENDING,
        created_at=ts,
        created_by="executor-demo",
    )


# ---------------------------------------------------------------------------
# Issue 1 Tests (1-8): Mandatory live approver re-verification at execution
# ---------------------------------------------------------------------------


def test_1_to_4_missing_false_none_or_raising_verifier_fails_closed(tmp_path: Path) -> None:
    ctx = initialize_database(StorageConfig(db_path=tmp_path / "exec_verifier.db"))
    now = utc_now_iso()
    _, _, plan, _, _ = _seed_approved_passed_plan(ctx, ts=now)

    # 1. Omitting verify_approver / passing None must fail closed on both repo methods
    with pytest.raises(ApprovalAuthorizationError, match="mandatory"):
        ctx.approvals.verify_execution_approval(plan.plan_id)
    with pytest.raises(ApprovalAuthorizationError, match="mandatory"):
        ctx.approvals.verify_execution_approval(plan.plan_id, verify_approver=None)
    with pytest.raises(ApprovalAuthorizationError, match="mandatory"):
        ctx.containment_tasks.create(_make_task(plan.plan_id, ts=now, suffix="missing"))

    # Default FailClosedExecutionApproverVerifier must also reject
    with pytest.raises(ApprovalAuthorizationError, match="failed live execution-time"):
        ctx.containment_tasks.create(
            _make_task(plan.plan_id, ts=now, suffix="default-fc"),
            verify_approver=FailClosedExecutionApproverVerifier(),
        )

    # 2. Verifier returning False must reject
    with pytest.raises(ApprovalAuthorizationError, match="failed live execution-time"):
        ctx.containment_tasks.create(
            _make_task(plan.plan_id, ts=now, suffix="false"),
            verify_approver=lambda _appr: False,
        )

    # 3. Verifier returning None or non-bool truthy values must reject (strict `is True`)
    for bad_return in (None, 1, "yes", ["ok"]):
        with pytest.raises(ApprovalAuthorizationError, match="failed live execution-time"):
            ctx.containment_tasks.create(
                _make_task(plan.plan_id, ts=now, suffix="nonbool"),
                verify_approver=lambda _appr, ret=bad_return: ret,  # type: ignore[arg-type]
            )

    # 4. Verifier raising an exception must reject cleanly without creating a task
    def _exploding_verifier(_appr: ApprovalRecord) -> bool:
        raise RuntimeError("Identity service unavailable")

    with pytest.raises(ApprovalAuthorizationError, match="Identity service unavailable"):
        ctx.containment_tasks.create(
            _make_task(plan.plan_id, ts=now, suffix="raises"),
            verify_approver=_exploding_verifier,
        )

    assert ctx.containment_tasks.list_by_plan(plan.plan_id) == []


def test_5_and_6_revoked_approver_rejected_while_active_approver_accepted(
    tmp_path: Path,
) -> None:
    ctx = initialize_database(StorageConfig(db_path=tmp_path / "live_role_state.db"))
    now = utc_now_iso()
    _, _, plan, _, registry = _seed_approved_passed_plan(ctx, ts=now)

    # 5. Approver loses role AFTER approval -> task creation must be blocked
    registry.active_approvers.pop("pharmacist-alice")
    with pytest.raises(ApprovalAuthorizationError, match="failed live execution-time"):
        ctx.containment_tasks.create(
            _make_task(plan.plan_id, ts=now, suffix="revoked"),
            verify_approver=registry,
        )
    assert ctx.containment_tasks.list_by_plan(plan.plan_id) == []

    # 6. Approver retains active role -> task creation succeeds and persists
    registry.active_approvers["pharmacist-alice"] = ("sess-alice", "tok-alice")
    task = ctx.containment_tasks.create(
        _make_task(plan.plan_id, ts=now, suffix="active"),
        verify_approver=registry,
    )
    assert ctx.containment_tasks.get_by_id(task.task_id) == task


def test_7_and_8_failed_reverification_leaves_no_partial_row_and_blocks_direct_repo(
    tmp_path: Path,
) -> None:
    db_file = tmp_path / "no_partial.db"
    ctx = initialize_database(StorageConfig(db_path=db_file))
    now = utc_now_iso()
    _, _, plan, _, _ = _seed_approved_passed_plan(ctx, ts=now)

    # 7. Inside an explicit transaction where task creation fails live auth check -> no partial row
    with pytest.raises(ApprovalAuthorizationError):
        ctx.containment_tasks.create(
            _make_task(plan.plan_id, ts=now, suffix="partial-check"),
            verify_approver=lambda _appr: False,
        )

    # 8. Calling Repository directly without verify_approver cannot bypass live auth
    with pytest.raises(ApprovalAuthorizationError):
        ctx.containment_tasks.create(_make_task(plan.plan_id, ts=now, suffix="direct-repo"))

    # Verify via a fresh StorageContext connection that 0 containment_tasks were persisted
    fresh_ctx = StorageContext(ctx.db)
    assert fresh_ctx.containment_tasks.list_by_plan(plan.plan_id) == []


# ---------------------------------------------------------------------------
# Issue 2 Tests (9-17): Closed grant issuance, immutability, binding & single-use
# ---------------------------------------------------------------------------


def _seed_passed_plan_for_grant_tests(
    ctx: StorageContext,
    *,
    ts: str,
    suffix: str = "g1",
) -> tuple[CaseRecord, InvestigationRecord, PlanRecord, ApprovalGateway, ApprovalSubmissionContext]:
    case = ctx.cases.create(
        CaseRecord(
            case_id=f"case-{suffix}",
            title=f"Grant Test {suffix}",
            recall_source_id=f"FDA-{suffix}",
            status=CaseStatus.AWAITING_APPROVAL,
            created_at=ts,
            updated_at=ts,
        )
    )
    source_doc = ctx.source_documents.create(
        SourceDocumentRecord(
            document_id=f"doc-{suffix}",
            case_id=case.case_id,
            source_type="synthetic_csv",
            source_uri="data/scenarios/synth.csv",
            filename="synth.csv",
            sha256=sha256_text(f"synth-document-{suffix}"),
            media_type="text/csv",
            imported_at=ts,
        )
    )
    evidence = ctx.evidence_records.create(
        EvidenceRecord(
            evidence_id=f"ev-{suffix}",
            case_id=case.case_id,
            document_id=source_doc.document_id,
            record_type="inventory_balance",
            original_payload_json={"lot": "LOT-1", "qty": "25 boxes"},
            normalized_payload_json={
                "batch_id": "LOT-1", "lot": "LOT-1", "facility_id": "FAC-1",
                "quantity_text": "25", "unit": "boxes",
            },
            provenance_json={"source_label": source_doc.filename, "locator": "row:1"},
            created_at=ts,
        )
    )
    inv = ctx.investigations.create(
        InvestigationRecord(
            investigation_id=f"inv-{suffix}",
            case_id=case.case_id,
            status="AWAITING_APPROVAL",
            graph_thread_id=f"thread-{suffix}",
            state_version=1,
            state_json={"stage": "verify"},
            created_at=ts,
            updated_at=ts,
        )
    )
    payload = {
        "actions": [
            {
                "action_key": f"hold:plan-{suffix}:1",
                "action_type": "HOLD_TASK",
                "target_batch_id": "LOT-1",
                "target_facility_id": "FAC-1",
                "quantity_text": "25",
                "unit": "boxes",
                "evidence_refs": [{
                    "evidence_id": evidence.evidence_id,
                    "document_id": source_doc.document_id,
                    "record_type": evidence.record_type,
                    "source_label": source_doc.filename,
                    "locator": "row:1",
                    "content_sha256": source_doc.sha256,
                }],
            }
        ]
    }
    plan = _create_test_plan(ctx, 
        PlanRecord(
            plan_id=f"plan-{suffix}",
            investigation_id=inv.investigation_id,
            version=1,
            plan_json=payload,
            evidence_snapshot_sha256=ctx.source_documents.compute_case_evidence_snapshot_sha256(
                case.case_id
            ),
            plan_sha256=sha256_canonical_json(payload),
            verification_status="PASSED",
            created_at=ts,
        )
    )
    authorizer = _RoleRegistryAuthorizer({"pharmacist-alice": ("sess-alice", "tok-alice")})
    gateway = ApprovalGateway(ctx, authorizer=authorizer)
    human_ctx = ApprovalSubmissionContext(
        actor_id="pharmacist-alice",
        actor_source=ActorSource.HUMAN_SESSION,
        session_id="sess-alice",
        credentials_token="tok-alice",
    )
    return case, inv, plan, gateway, human_ctx


def test_9_and_10_no_direct_grant_issuer_and_forged_grants_fail(tmp_path: Path) -> None:
    ctx = initialize_database(StorageConfig(db_path=tmp_path / "no_issuer.db"))
    now = utc_now_iso()
    _, _, plan, _, _ = _seed_passed_plan_for_grant_tests(ctx, ts=now)

    # 9. Standalone grant issuing or claiming helpers must not exist anywhere
    for forbidden_name in (
        "issue_gateway_approval_grant",
        "claim_gateway_grant_issuer",
        "mint_verified_grant",
        "create_grant",
    ):
        assert not hasattr(approval_grant_module, forbidden_name)

    with pytest.raises(ApprovalAuthorizationError, match="restricted to verified ApprovalGateway"):
        execute_verified_gateway_approval(
            gateway=object(),  # type: ignore[arg-type]
            storage=ctx,
            request=ApprovalRequest(
                approval_id="appr-spoof-gw",
                plan_id=plan.plan_id,
                plan_sha256=plan.plan_sha256,
                evidence_snapshot_sha256=plan.evidence_snapshot_sha256,
                approver_id="pharmacist-alice",
                decision=ApprovalDecision.APPROVE,
            ),
            context=ApprovalSubmissionContext(
                actor_id="pharmacist-alice",
                actor_source=ActorSource.HUMAN_SESSION,
                session_id="sess-alice",
            ),
            decided_utc=now,
        )

    rec = ApprovalRecord(
        approval_id="appr-direct",
        plan_id=plan.plan_id,
        plan_sha256=plan.plan_sha256,
        evidence_snapshot_sha256=plan.evidence_snapshot_sha256,
        approver_id="pharmacist-alice",
        decision=ApprovalDecision.APPROVE,
        decided_at=now,
    )

    # 10. Direct constructor & forged grant objects are rejected with 0 DB rows
    with pytest.raises(ApprovalAuthorizationError, match="cannot be instantiated"):
        ApprovalAuthorizationGrant(
            grant_id="grant-fake",
            nonce="fake-nonce",
            signature="0" * 64,
            issued_at=now,
            record=rec,
            _seal=b"0" * 32,
        )

    for fake_grant in ("grant", True, {"grant_id": "g"}, object()):
        with pytest.raises(ApprovalAuthorizationError, match="ApprovalGateway"):
            ctx.approvals.create(rec, authorization_grant=fake_grant)

    assert ctx.approvals.list_by_plan(plan.plan_id) == []


def test_11_mutating_grant_fields_after_creation_fails_immutably(tmp_path: Path) -> None:
    ctx = initialize_database(StorageConfig(db_path=tmp_path / "mutate_grant.db"))
    now = utc_now_iso()
    _, _, plan, gateway, human_ctx = _seed_passed_plan_for_grant_tests(ctx, ts=now)

    orig_create = ctx.approvals.create
    attr_err_seen = False

    def _mutate_during_submit(
        record: ApprovalRecord,
        *,
        authorization_grant: object | None = None,
        conn: object | None = None,
    ) -> ApprovalRecord:
        nonlocal attr_err_seen
        assert isinstance(authorization_grant, ApprovalAuthorizationGrant)
        try:
            authorization_grant.plan_id = "tampered-plan"  # type: ignore[misc]
        except AttributeError:
            attr_err_seen = True
        object.__setattr__(authorization_grant, "_plan_id", "tampered-plan")
        return orig_create(record, authorization_grant=authorization_grant, conn=conn)  # type: ignore[arg-type]

    ctx.approvals.create = _mutate_during_submit  # type: ignore[method-assign]
    with pytest.raises(ApprovalAuthorizationError, match="does not match|modified"):
        gateway.submit_decision(
            ApprovalRequest(
                approval_id="appr-mut",
                plan_id=plan.plan_id,
                plan_sha256=plan.plan_sha256,
                evidence_snapshot_sha256=plan.evidence_snapshot_sha256,
                approver_id="pharmacist-alice",
                decision=ApprovalDecision.APPROVE,
            ),
            context=human_ctx,
            decided_at=now,
        )
    ctx.approvals.create = orig_create  # type: ignore[method-assign]
    assert attr_err_seen is True
    assert ctx.approvals.list_by_plan(plan.plan_id) == []


def test_12_reusing_consumed_grant_is_rejected(tmp_path: Path) -> None:
    ctx = initialize_database(StorageConfig(db_path=tmp_path / "replay_grant.db"))
    now = utc_now_iso()
    _, _, plan, gateway, human_ctx = _seed_passed_plan_for_grant_tests(ctx, ts=now)

    orig_create = ctx.approvals.create
    captured_grant: ApprovalAuthorizationGrant | None = None

    def _capture_consumed(
        record: ApprovalRecord,
        *,
        authorization_grant: object | None = None,
        conn: object | None = None,
    ) -> ApprovalRecord:
        nonlocal captured_grant
        assert isinstance(authorization_grant, ApprovalAuthorizationGrant)
        captured_grant = authorization_grant
        return orig_create(record, authorization_grant=authorization_grant, conn=conn)  # type: ignore[arg-type]

    ctx.approvals.create = _capture_consumed  # type: ignore[method-assign]
    saved = gateway.submit_decision(
        ApprovalRequest(
            approval_id="appr-once",
            plan_id=plan.plan_id,
            plan_sha256=plan.plan_sha256,
            evidence_snapshot_sha256=plan.evidence_snapshot_sha256,
            approver_id="pharmacist-alice",
            decision=ApprovalDecision.APPROVE,
        ),
        context=human_ctx,
        decided_at=now,
    )
    ctx.approvals.create = orig_create  # type: ignore[method-assign]
    assert captured_grant is not None

    with pytest.raises(ApprovalAuthorizationError, match="already been consumed"):
        ctx.approvals.create(
            saved.model_copy(update={"approval_id": "appr-replay"}),
            authorization_grant=captured_grant,
        )
    assert [a.approval_id for a in ctx.approvals.list_by_plan(plan.plan_id)] == ["appr-once"]


def test_13_and_14_grant_cannot_be_retargeted_to_other_request_or_approver(
    tmp_path: Path,
) -> None:
    ctx = initialize_database(StorageConfig(db_path=tmp_path / "retarget.db"))
    now = utc_now_iso()
    _, _, plan, gateway, human_ctx = _seed_passed_plan_for_grant_tests(ctx, ts=now)
    orig_create = ctx.approvals.create

    # 13. Retarget to a different approval request (different approval_id)
    def _swap_approval_id(
        record: ApprovalRecord,
        *,
        authorization_grant: object | None = None,
        conn: object | None = None,
    ) -> ApprovalRecord:
        other = record.model_copy(update={"approval_id": "appr-hijacked"})
        return orig_create(other, authorization_grant=authorization_grant, conn=conn)  # type: ignore[arg-type]

    ctx.approvals.create = _swap_approval_id  # type: ignore[method-assign]
    with pytest.raises(ApprovalAuthorizationError, match="does not match"):
        gateway.submit_decision(
            ApprovalRequest(
                approval_id="appr-orig-1",
                plan_id=plan.plan_id,
                plan_sha256=plan.plan_sha256,
                evidence_snapshot_sha256=plan.evidence_snapshot_sha256,
                approver_id="pharmacist-alice",
                decision=ApprovalDecision.APPROVE,
            ),
            context=human_ctx,
            decided_at=now,
        )

    # 14. Retarget to a different approver_id
    def _swap_approver(
        record: ApprovalRecord,
        *,
        authorization_grant: object | None = None,
        conn: object | None = None,
    ) -> ApprovalRecord:
        other = record.model_copy(update={"approver_id": "unauthorized-bob"})
        return orig_create(other, authorization_grant=authorization_grant, conn=conn)  # type: ignore[arg-type]

    ctx.approvals.create = _swap_approver  # type: ignore[method-assign]
    with pytest.raises(ApprovalAuthorizationError, match="does not match"):
        gateway.submit_decision(
            ApprovalRequest(
                approval_id="appr-orig-2",
                plan_id=plan.plan_id,
                plan_sha256=plan.plan_sha256,
                evidence_snapshot_sha256=plan.evidence_snapshot_sha256,
                approver_id="pharmacist-alice",
                decision=ApprovalDecision.APPROVE,
            ),
            context=human_ctx,
            decided_at=now,
        )

    ctx.approvals.create = orig_create  # type: ignore[method-assign]
    assert ctx.approvals.list_by_plan(plan.plan_id) == []


def test_15_grant_rejected_if_plan_or_evidence_changed_before_commit(tmp_path: Path) -> None:
    ctx = initialize_database(StorageConfig(db_path=tmp_path / "stale_grant.db"))
    base = datetime(2026, 12, 4, 15, 0, 0, tzinfo=UTC)
    t1 = base.isoformat().replace("+00:00", "Z")
    t_future = (base + timedelta(hours=24)).isoformat().replace("+00:00", "Z")
    case, inv, plan_v1, gateway, human_ctx = _seed_passed_plan_for_grant_tests(ctx, ts=t1)
    orig_create = ctx.approvals.create

    # Case A: Case receives newer evidence AFTER decision/grant issuance before repo create()
    def _inject_late_evidence(
        record: ApprovalRecord,
        *,
        authorization_grant: object | None = None,
        conn: object | None = None,
    ) -> ApprovalRecord:
        ctx.source_documents.create(
            SourceDocumentRecord(
                document_id="doc-race-late",
                case_id=case.case_id,
                source_type="synthetic_csv",
                source_uri="data/scenarios/late.csv",
                filename="late.csv",
                sha256=sha256_text("late"),
                media_type="text/csv",
                imported_at=t_future,
            ),
            conn=conn,  # type: ignore[arg-type]
        )
        return orig_create(record, authorization_grant=authorization_grant, conn=conn)  # type: ignore[arg-type]

    ctx.approvals.create = _inject_late_evidence  # type: ignore[method-assign]
    with pytest.raises(
        IntegrityViolationError,
        match="snapshot|changed after approval grant issuance",
    ):
        gateway.submit_decision(
            ApprovalRequest(
                approval_id="appr-stale-ev",
                plan_id=plan_v1.plan_id,
                plan_sha256=plan_v1.plan_sha256,
                evidence_snapshot_sha256=plan_v1.evidence_snapshot_sha256,
                approver_id="pharmacist-alice",
                decision=ApprovalDecision.APPROVE,
            ),
            context=human_ctx,
            decided_at=t1,
        )

    # Case B: Plan is superseded by plan v2 right before repo create() executes
    def _supersede_plan(
        record: ApprovalRecord,
        *,
        authorization_grant: object | None = None,
        conn: object | None = None,
    ) -> ApprovalRecord:
        v2_payload = {
            "actions": [
                {
                    "action_key": "hold:plan-v2:1",
                    "action_type": "HOLD_TASK",
                    "target_batch_id": "LOT-1",
                    "target_facility_id": "FAC-1",
                    "quantity_text": "25",
                    "unit": "boxes",
                }
            ],
            "v": 2,
        }
        _create_test_plan(ctx, 
            PlanRecord(
                plan_id="plan-v2",
                investigation_id=inv.investigation_id,
                version=2,
                plan_json=v2_payload,
                evidence_snapshot_sha256=plan_v1.evidence_snapshot_sha256,
                plan_sha256=sha256_canonical_json(v2_payload),
                verification_status="PASSED",
                created_at=t1,
            ),
            conn=conn,  # type: ignore[arg-type]
        )
        return orig_create(record, authorization_grant=authorization_grant, conn=conn)  # type: ignore[arg-type]

    ctx.approvals.create = _supersede_plan  # type: ignore[method-assign]
    with pytest.raises(IntegrityViolationError, match="superseded"):
        gateway.submit_decision(
            ApprovalRequest(
                approval_id="appr-stale-plan",
                plan_id=plan_v1.plan_id,
                plan_sha256=plan_v1.plan_sha256,
                evidence_snapshot_sha256=plan_v1.evidence_snapshot_sha256,
                approver_id="pharmacist-alice",
                decision=ApprovalDecision.APPROVE,
            ),
            context=human_ctx,
            decided_at=t1,
        )

    ctx.approvals.create = orig_create  # type: ignore[method-assign]
    assert ctx.approvals.list_by_plan(plan_v1.plan_id) == []


def test_16_and_17_valid_gateway_persists_while_llm_automated_untrusted_blocked(
    tmp_path: Path,
) -> None:
    ctx = initialize_database(StorageConfig(db_path=tmp_path / "valid_and_llm.db"))
    now = utc_now_iso()
    _, _, plan, gateway, human_ctx = _seed_passed_plan_for_grant_tests(ctx, ts=now)

    # 17. LLM_AGENT / AUTOMATED_SYSTEM / UNTRUSTED_INPUT rejected with 0 DB rows
    for bad_source in (
        ActorSource.LLM_AGENT,
        ActorSource.AUTOMATED_SYSTEM,
        ActorSource.UNTRUSTED_INPUT,
    ):
        with pytest.raises(ApprovalAuthorizationError, match="Untrusted actor_source"):
            gateway.submit_decision(
                ApprovalRequest(
                    approval_id=f"appr-bad-{bad_source.value}",
                    plan_id=plan.plan_id,
                    plan_sha256=plan.plan_sha256,
                    evidence_snapshot_sha256=plan.evidence_snapshot_sha256,
                    approver_id="pharmacist-alice",
                    decision=ApprovalDecision.APPROVE,
                ),
                context=ApprovalSubmissionContext(
                    actor_id="pharmacist-alice",
                    actor_source=bad_source,
                    session_id="sess-alice",
                    credentials_token="tok-alice",
                ),
                decided_at=now,
            )
    assert ctx.approvals.list_by_plan(plan.plan_id) == []

    # 16. Proper HUMAN_SESSION through ApprovalGateway persists cleanly
    persisted = gateway.submit_decision(
        ApprovalRequest(
            approval_id="appr-valid-gateway",
            plan_id=plan.plan_id,
            plan_sha256=plan.plan_sha256,
            evidence_snapshot_sha256=plan.evidence_snapshot_sha256,
            approver_id="pharmacist-alice",
            decision=ApprovalDecision.APPROVE,
            reason="Authorized pharmacist sign-off",
        ),
        context=human_ctx,
        decided_at=now,
    )
    assert ctx.approvals.get_by_id(persisted.approval_id) == persisted
