"""Additional edge-case tests for savepoints, default path bootstrap, and repository methods."""

from __future__ import annotations

from pathlib import Path

import pytest

from pharmashield.config import DEFAULT_DB_PATH, StorageConfig
from pharmashield.domain import (
    ApprovalDecision,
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
from pharmashield.exceptions import IntegrityViolationError
from pharmashield.services import (
    ActorSource,
    ApprovalGateway,
    ApprovalSubmissionContext,
    AuthorizationCheckResult,
)
from pharmashield.storage import DatabaseManager, StorageContext, initialize_database


class _VerifiedEdgeApprover:
    """Test-only explicit human approver authorizer for edge-case tests."""

    def verify_approver(
        self,
        *,
        request: ApprovalRequest,
        context: ApprovalSubmissionContext,
    ) -> AuthorizationCheckResult:
        authorized = (
            request.approver_id == "approver-demo" and context.session_id == "edge-session"
        )
        return AuthorizationCheckResult(authorized=authorized, reason="Edge test session check.")


def test_default_runtime_path_bootstrap_from_empty_directory(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.chdir(tmp_path)
    expected = tmp_path / DEFAULT_DB_PATH
    assert not expected.exists()

    ctx = initialize_database()
    assert expected.exists()
    health = ctx.db.verify_connection()
    assert health.wal_verified is True
    assert health.foreign_keys_enabled is True
    assert [m.version for m in ctx.migrations.get_applied_migrations()] == [1, 2, 3]


def test_nested_savepoint_and_outer_rollback_behavior(tmp_path: Path) -> None:
    db_file = tmp_path / "savepoints.db"
    ctx = initialize_database(StorageConfig(db_path=db_file))
    now = utc_now_iso()

    # Case 1: inner savepoint fails and rolls back, outer transaction survives and commits
    with ctx.db.transaction() as outer:
        ctx.cases.create(
            CaseRecord(
                case_id="case-outer-ok",
                title="Outer Survives",
                status=CaseStatus.NEW,
                created_at=now,
                updated_at=now,
            ),
            conn=outer,
        )
        with pytest.raises(RuntimeError, match="inner failed"):
            with ctx.db.transaction(outer) as inner:
                ctx.cases.create(
                    CaseRecord(
                        case_id="case-inner-rolled-back",
                        title="Inner Rolled Back",
                        status=CaseStatus.NEW,
                        created_at=now,
                        updated_at=now,
                    ),
                    conn=inner,
                )
                raise RuntimeError("inner failed")

    assert ctx.cases.get_by_id("case-outer-ok") is not None
    assert ctx.cases.get_by_id("case-inner-rolled-back") is None

    # Case 2: inner savepoint succeeds, outer transaction later fails -> everything rolls back
    with pytest.raises(RuntimeError, match="outer failed"):
        with ctx.db.transaction() as outer2:
            with ctx.db.transaction(outer2) as inner2:
                ctx.cases.create(
                    CaseRecord(
                        case_id="case-inner-then-outer-fail",
                        title="Should Disappear",
                        status=CaseStatus.NEW,
                        created_at=now,
                        updated_at=now,
                    ),
                    conn=inner2,
                )
            raise RuntimeError("outer failed")

    assert ctx.cases.get_by_id("case-inner-then-outer-fail") is None


def test_repository_update_and_query_methods_coverage(tmp_path: Path) -> None:
    ctx = initialize_database(StorageConfig(db_path=tmp_path / "full_methods.db"))
    now = utc_now_iso()

    case = ctx.cases.create(
        CaseRecord(
            case_id="c-1",
            title="Recall Case Alpha",
            recall_source_id=None,
            status=CaseStatus.NEW,
            created_at=now,
            updated_at=now,
        )
    )
    updated_case = ctx.cases.update_recall_source(case.case_id, "FDA-SYN-999")
    assert updated_case.recall_source_id == "FDA-SYN-999"

    doc = ctx.source_documents.create(
        SourceDocumentRecord(
            document_id="d-1",
            case_id=case.case_id,
            source_type="synthetic_xlsx",
            source_uri="data/scenarios/stock.xlsx",
            filename="stock.xlsx",
            sha256=sha256_text("xlsx-bytes-synth"),
            media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            imported_at=now,
        )
    )
    assert len(ctx.source_documents.list_by_case(case.case_id)) == 1

    ev = ctx.evidence_records.create(
        EvidenceRecord(
            evidence_id="e-1",
            case_id=case.case_id,
            document_id=doc.document_id,
            record_type="inventory_balance",
            original_payload_json={"qty": "10 cartons"},
            normalized_payload_json={
                "batch_id": "LOT-X", "lot": "LOT-X", "facility_id": "FAC-1",
                "quantity_text": "10", "unit": "cartons",
            },
            provenance_json={"source_label": doc.filename, "locator": "Balances!row:5"},
            created_at=now,
        )
    )
    assert ctx.evidence_records.list_by_document(doc.document_id) == [ev]

    inv = ctx.investigations.create(
        InvestigationRecord(
            investigation_id="i-1",
            case_id=case.case_id,
            status="RUNNING",
            graph_thread_id="t-1",
            state_version=0,
            state_json={"stage": "init"},
            created_at=now,
            updated_at=now,
        )
    )
    assert ctx.investigations.list_by_case(case.case_id) == [inv]

    with pytest.raises(IntegrityViolationError):
        ctx.investigations.update_state(
            inv.investigation_id,
            status="RUNNING",
            state_version=2,
            state_json={"stage": "bad"},
            expected_version=99,
        )

    ev_sha = ctx.source_documents.compute_case_evidence_snapshot_sha256(case.case_id)
    plan_payload = {
        "actions": [
            {
                "action_key": "quarantine:p-1:LOT-X:FAC-1",
                "action_type": "QUARANTINE_TASK",
                "target_batch_id": "LOT-X",
                "target_facility_id": "FAC-1",
                "quantity_text": "10",
                "unit": "cartons",
                "evidence_refs": [{
                    "evidence_id": ev.evidence_id,
                    "document_id": doc.document_id,
                    "record_type": ev.record_type,
                    "source_label": doc.filename,
                    "locator": "Balances!row:5",
                    "content_sha256": doc.sha256,
                }],
            }
        ]
    }
    plan = ctx.plans.create(
        PlanRecord(
            plan_id="p-1",
            investigation_id=inv.investigation_id,
            version=1,
            plan_json=plan_payload,
            evidence_snapshot_sha256=ev_sha,
            plan_sha256=sha256_canonical_json(plan_payload),
            verification_status="PENDING",
            created_at=now,
        )
    )
    verification = ctx.verification.verify_plan(plan.plan_id)
    assert verification.result == "PASSED"
    verified_plan = ctx.plans.get_by_id(plan.plan_id)
    assert verified_plan is not None
    assert verified_plan.verification_status == "PASSED"
    assert (
        ctx.plans.get_by_investigation_and_version(inv.investigation_id, 1)
        == verified_plan
    )
    assert ctx.plans.list_by_investigation(inv.investigation_id) == [verified_plan]

    gateway = ApprovalGateway(ctx, authorizer=_VerifiedEdgeApprover())
    appr = gateway.submit_decision(
        ApprovalRequest(
            approval_id="appr-edge-1",
            plan_id=plan.plan_id,
            plan_sha256=plan.plan_sha256,
            evidence_snapshot_sha256=plan.evidence_snapshot_sha256,
            approver_id="approver-demo",
            decision=ApprovalDecision.APPROVE,
        ),
        context=ApprovalSubmissionContext(
            actor_id="approver-demo",
            actor_source=ActorSource.HUMAN_SESSION,
            session_id="edge-session",
        ),
        decided_at=now,
    )
    assert ctx.approvals.list_by_plan(plan.plan_id) == [appr]

    task = ctx.containment_tasks.create(
        ContainmentTaskRecord(
            task_id="tsk-1",
            plan_id=plan.plan_id,
            action_key="quarantine:p-1:LOT-X:FAC-1",
            target_batch_id="LOT-X",
            target_facility_id="FAC-1",
            quantity_text="10",
            unit="cartons",
            status=TaskStatus.PENDING,
            created_at=now,
            created_by="op-demo",
        ),
        verify_approver=lambda record: record.approver_id == "approver-demo",
    )
    created_task = ctx.containment_tasks.update_status(task.task_id, TaskStatus.CREATED)
    assert created_task.status == TaskStatus.CREATED
    assert ctx.containment_tasks.list_by_plan(plan.plan_id) == [created_task]

    invalidated = ctx.approvals.invalidate(appr.approval_id)
    assert invalidated.invalidated_at is not None
    assert ctx.approvals.get_active_for_plan(plan.plan_id) is None
    assert isinstance(ctx, StorageContext) and isinstance(ctx.db, DatabaseManager)
