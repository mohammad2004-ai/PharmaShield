"""Execution-time provenance validation for local containment tasks."""

from __future__ import annotations

import json
import sqlite3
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
from pharmashield.exceptions import (
    AuditIntegrityError,
    AuditPersistenceError,
    IntegrityViolationError,
)
from pharmashield.services import (
    ActorSource,
    ApprovalGateway,
    ApprovalSubmissionContext,
    AuthorizationCheckResult,
)
from pharmashield.storage import StorageContext, initialize_database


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




class _HumanAuthorizer:
    def verify_approver(
        self,
        *,
        request: ApprovalRequest,
        context: ApprovalSubmissionContext,
    ) -> AuthorizationCheckResult:
        authorized = (
            request.approver_id == "human-reviewer"
            and context.actor_id == "human-reviewer"
            and context.actor_source == ActorSource.HUMAN_SESSION
            and context.session_id == "test-session"
        )
        return AuthorizationCheckResult(authorized=authorized, reason="explicit test authorizer")


def _create_case_plan(
    tmp_path: Path,
    *,
    evidence_rows: list[dict[str, Any]] | None = None,
    evidence_refs: list[dict[str, Any]] | None = None,
) -> tuple[StorageContext, PlanRecord, str]:
    ctx = initialize_database(StorageConfig(db_path=tmp_path / "provenance.db"))
    now = utc_now_iso()
    case = ctx.cases.create(
        CaseRecord(
            case_id="case-provenance",
            title="Synthetic provenance validation case",
            status=CaseStatus.AWAITING_APPROVAL,
            created_at=now,
            updated_at=now,
        )
    )
    doc = ctx.source_documents.create(
        SourceDocumentRecord(
            document_id="doc-provenance",
            case_id=case.case_id,
            source_type="synthetic_csv",
            source_uri="data/scenarios/stock.csv",
            filename="stock.csv",
            sha256=sha256_text("synthetic-stock-document"),
            media_type="text/csv",
            imported_at=now,
        )
    )

    rows = evidence_rows or [
        {
            "evidence_id": "ev-provenance-1",
            "record_type": "inventory_balance",
            "locator": "row:2",
            "normalized": {
                "batch_id": "LOT-100",
                "lot": "LOT-100",
                "facility_id": "FAC-NORTH",
                "quantity_text": "12",
                "unit": "boxes",
            },
        }
    ]
    refs: list[dict[str, Any]] = []
    for index, row in enumerate(rows, start=2):
        evidence = ctx.evidence_records.create(
            EvidenceRecord(
                evidence_id=row["evidence_id"],
                case_id=case.case_id,
                document_id=doc.document_id,
                record_type=row["record_type"],
                original_payload_json={"source_row": index},
                normalized_payload_json=row["normalized"],
                provenance_json={"source_label": doc.filename, "locator": row["locator"]},
                created_at=now,
            )
        )
        refs.append(
            {
                "evidence_id": evidence.evidence_id,
                "document_id": doc.document_id,
                "record_type": evidence.record_type,
                "source_label": doc.filename,
                "locator": row["locator"],
                "content_sha256": doc.sha256,
            }
        )

    plan_ref_list = evidence_refs if evidence_refs is not None else [refs[0]]
    payload = {
        "actions": [
            {
                "action_key": "hold:provenance:LOT-100:FAC-NORTH",
                "action_type": "HOLD_TASK",
                "target_batch_id": "LOT-100",
                "target_facility_id": "FAC-NORTH",
                "quantity_text": "12",
                "unit": "boxes",
                "evidence_refs": plan_ref_list,
            }
        ]
    }
    ev_sha = ctx.source_documents.compute_case_evidence_snapshot_sha256(case.case_id)
    plan = _create_test_plan(ctx, 
        PlanRecord(
            plan_id="plan-provenance",
            investigation_id=ctx.investigations.create(
                InvestigationRecord(
                    investigation_id="inv-provenance",
                    case_id=case.case_id,
                    status="AWAITING_APPROVAL",
                    graph_thread_id="thread-provenance",
                    state_version=1,
                    state_json={"stage": "approval"},
                    created_at=now,
                    updated_at=now,
                )
            ).investigation_id,
            version=1,
            plan_json=payload,
            evidence_snapshot_sha256=ev_sha,
            plan_sha256=sha256_canonical_json(payload),
            verification_status="PASSED",
            created_at=now,
        )
    )
    if plan.verification_status == "PASSED":
        gateway = ApprovalGateway(ctx, authorizer=_HumanAuthorizer())
        gateway.submit_decision(
            ApprovalRequest(
                approval_id="approval-provenance",
                plan_id=plan.plan_id,
                plan_sha256=plan.plan_sha256,
                evidence_snapshot_sha256=plan.evidence_snapshot_sha256,
                approver_id="human-reviewer",
                decision=ApprovalDecision.APPROVE,
            ),
            context=ApprovalSubmissionContext(
                actor_id="human-reviewer",
                actor_source=ActorSource.HUMAN_SESSION,
                session_id="test-session",
            ),
            decided_at=now,
        )
    return ctx, plan, now


def _task(plan_id: str, now: str) -> ContainmentTaskRecord:
    return ContainmentTaskRecord(
        task_id="task-provenance",
        plan_id=plan_id,
        action_key="hold:provenance:LOT-100:FAC-NORTH",
        target_batch_id="LOT-100",
        target_facility_id="FAC-NORTH",
        quantity_text="12",
        unit="boxes",
        status=TaskStatus.PENDING,
        created_at=now,
        created_by="test-executor",
    )


def _live_verifier(approval: ApprovalRecord) -> bool:
    return approval.approver_id == "human-reviewer"


def test_valid_typed_source_backed_provenance_allows_local_task(tmp_path: Path) -> None:
    ctx, plan, now = _create_case_plan(tmp_path)
    task = ctx.containment_tasks.create(
        _task(plan.plan_id, now),
        verify_approver=_live_verifier,
    )
    assert ctx.containment_tasks.get_by_id(task.task_id) == task


def test_missing_evidence_refs_fail_closed(tmp_path: Path) -> None:
    ctx, plan, now = _create_case_plan(tmp_path, evidence_refs=[])
    assert plan.verification_status == "FAILED"
    attestation = ctx.plans.get_latest_verification_for_plan(plan.plan_id)
    assert attestation is not None and attestation.result == "FAILED"
    with pytest.raises(IntegrityViolationError, match="verification_status"):
        ctx.containment_tasks.create(_task(plan.plan_id, now), verify_approver=_live_verifier)
    assert ctx.approvals.list_by_plan(plan.plan_id) == []
    assert ctx.containment_tasks.list_by_plan(plan.plan_id) == []


@pytest.mark.parametrize(
    ("field", "bad_value", "message"),
    [
        ("evidence_id", "ev-does-not-exist", "does not resolve"),
        ("document_id", "doc-does-not-exist", "document_id does not match"),
        ("record_type", "shipment", "record_type does not match"),
        ("source_label", "other.csv", "source_label does not match"),
        ("locator", "row:999", "locator does not match"),
        ("content_sha256", "a" * 64, "content_sha256 does not match"),
    ],
)
def test_reference_tampering_fails_closed(
    tmp_path: Path,
    field: str,
    bad_value: str,
    message: str,
) -> None:
    valid = {
        "evidence_id": "ev-provenance-1",
        "document_id": "doc-provenance",
        "record_type": "inventory_balance",
        "source_label": "stock.csv",
        "locator": "row:2",
        "content_sha256": sha256_text("synthetic-stock-document"),
    }
    valid[field] = bad_value
    ctx, plan, now = _create_case_plan(tmp_path, evidence_refs=[valid])
    assert plan.verification_status == "FAILED"
    attestation = ctx.plans.get_latest_verification_for_plan(plan.plan_id)
    assert attestation is not None and attestation.result == "FAILED"
    assert message in attestation.report_json
    with pytest.raises(IntegrityViolationError, match="verification_status"):
        ctx.containment_tasks.create(_task(plan.plan_id, now), verify_approver=_live_verifier)
    assert ctx.approvals.list_by_plan(plan.plan_id) == []
    assert ctx.containment_tasks.list_by_plan(plan.plan_id) == []


def test_provenance_must_directly_support_batch_and_facility_in_same_row(
    tmp_path: Path,
) -> None:
    split_rows = [
        {
            "evidence_id": "ev-batch-only",
            "record_type": "receipt",
            "locator": "row:2",
            "normalized": {"batch_id": "LOT-100"},
        },
        {
            "evidence_id": "ev-facility-only",
            "record_type": "inventory_balance",
            "locator": "row:3",
            "normalized": {"facility_id": "FAC-NORTH"},
        },
    ]
    ctx, plan, now = _create_case_plan(tmp_path, evidence_rows=split_rows)
    refs = []
    for evidence_id, record_type, locator in [
        ("ev-batch-only", "receipt", "row:2"),
        ("ev-facility-only", "inventory_balance", "row:3"),
    ]:
        refs.append(
            {
                "evidence_id": evidence_id,
                "document_id": "doc-provenance",
                "record_type": record_type,
                "source_label": "stock.csv",
                "locator": locator,
                "content_sha256": sha256_text("synthetic-stock-document"),
            }
        )
    # Replace the plan with a fresh, hash-bound plan containing both split references.
    new_payload = {
        "actions": [
            {
                "action_key": "hold:provenance:LOT-100:FAC-NORTH",
                "action_type": "HOLD_TASK",
                "target_batch_id": "LOT-100",
                "target_facility_id": "FAC-NORTH",
                "quantity_text": "12",
                "unit": "boxes",
                "evidence_refs": refs,
            }
        ]
    }
    new_plan = _create_test_plan(ctx, 
        PlanRecord(
            plan_id="plan-provenance-v2",
            investigation_id="inv-provenance",
            version=2,
            plan_json=new_payload,
            evidence_snapshot_sha256=ctx.source_documents.compute_case_evidence_snapshot_sha256(
                "case-provenance"
            ),
            plan_sha256=sha256_canonical_json(new_payload),
            verification_status="PASSED",
            created_at=now,
        )
    )
    assert new_plan.verification_status == "FAILED"
    attestation = ctx.plans.get_latest_verification_for_plan(new_plan.plan_id)
    assert attestation is not None and attestation.result == "FAILED"
    assert "none directly proves" in attestation.report_json
    gateway = ApprovalGateway(ctx, authorizer=_HumanAuthorizer())
    with pytest.raises(IntegrityViolationError, match="verification_status"):
        gateway.submit_decision(
            ApprovalRequest(
                approval_id="approval-provenance-v2",
                plan_id=new_plan.plan_id,
                plan_sha256=new_plan.plan_sha256,
                evidence_snapshot_sha256=new_plan.evidence_snapshot_sha256,
                approver_id="human-reviewer",
                decision=ApprovalDecision.APPROVE,
            ),
            context=ApprovalSubmissionContext(
                actor_id="human-reviewer",
                actor_source=ActorSource.HUMAN_SESSION,
                session_id="test-session",
            ),
            decided_at=now,
        )
    assert ctx.approvals.list_by_plan(new_plan.plan_id) == []
    assert ctx.containment_tasks.list_by_plan(new_plan.plan_id) == []



def test_successful_task_has_transactional_sqlite_event_and_verified_jsonl(
    tmp_path: Path,
) -> None:
    ctx, plan, now = _create_case_plan(tmp_path)
    task = ctx.containment_tasks.create(
        _task(plan.plan_id, now),
        verify_approver=_live_verifier,
    )

    events = ctx.audit_logs.list_events()
    assert len(events) == 1
    event = events[0]
    assert event.action == "CONTAINMENT_TASK_CREATED"
    assert event.result == "SUCCESS"
    assert event.actor_id == "test-executor"
    assert event.plan_id == plan.plan_id
    assert event.target_refs["task_id"] == task.task_id
    assert event.target_refs["action_key"] == task.action_key
    assert event.previous_hash == "0" * 64
    assert event.event_hash == sha256_canonical_json(event.hash_payload())

    audit_path = ctx.audit_logs.audit_path
    assert audit_path.exists()
    lines = audit_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1
    assert json.loads(lines[0]) == event.json_payload()

    # The database itself refuses audit-event updates and deletions.
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        with ctx.db.transaction() as tx:
            tx.execute(
                "UPDATE audit_events SET action = 'TAMPERED' WHERE sequence = 1;"
            )
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        with ctx.db.transaction() as tx:
            tx.execute("DELETE FROM audit_events WHERE sequence = 1;")
    assert ctx.audit_logs.list_events() == events


def test_audit_insert_failure_rolls_back_task_and_sqlite_event(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ctx, plan, now = _create_case_plan(tmp_path)

    def fail_audit_insert(**_kwargs: Any) -> None:
        raise AuditPersistenceError("simulated audit read-back failure")

    monkeypatch.setattr(ctx.audit_logs, "append_containment_created", fail_audit_insert)
    with pytest.raises(AuditPersistenceError, match="simulated audit read-back failure"):
        ctx.containment_tasks.create(
            _task(plan.plan_id, now),
            verify_approver=_live_verifier,
        )

    assert ctx.containment_tasks.list_by_plan(plan.plan_id) == []
    assert ctx.audit_logs.list_events() == []
    assert not ctx.audit_logs.audit_path.exists()


def test_outer_transaction_rollback_discards_task_and_audit_event(
    tmp_path: Path,
) -> None:
    ctx, plan, now = _create_case_plan(tmp_path)

    with pytest.raises(RuntimeError, match="force outer rollback"):
        with ctx.db.transaction() as tx:
            ctx.containment_tasks.create(
                _task(plan.plan_id, now),
                verify_approver=_live_verifier,
                conn=tx,
            )
            raise RuntimeError("force outer rollback")

    assert ctx.containment_tasks.list_by_plan(plan.plan_id) == []
    assert ctx.audit_logs.list_events() == []
    assert not ctx.audit_logs.audit_path.exists()


def test_missing_jsonl_projection_is_recovered_from_sqlite_ledger(
    tmp_path: Path,
) -> None:
    ctx, plan, now = _create_case_plan(tmp_path)
    ctx.containment_tasks.create(
        _task(plan.plan_id, now),
        verify_approver=_live_verifier,
    )
    expected = ctx.audit_logs.audit_path.read_bytes()
    ctx.audit_logs.audit_path.unlink()

    assert ctx.audit_logs.sync_jsonl() == 1
    assert ctx.audit_logs.audit_path.read_bytes() == expected


def test_tampered_jsonl_projection_is_detected_and_not_overwritten(
    tmp_path: Path,
) -> None:
    ctx, plan, now = _create_case_plan(tmp_path)
    ctx.containment_tasks.create(
        _task(plan.plan_id, now),
        verify_approver=_live_verifier,
    )
    audit_path = ctx.audit_logs.audit_path
    original = audit_path.read_bytes()
    tampered = original.replace(
        b'"actor_id":"test-executor"',
        b'"actor_id":"untrusted-actor"',
    )
    assert tampered != original
    audit_path.write_bytes(tampered)

    with pytest.raises(AuditIntegrityError, match="diverges from SQLite"):
        ctx.audit_logs.sync_jsonl()
    assert audit_path.read_bytes() == tampered



def test_jsonl_projection_failure_raises_after_task_and_sqlite_event_commit(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ctx, plan, now = _create_case_plan(tmp_path)
    original_sync = ctx.audit_logs.sync_jsonl
    calls = 0

    def fail_after_commit() -> int:
        nonlocal calls
        calls += 1
        if calls == 2:
            raise AuditPersistenceError("simulated post-commit JSONL write failure")
        return original_sync()

    monkeypatch.setattr(ctx.audit_logs, "sync_jsonl", fail_after_commit)
    with pytest.raises(AuditPersistenceError, match="post-commit JSONL write failure"):
        ctx.containment_tasks.create(
            _task(plan.plan_id, now),
            verify_approver=_live_verifier,
        )

    # The task and authoritative SQLite audit row committed together, but success
    # was not returned because the JSONL projection could not be read back.
    assert len(ctx.containment_tasks.list_by_plan(plan.plan_id)) == 1
    assert len(ctx.audit_logs.list_events()) == 1

    monkeypatch.undo()
    assert ctx.audit_logs.sync_jsonl() == 1
    assert ctx.audit_logs.audit_path.exists()
