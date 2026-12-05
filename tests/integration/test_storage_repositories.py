"""Integration tests for PharmaShield operational repositories and data integrity."""

from __future__ import annotations

from decimal import Decimal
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
    ToolInvocationRecord,
    ToolStatus,
    from_storage_quantity_pair,
    sha256_canonical_json,
    sha256_text,
    utc_now_iso,
)
from pharmashield.exceptions import (
    DuplicateRecordError,
    IntegrityViolationError,
    RecordNotFoundError,
)
from pharmashield.services import (
    ActorSource,
    ApprovalGateway,
    ApprovalSubmissionContext,
    AuthorizationCheckResult,
)
from pharmashield.storage import DatabaseManager, StorageContext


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




class _VerifiedTestApprover:
    """Test-only explicit human approver authorizer for repository integration tests."""

    def __init__(self, allowed_actors: set[str]) -> None:
        self._allowed = allowed_actors

    def verify_approver(
        self,
        *,
        request: ApprovalRequest,
        context: ApprovalSubmissionContext,
    ) -> AuthorizationCheckResult:
        if request.approver_id in self._allowed and context.session_id == "test-session":
            return AuthorizationCheckResult(authorized=True, reason="Verified test session.")
        return AuthorizationCheckResult(authorized=False, reason="Unauthorized test actor.")


def _make_storage(db_path: Path) -> StorageContext:
    manager = DatabaseManager(StorageConfig(db_path=db_path))
    ctx = StorageContext(manager)
    ctx.initialize()
    return ctx


def _seed_case_investigation_plan(
    ctx: StorageContext,
    *,
    case_id: str = "case-synth-01",
    inv_id: str = "inv-synth-01",
    plan_id: str = "plan-synth-01",
    thread_id: str = "thread-synth-01",
) -> tuple[CaseRecord, InvestigationRecord, PlanRecord]:
    now = utc_now_iso()
    case = ctx.cases.create(
        CaseRecord(
            case_id=case_id,
            title="Synthetic Recall Notice Batch LOT-SYN-100",
            recall_source_id="FDA-SYNTH-2026-001",
            status=CaseStatus.NEW,
            created_at=now,
            updated_at=now,
        )
    )
    inv = ctx.investigations.create(
        InvestigationRecord(
            investigation_id=inv_id,
            case_id=case.case_id,
            status="RUNNING",
            graph_thread_id=thread_id,
            state_version=0,
            state_json={"step": "intake"},
            created_at=now,
            updated_at=now,
        )
    )
    seed_doc = ctx.source_documents.create(
        SourceDocumentRecord(
            document_id=f"doc-seed-{case_id}",
            case_id=case.case_id,
            source_type="synthetic_csv",
            source_uri="data/scenarios/seed.csv",
            filename="seed.csv",
            sha256=sha256_text("seed-content"),
            media_type="text/csv",
            imported_at=now,
        )
    )
    seed_ev = ctx.evidence_records.create(
        EvidenceRecord(
            evidence_id=f"ev-seed-{case_id}",
            case_id=case.case_id,
            document_id=seed_doc.document_id,
            record_type="receipt",
            original_payload_json={"lot": "LOT-1", "qty": "5 units"},
            normalized_payload_json={
                "batch_id": "LOT-1", "lot": "LOT-1", "facility_id": "FAC-1",
                "quantity_text": "5", "unit": "units"
            },
            provenance_json={"source_label": "seed.csv", "locator": "row:1"},
            created_at=now,
        )
    )
    ev_sha = ctx.source_documents.compute_case_evidence_snapshot_sha256(case.case_id)
    plan_payload = {
        "actions": [
            {
                "action_key": "idempotent-key-001",
                "action_type": "HOLD_TASK",
                "target_batch_id": "LOT-1",
                "target_facility_id": "FAC-1",
                "quantity_text": "5",
                "unit": "units",
                "evidence_refs": [{
                    "evidence_id": seed_ev.evidence_id,
                    "document_id": seed_doc.document_id,
                    "record_type": seed_ev.record_type,
                    "source_label": seed_doc.filename,
                    "locator": "row:1",
                    "content_sha256": seed_doc.sha256,
                }],
            }
        ]
    }
    plan = _create_test_plan(ctx, 
        PlanRecord(
            plan_id=plan_id,
            investigation_id=inv.investigation_id,
            version=1,
            plan_json=plan_payload,
            evidence_snapshot_sha256=ev_sha,
            plan_sha256=sha256_canonical_json(plan_payload),
            verification_status="PASSED",
            created_at=now,
        )
    )
    return case, inv, plan


def test_full_repository_crud_and_reopen_after_close(tmp_path: Path) -> None:
    db_file = tmp_path / "pharmashield.db"
    ctx = _make_storage(db_file)
    now = utc_now_iso()

    case = ctx.cases.create(
        CaseRecord(
            case_id="case-synth-01",
            title="Synthetic Recall Notice Batch LOT-SYN-100",
            recall_source_id="FDA-SYNTH-2026-001",
            status=CaseStatus.NEW,
            created_at=now,
            updated_at=now,
        )
    )

    # Update case status
    updated_case = ctx.cases.update_status(case.case_id, CaseStatus.AWAITING_APPROVAL)
    assert updated_case.status == CaseStatus.AWAITING_APPROVAL

    # Source document: stores path + sha256, never raw file bytes
    doc_sha = sha256_text("synthetic-csv-content")
    doc = ctx.source_documents.create(
        SourceDocumentRecord(
            document_id="doc-synth-01",
            case_id=case.case_id,
            source_type="synthetic_csv",
            source_uri="data/scenarios/synthetic_receipts.csv",
            filename="synthetic_receipts.csv",
            sha256=doc_sha,
            media_type="text/csv",
            imported_at=now,
            metadata_json={"synthetic": True, "rows": 4},
        )
    )

    # Evidence record: preserves original and normalized payloads plus provenance
    ev = ctx.evidence_records.create(
        EvidenceRecord(
            evidence_id="ev-synth-01",
            case_id=case.case_id,
            document_id=doc.document_id,
            record_type="receipt",
            original_payload_json={"lot_raw": "lot-syn-100", "qty_raw": "15.5 boxes"},
            normalized_payload_json={
                "batch_id": "LOT-SYN-100",
                "lot": "LOT-SYN-100",
                "facility_id": "FAC-SYN-A",
                "quantity_text": "15.5",
                "unit": "boxes",
            },
            provenance_json={"source_label": "synthetic_receipts.csv", "locator": "row:2"},
            created_at=now,
        )
    )

    doc_b = ctx.source_documents.create(
        SourceDocumentRecord(
            document_id="doc-synth-02",
            case_id=case.case_id,
            source_type="synthetic_csv",
            source_uri="data/scenarios/synthetic_stock.csv",
            filename="synthetic_stock.csv",
            sha256=sha256_text("synthetic-stock-content"),
            media_type="text/csv",
            imported_at=now,
        )
    )
    ev_b = ctx.evidence_records.create(
        EvidenceRecord(
            evidence_id="ev-synth-02",
            case_id=case.case_id,
            document_id=doc_b.document_id,
            record_type="inventory_balance",
            original_payload_json={"lot_raw": "LOT-SYN-100", "facility_raw": "FAC-SYN-B"},
            normalized_payload_json={
                "batch_id": "LOT-SYN-100", "lot": "LOT-SYN-100", "facility_id": "FAC-SYN-B"
            },
            provenance_json={"source_label": doc_b.filename, "locator": "row:3"},
            created_at=now,
        )
    )

    inv = ctx.investigations.create(
        InvestigationRecord(
            investigation_id="inv-synth-01",
            case_id=case.case_id,
            status="RUNNING",
            graph_thread_id="thread-synth-01",
            state_version=0,
            state_json={"step": "intake"},
            created_at=now,
            updated_at=now,
        )
    )

    # Investigation state update with optimistic version check
    updated_inv = ctx.investigations.update_state(
        inv.investigation_id,
        status="AWAITING_APPROVAL",
        state_version=1,
        state_json={"step": "approval_gate", "plan_id": "plan-synth-01"},
        expected_version=0,
    )
    assert updated_inv.state_version == 1

    ev_sha = ctx.source_documents.compute_case_evidence_snapshot_sha256(case.case_id)
    plan_payload = {
        "actions": [
            {
                "action_key": "hold:plan-synth-01:LOT-SYN-100:FAC-SYN-A",
                "action_type": "HOLD_TASK",
                "target_batch_id": "LOT-SYN-100",
                "target_facility_id": "FAC-SYN-A",
                "quantity_text": "15.5",
                "unit": "boxes",
                "evidence_refs": [{
                    "evidence_id": ev.evidence_id,
                    "document_id": doc.document_id,
                    "record_type": ev.record_type,
                    "source_label": doc.filename,
                    "locator": "row:2",
                    "content_sha256": doc.sha256,
                }],
            },
            {
                "action_key": "hold:plan-synth-01:LOT-SYN-100:FAC-SYN-B",
                "action_type": "HOLD_TASK",
                "target_batch_id": "LOT-SYN-100",
                "target_facility_id": "FAC-SYN-B",
                "quantity_text": None,
                "unit": None,
                "evidence_refs": [{
                    "evidence_id": ev_b.evidence_id,
                    "document_id": doc_b.document_id,
                    "record_type": ev_b.record_type,
                    "source_label": doc_b.filename,
                    "locator": "row:3",
                    "content_sha256": doc_b.sha256,
                }],
            },
        ]
    }
    plan = _create_test_plan(ctx, 
        PlanRecord(
            plan_id="plan-synth-01",
            investigation_id=inv.investigation_id,
            version=1,
            plan_json=plan_payload,
            evidence_snapshot_sha256=ev_sha,
            plan_sha256=sha256_canonical_json(plan_payload),
            verification_status="PASSED",
            created_at=now,
        )
    )

    # Approval bound to plan hashes + later invalidation via ApprovalGateway
    gateway = ApprovalGateway(ctx, authorizer=_VerifiedTestApprover({"approver-demo-1"}))
    approval = gateway.submit_decision(
        ApprovalRequest(
            approval_id="appr-synth-01",
            plan_id=plan.plan_id,
            plan_sha256=plan.plan_sha256,
            evidence_snapshot_sha256=plan.evidence_snapshot_sha256,
            approver_id="approver-demo-1",
            decision=ApprovalDecision.APPROVE,
            reason="Verified synthetic batch match",
        ),
        context=ApprovalSubmissionContext(
            actor_id="approver-demo-1",
            actor_source=ActorSource.HUMAN_SESSION,
            session_id="test-session",
        ),
        decided_at=now,
    )
    assert isinstance(approval, ApprovalRecord)
    assert ctx.approvals.get_active_for_plan(plan.plan_id) == approval

    # Containment tasks: one with exact decimal quantity+unit, one with unknown quantity (NULL)
    task_known = ctx.containment_tasks.create(
        ContainmentTaskRecord(
            task_id="task-synth-01",
            plan_id=plan.plan_id,
            action_key="hold:plan-synth-01:LOT-SYN-100:FAC-SYN-A",
            target_batch_id="LOT-SYN-100",
            target_facility_id="FAC-SYN-A",
            quantity_text="15.50",
            unit="boxes",
            status=TaskStatus.CREATED,
            created_at=now,
            created_by="executor-demo",
        ),
        verify_approver=lambda appr: appr.approver_id == "approver-demo-1",
    )
    task_unknown = ctx.containment_tasks.create(
        ContainmentTaskRecord(
            task_id="task-synth-02",
            plan_id=plan.plan_id,
            action_key="hold:plan-synth-01:LOT-SYN-100:FAC-SYN-B",
            target_batch_id="LOT-SYN-100",
            target_facility_id="FAC-SYN-B",
            quantity_text=None,
            unit=None,
            status=TaskStatus.PENDING,
            created_at=now,
            created_by="executor-demo",
        ),
        verify_approver=lambda appr: appr.approver_id == "approver-demo-1",
    )

    # Both successful tasks are represented in one monotonically chained audit ledger.
    audit_events = ctx.audit_logs.list_events()
    assert len(audit_events) == 2
    assert [event.sequence for event in audit_events] == [1, 2]
    assert audit_events[1].previous_hash == audit_events[0].event_hash
    assert len(ctx.audit_logs.audit_path.read_text(encoding="utf-8").splitlines()) == 2

    # Tool invocation start and completion
    tool_started = ctx.tool_invocations.create(
        ToolInvocationRecord(
            invocation_id="tool-synth-01",
            investigation_id=inv.investigation_id,
            tool_name="lookup_records",
            input_sha256=sha256_canonical_json({"batch": "LOT-SYN-100"}),
            status=ToolStatus.STARTED,
            started_at=now,
        )
    )
    tool_done = ctx.tool_invocations.update_completion(
        tool_started.invocation_id,
        status=ToolStatus.SUCCEEDED,
        output_sha256=sha256_canonical_json({"count": 2}),
    )
    assert tool_done.status == ToolStatus.SUCCEEDED

    # Checkpoint WAL and discard old StorageContext completely; reopen with a brand-new manager
    ctx.db.checkpoint_wal("TRUNCATE")
    del ctx

    reopened = StorageContext(DatabaseManager(StorageConfig(db_path=db_file)))
    reopened_case = reopened.cases.get_by_id(case.case_id)
    assert reopened_case is not None
    assert reopened_case.status == CaseStatus.AWAITING_APPROVAL

    reopened_doc = reopened.source_documents.get_by_case_and_sha256(case.case_id, doc_sha)
    assert reopened_doc == doc

    reopened_ev = reopened.evidence_records.list_by_case(case.case_id, record_type="receipt")
    assert reopened_ev == [ev]

    reopened_inv = reopened.investigations.get_by_thread_id(inv.graph_thread_id)
    assert reopened_inv is not None
    assert reopened_inv.state_version == 1

    reopened_plan = reopened.plans.get_latest_for_investigation(inv.investigation_id)
    assert reopened_plan == plan

    reopened_task_known = reopened.containment_tasks.get_by_action_key(task_known.action_key)
    assert reopened_task_known is not None
    assert reopened_task_known.quantity_text == "15.5"
    assert reopened_task_known.unit == "boxes"
    qty_obj = from_storage_quantity_pair(
        reopened_task_known.quantity_text, reopened_task_known.unit
    )
    assert qty_obj is not None
    assert qty_obj.amount == Decimal("15.5")

    reopened_task_unknown = reopened.containment_tasks.get_by_id(task_unknown.task_id)
    assert reopened_task_unknown is not None
    assert reopened_task_unknown.quantity_text is None
    assert reopened_task_unknown.unit is None
    assert (
        from_storage_quantity_pair(
            reopened_task_unknown.quantity_text, reopened_task_unknown.unit
        )
        is None
    )

    reopened_tools = reopened.tool_invocations.list_by_investigation(inv.investigation_id)
    assert len(reopened_tools) == 1
    assert reopened_tools[0].status == ToolStatus.SUCCEEDED


def test_transaction_rollback_on_failure_leaves_no_partial_writes(tmp_path: Path) -> None:
    db_file = tmp_path / "tx_rollback.db"
    ctx = _make_storage(db_file)
    now = utc_now_iso()

    with pytest.raises(RuntimeError, match="Simulated mid-transaction failure"):
        with ctx.db.transaction() as tx:
            ctx.cases.create(
                CaseRecord(
                    case_id="case-rollback-01",
                    title="Should Roll Back",
                    status=CaseStatus.NEW,
                    created_at=now,
                    updated_at=now,
                ),
                conn=tx,
            )
            ctx.source_documents.create(
                SourceDocumentRecord(
                    document_id="doc-rollback-01",
                    case_id="case-rollback-01",
                    source_type="synthetic_json",
                    source_uri="data/scenarios/tx.json",
                    filename="tx.json",
                    sha256="c" * 64,
                    media_type="application/json",
                    imported_at=now,
                ),
                conn=tx,
            )
            raise RuntimeError("Simulated mid-transaction failure")

    # Neither the case nor the source document may exist after rollback
    assert ctx.cases.get_by_id("case-rollback-01") is None
    assert ctx.source_documents.get_by_id("doc-rollback-01") is None
    assert ctx.cases.list_all() == []


def test_foreign_keys_block_nonexistent_references_and_cross_case_links(tmp_path: Path) -> None:
    db_file = tmp_path / "fk_enforcement.db"
    ctx = _make_storage(db_file)
    now = utc_now_iso()

    # Non-existent case_id on source_documents
    with pytest.raises(IntegrityViolationError):
        ctx.source_documents.create(
            SourceDocumentRecord(
                document_id="doc-orphan",
                case_id="nonexistent-case",
                source_type="synthetic_csv",
                source_uri="data/scenarios/missing.csv",
                filename="missing.csv",
                sha256="d" * 64,
                media_type="text/csv",
                imported_at=now,
            )
        )

    # Non-existent case_id / document_id on evidence_records
    with pytest.raises(IntegrityViolationError):
        ctx.evidence_records.create(
            EvidenceRecord(
                evidence_id="ev-orphan",
                case_id="nonexistent-case",
                document_id=None,
                record_type="receipt",
                original_payload_json={"a": 1},
                normalized_payload_json={"a": 1},
                provenance_json={"locator": "row:1"},
                created_at=now,
            )
        )

    # Non-existent investigation_id on plans & tool_invocations
    with pytest.raises(IntegrityViolationError):
        _create_test_plan(ctx, 
            PlanRecord(
                plan_id="plan-orphan",
                investigation_id="nonexistent-inv",
                version=1,
                plan_json={},
                evidence_snapshot_sha256="a" * 64,
                plan_sha256=sha256_canonical_json({}),
                verification_status="PASSED",
                created_at=now,
            )
        )

    with pytest.raises(IntegrityViolationError):
        ctx.tool_invocations.create(
            ToolInvocationRecord(
                invocation_id="tool-orphan",
                investigation_id="nonexistent-inv",
                tool_name="lookup_records",
                input_sha256="a" * 64,
                started_at=now,
            )
        )

    # Non-existent plan_id on approvals & containment_tasks
    gateway = ApprovalGateway(ctx, authorizer=_VerifiedTestApprover({"approver-1"}))
    with pytest.raises(IntegrityViolationError):
        gateway.submit_decision(
            ApprovalRequest(
                approval_id="appr-orphan",
                plan_id="nonexistent-plan",
                plan_sha256="a" * 64,
                evidence_snapshot_sha256="b" * 64,
                approver_id="approver-1",
                decision=ApprovalDecision.APPROVE,
            ),
            context=ApprovalSubmissionContext(
                actor_id="approver-1",
                actor_source=ActorSource.HUMAN_SESSION,
                session_id="test-session",
            ),
            decided_at=now,
        )

    with pytest.raises(IntegrityViolationError):
        ctx.containment_tasks.create(
            ContainmentTaskRecord(
                task_id="task-orphan",
                plan_id="nonexistent-plan",
                action_key="ak-orphan",
                target_batch_id="LOT-1",
                target_facility_id="FAC-1",
                status=TaskStatus.PENDING,
                created_at=now,
                created_by="op-1",
            ),
            verify_approver=lambda appr: appr.approver_id == "approver-1",
        )

    # Cross-case fabricated relationship: evidence in case-2 pointing to document in case-1
    ctx.cases.create(
        CaseRecord(
            case_id="case-1",
            title="Case 1",
            status=CaseStatus.NEW,
            created_at=now,
            updated_at=now,
        )
    )
    ctx.cases.create(
        CaseRecord(
            case_id="case-2",
            title="Case 2",
            status=CaseStatus.NEW,
            created_at=now,
            updated_at=now,
        )
    )
    ctx.source_documents.create(
        SourceDocumentRecord(
            document_id="doc-in-case-1",
            case_id="case-1",
            source_type="synthetic_csv",
            source_uri="data/scenarios/c1.csv",
            filename="c1.csv",
            sha256="e" * 64,
            media_type="text/csv",
            imported_at=now,
        )
    )
    with pytest.raises(IntegrityViolationError):
        ctx.evidence_records.create(
            EvidenceRecord(
                evidence_id="ev-cross-case",
                case_id="case-2",
                document_id="doc-in-case-1",
                record_type="receipt",
                original_payload_json={"x": 1},
                normalized_payload_json={"x": 1},
                provenance_json={"locator": "row:1"},
                created_at=now,
            )
        )


def test_unique_constraints_and_approval_hash_binding(tmp_path: Path) -> None:
    db_file = tmp_path / "uniqueness.db"
    ctx = _make_storage(db_file)
    now = utc_now_iso()
    case, inv, plan = _seed_case_investigation_plan(ctx)

    # Duplicate graph_thread_id
    with pytest.raises(DuplicateRecordError):
        ctx.investigations.create(
            InvestigationRecord(
                investigation_id="inv-dup-thread",
                case_id=case.case_id,
                status="RUNNING",
                graph_thread_id=inv.graph_thread_id,
                state_version=0,
                state_json={},
                created_at=now,
                updated_at=now,
            )
        )

    # Duplicate (investigation_id, version) on plans
    with pytest.raises(DuplicateRecordError):
        _create_test_plan(ctx, 
            PlanRecord(
                plan_id="plan-dup-version",
                investigation_id=inv.investigation_id,
                version=1,
                plan_json={},
                evidence_snapshot_sha256="a" * 64,
                plan_sha256=sha256_canonical_json({}),
                verification_status="PASSED",
                created_at=now,
            )
        )

    # Record valid human approval before creating containment task to test action_key uniqueness
    gateway = ApprovalGateway(
        ctx, authorizer=_VerifiedTestApprover({"approver-demo", "approver-1"})
    )
    gateway.submit_decision(
        ApprovalRequest(
            approval_id="appr-unique-test",
            plan_id=plan.plan_id,
            plan_sha256=plan.plan_sha256,
            evidence_snapshot_sha256=plan.evidence_snapshot_sha256,
            approver_id="approver-demo",
            decision=ApprovalDecision.APPROVE,
        ),
        context=ApprovalSubmissionContext(
            actor_id="approver-demo",
            actor_source=ActorSource.HUMAN_SESSION,
            session_id="test-session",
        ),
        decided_at=utc_now_iso(),
    )

    # Duplicate action_key on containment_tasks prevents duplicate execution
    ctx.containment_tasks.create(
        ContainmentTaskRecord(
            task_id="task-1",
            plan_id=plan.plan_id,
            action_key="idempotent-key-001",
            target_batch_id="LOT-1",
            target_facility_id="FAC-1",
            quantity_text="5",
            unit="units",
            status=TaskStatus.CREATED,
            created_at=now,
            created_by="exec-1",
        ),
        verify_approver=lambda appr: appr.approver_id == "approver-demo",
    )
    with pytest.raises(DuplicateRecordError):
        ctx.containment_tasks.create(
            ContainmentTaskRecord(
                task_id="task-2",
                plan_id=plan.plan_id,
                action_key="idempotent-key-001",
                target_batch_id="LOT-1",
                target_facility_id="FAC-1",
                quantity_text="5",
                unit="units",
                status=TaskStatus.CREATED,
                created_at=now,
                created_by="exec-1",
            ),
            verify_approver=lambda appr: appr.approver_id == "approver-demo",
        )

    # Approval with mismatched plan_sha256 must fail
    with pytest.raises(IntegrityViolationError):
        gateway.submit_decision(
            ApprovalRequest(
                approval_id="appr-bad-hash",
                plan_id=plan.plan_id,
                plan_sha256="f" * 64,
                evidence_snapshot_sha256=plan.evidence_snapshot_sha256,
                approver_id="approver-1",
                decision=ApprovalDecision.APPROVE,
            ),
            context=ApprovalSubmissionContext(
                actor_id="approver-1",
                actor_source=ActorSource.HUMAN_SESSION,
                session_id="test-session",
            ),
            decided_at=now,
        )

    # Updating non-existent records raises RecordNotFoundError
    with pytest.raises(RecordNotFoundError):
        ctx.cases.update_status("missing-case", CaseStatus.FAILED)
    with pytest.raises(RecordNotFoundError):
        ctx.approvals.invalidate("missing-approval")
