"""Regression & security tests for containment task plan-action binding and evidence snapshots."""

from __future__ import annotations

import threading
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
    compute_evidence_snapshot_sha256,
    sha256_canonical_json,
    sha256_text,
    utc_now_iso,
)
from pharmashield.exceptions import DuplicateRecordError, IntegrityViolationError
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




class _Authorizer:
    """Test-only explicit human authorizer for task-binding and snapshot tests."""

    def verify_approver(
        self,
        *,
        request: ApprovalRequest,
        context: ApprovalSubmissionContext,
    ) -> AuthorizationCheckResult:
        ok = (
            request.approver_id == "lead-pharmacist"
            and context.session_id == "sess-pr1"
            and context.credentials_token == "tok-pr1"
        )
        return AuthorizationCheckResult(authorized=ok, reason="Explicit PR1 test session.")


def _live_verifier(record: ApprovalRecord) -> bool:
    return record.approver_id == "lead-pharmacist"


def _seed_case_and_approved_plan(
    ctx: StorageContext,
    *,
    ts: str,
    actions: list[dict[str, object]],
    case_id: str = "case-bind-1",
    inv_id: str = "inv-bind-1",
    plan_id: str = "plan-bind-1",
) -> tuple[CaseRecord, SourceDocumentRecord, EvidenceRecord, InvestigationRecord, PlanRecord]:
    case = ctx.cases.create(
        CaseRecord(
            case_id=case_id,
            title="Recall Binding & Snapshot Verification Case",
            recall_source_id="FDA-SYNTH-BIND-01",
            status=CaseStatus.AWAITING_APPROVAL,
            created_at=ts,
            updated_at=ts,
        )
    )
    doc = ctx.source_documents.create(
        SourceDocumentRecord(
            document_id=f"doc-{case_id}-1",
            case_id=case.case_id,
            source_type="synthetic_csv",
            source_uri="data/scenarios/receipts.csv",
            filename="receipts.csv",
            sha256=sha256_text("receipts-v1"),
            media_type="text/csv",
            imported_at=ts,
            metadata_json={"rows": 1},
        )
    )
    evidence_by_target: dict[tuple[str, str], EvidenceRecord] = {}
    containment_actions = [
        action for action in actions
        if action.get("action_type") in {"HOLD_TASK", "QUARANTINE_TASK"}
    ]
    target_pairs = sorted({
        (str(action.get("target_batch_id")), str(action.get("target_facility_id")))
        for action in containment_actions
    }) or [("LOT-ALPHA-01", "FAC-NORTH")]

    for index, (batch_id, facility_id) in enumerate(target_pairs, start=2):
        evidence = ctx.evidence_records.create(
            EvidenceRecord(
                evidence_id=f"ev-{case_id}-{index-1}",
                case_id=case.case_id,
                document_id=doc.document_id,
                record_type="receipt",
                original_payload_json={"lot": batch_id, "qty": "40 boxes"},
                normalized_payload_json={
                    "batch_id": batch_id,
                    "lot": batch_id,
                    "facility_id": facility_id,
                    "quantity_text": "40",
                    "unit": "boxes",
                },
                provenance_json={"source_label": "receipts.csv", "locator": f"row:{index}"},
                created_at=ts,
            )
        )
        evidence_by_target[(batch_id, facility_id)] = evidence

    for action in containment_actions:
        batch_id = str(action["target_batch_id"])
        facility_id = str(action["target_facility_id"])
        evidence = evidence_by_target[(batch_id, facility_id)]
        action["evidence_refs"] = [
            {
                "evidence_id": evidence.evidence_id,
                "document_id": doc.document_id,
                "record_type": evidence.record_type,
                "source_label": doc.filename,
                "locator": f"row:{target_pairs.index((batch_id, facility_id)) + 2}",
                "content_sha256": doc.sha256,
            }
        ]

    ev = next(iter(evidence_by_target.values()))
    inv = ctx.investigations.create(
        InvestigationRecord(
            investigation_id=inv_id,
            case_id=case.case_id,
            status="AWAITING_APPROVAL",
            graph_thread_id=f"thread-{inv_id}",
            state_version=1,
            state_json={"stage": "approval"},
            created_at=ts,
            updated_at=ts,
        )
    )
    ev_sha = ctx.source_documents.compute_case_evidence_snapshot_sha256(case.case_id)
    plan_payload = {"actions": actions}
    plan = _create_test_plan(ctx, 
        PlanRecord(
            plan_id=plan_id,
            investigation_id=inv.investigation_id,
            version=1,
            plan_json=plan_payload,
            evidence_snapshot_sha256=ev_sha,
            plan_sha256=sha256_canonical_json(plan_payload),
            verification_status="PASSED",
            created_at=ts,
        )
    )
    gateway = ApprovalGateway(ctx, authorizer=_Authorizer())
    gateway.submit_decision(
        ApprovalRequest(
            approval_id=f"appr-{plan_id}",
            plan_id=plan.plan_id,
            plan_sha256=plan.plan_sha256,
            evidence_snapshot_sha256=plan.evidence_snapshot_sha256,
            approver_id="lead-pharmacist",
            decision=ApprovalDecision.APPROVE,
            reason="Verified batch, facility, quantity, and evidence snapshot",
        ),
        context=ApprovalSubmissionContext(
            actor_id="lead-pharmacist",
            actor_source=ActorSource.HUMAN_SESSION,
            session_id="sess-pr1",
            credentials_token="tok-pr1",
        ),
        decided_at=ts,
    )
    return case, doc, ev, inv, plan


# ---------------------------------------------------------------------------
# Problem 1: Deterministic Containment Task Binding to Approved Plan Actions
# ---------------------------------------------------------------------------


def test_task_binding_rejects_modified_batch_facility_quantity_unit(tmp_path: Path) -> None:
    ctx = initialize_database(StorageConfig(db_path=tmp_path / "bind_mismatch.db"))
    now = utc_now_iso()
    approved_actions: list[dict[str, object]] = [
        {
            "action_id": "act-1",
            "action_key": "hold:plan-bind-1:LOT-ALPHA-01:FAC-NORTH",
            "action_type": "HOLD_TASK",
            "target_batch_id": "LOT-ALPHA-01",
            "target_facility_id": "FAC-NORTH",
            "quantity_text": "40",
            "unit": "boxes",
            "rationale": "Exact trace receipt",
            "evidence_refs": ["ev-case-bind-1-1"],
        }
    ]
    _, _, _, _, plan = _seed_case_and_approved_plan(ctx, ts=now, actions=approved_actions)

    # 1. Wrong batch ID
    with pytest.raises(IntegrityViolationError, match="target_batch_id"):
        ctx.containment_tasks.create(
            ContainmentTaskRecord(
                task_id="task-bad-batch",
                plan_id=plan.plan_id,
                action_key="hold:plan-bind-1:LOT-ALPHA-01:FAC-NORTH",
                target_batch_id="LOT-OTHER-99",
                target_facility_id="FAC-NORTH",
                quantity_text="40",
                unit="boxes",
                status=TaskStatus.PENDING,
                created_at=now,
                created_by="exec-1",
            ),
            verify_approver=_live_verifier,
        )

    # 2. Wrong facility ID
    with pytest.raises(IntegrityViolationError, match="target_facility_id"):
        ctx.containment_tasks.create(
            ContainmentTaskRecord(
                task_id="task-bad-fac",
                plan_id=plan.plan_id,
                action_key="hold:plan-bind-1:LOT-ALPHA-01:FAC-NORTH",
                target_batch_id="LOT-ALPHA-01",
                target_facility_id="FAC-SOUTH",
                quantity_text="40",
                unit="boxes",
                status=TaskStatus.PENDING,
                created_at=now,
                created_by="exec-1",
            ),
            verify_approver=_live_verifier,
        )

    # 3. Wrong quantity
    with pytest.raises(IntegrityViolationError, match="quantity/unit"):
        ctx.containment_tasks.create(
            ContainmentTaskRecord(
                task_id="task-bad-qty",
                plan_id=plan.plan_id,
                action_key="hold:plan-bind-1:LOT-ALPHA-01:FAC-NORTH",
                target_batch_id="LOT-ALPHA-01",
                target_facility_id="FAC-NORTH",
                quantity_text="99",
                unit="boxes",
                status=TaskStatus.PENDING,
                created_at=now,
                created_by="exec-1",
            ),
            verify_approver=_live_verifier,
        )

    # 4. Unknown quantity (None, None) when plan specified ("40", "boxes")
    with pytest.raises(IntegrityViolationError, match="quantity/unit"):
        ctx.containment_tasks.create(
            ContainmentTaskRecord(
                task_id="task-bad-null-qty",
                plan_id=plan.plan_id,
                action_key="hold:plan-bind-1:LOT-ALPHA-01:FAC-NORTH",
                target_batch_id="LOT-ALPHA-01",
                target_facility_id="FAC-NORTH",
                quantity_text=None,
                unit=None,
                status=TaskStatus.PENDING,
                created_at=now,
                created_by="exec-1",
            ),
            verify_approver=_live_verifier,
        )

    # 5. Wrong unit
    with pytest.raises(IntegrityViolationError, match="quantity/unit"):
        ctx.containment_tasks.create(
            ContainmentTaskRecord(
                task_id="task-bad-unit",
                plan_id=plan.plan_id,
                action_key="hold:plan-bind-1:LOT-ALPHA-01:FAC-NORTH",
                target_batch_id="LOT-ALPHA-01",
                target_facility_id="FAC-NORTH",
                quantity_text="40",
                unit="tablets",
                status=TaskStatus.PENDING,
                created_at=now,
                created_by="exec-1",
            ),
            verify_approver=_live_verifier,
        )

    # Confirm via fresh StorageContext that zero tasks were inserted on failure
    fresh = StorageContext(ctx.db)
    assert fresh.containment_tasks.list_by_plan(plan.plan_id) == []


def test_task_binding_rejects_missing_or_non_containment_actions_and_reuse(
    tmp_path: Path,
) -> None:
    ctx = initialize_database(StorageConfig(db_path=tmp_path / "bind_action_keys.db"))
    now = utc_now_iso()
    approved_actions: list[dict[str, object]] = [
        {
            "action_key": "quarantine:plan-bind-1:LOT-ALPHA-01:FAC-NORTH",
            "action_type": "QUARANTINE_TASK",
            "target_batch_id": "LOT-ALPHA-01",
            "target_facility_id": "FAC-NORTH",
            "quantity_text": "40.00",
            "unit": "boxes",
        },
        {
            "action_key": "notify:plan-bind-1:qa-draft",
            "action_type": "NOTIFICATION_DRAFT",
            "rationale": "Draft QA notice only",
        },
    ]
    _, _, _, _, plan = _seed_case_and_approved_plan(ctx, ts=now, actions=approved_actions)

    # Action key absent from plan
    with pytest.raises(IntegrityViolationError, match="not present in approved plan"):
        ctx.containment_tasks.create(
            ContainmentTaskRecord(
                task_id="task-missing-ak",
                plan_id=plan.plan_id,
                action_key="hold:nonexistent-action",
                target_batch_id="LOT-ALPHA-01",
                target_facility_id="FAC-NORTH",
                quantity_text="40",
                unit="boxes",
                status=TaskStatus.PENDING,
                created_at=now,
                created_by="exec-1",
            ),
            verify_approver=_live_verifier,
        )

    # Non-containment action_type (NOTIFICATION_DRAFT) cannot execute as a containment task
    with pytest.raises(IntegrityViolationError, match="non-containment action_type"):
        ctx.containment_tasks.create(
            ContainmentTaskRecord(
                task_id="task-notify",
                plan_id=plan.plan_id,
                action_key="notify:plan-bind-1:qa-draft",
                target_batch_id="LOT-ALPHA-01",
                target_facility_id="FAC-NORTH",
                quantity_text="40",
                unit="boxes",
                status=TaskStatus.PENDING,
                created_at=now,
                created_by="exec-1",
            ),
            verify_approver=_live_verifier,
        )

    # Exact matching action succeeds (including canonical decimal equivalence 40.00 == 40)
    ok_task = ctx.containment_tasks.create(
        ContainmentTaskRecord(
            task_id="task-exact-ok",
            plan_id=plan.plan_id,
            action_key="quarantine:plan-bind-1:LOT-ALPHA-01:FAC-NORTH",
            target_batch_id="LOT-ALPHA-01",
            target_facility_id="FAC-NORTH",
            quantity_text="40",
            unit="boxes",
            status=TaskStatus.CREATED,
            created_at=now,
            created_by="exec-1",
        ),
        verify_approver=_live_verifier,
    )
    assert ctx.containment_tasks.get_by_id(ok_task.task_id) == ok_task

    # Reusing the same approved action for a different task fails (DuplicateRecordError)
    with pytest.raises(DuplicateRecordError):
        ctx.containment_tasks.create(
            ContainmentTaskRecord(
                task_id="task-reuse-same-ak",
                plan_id=plan.plan_id,
                action_key="quarantine:plan-bind-1:LOT-ALPHA-01:FAC-NORTH",
                target_batch_id="LOT-ALPHA-01",
                target_facility_id="FAC-NORTH",
                quantity_text="40",
                unit="boxes",
                status=TaskStatus.PENDING,
                created_at=now,
                created_by="exec-1",
            ),
            verify_approver=_live_verifier,
        )

    # Attempting to invent a second action_key for the same approved targets also fails
    with pytest.raises(IntegrityViolationError, match="not present in approved plan"):
        ctx.containment_tasks.create(
            ContainmentTaskRecord(
                task_id="task-reuse-new-ak",
                plan_id=plan.plan_id,
                action_key="quarantine:plan-bind-1:LOT-ALPHA-01:FAC-NORTH:replay",
                target_batch_id="LOT-ALPHA-01",
                target_facility_id="FAC-NORTH",
                quantity_text="40",
                unit="boxes",
                status=TaskStatus.PENDING,
                created_at=now,
                created_by="exec-1",
            ),
            verify_approver=_live_verifier,
        )

    assert len(ctx.containment_tasks.list_by_plan(plan.plan_id)) == 1


# ---------------------------------------------------------------------------
# Problem 2: Live Recomputed Evidence Snapshot Verification
# ---------------------------------------------------------------------------


def test_evidence_snapshot_detects_content_tampering_even_without_timestamp_change(
    tmp_path: Path,
) -> None:
    ctx = initialize_database(StorageConfig(db_path=tmp_path / "snapshot_tamper.db"))
    now = utc_now_iso()
    actions: list[dict[str, object]] = [
        {
            "action_key": "hold:plan-bind-1:LOT-ALPHA-01:FAC-NORTH",
            "action_type": "HOLD_TASK",
            "target_batch_id": "LOT-ALPHA-01",
            "target_facility_id": "FAC-NORTH",
            "quantity_text": "40",
            "unit": "boxes",
        }
    ]
    case, doc, ev, _, plan = _seed_case_and_approved_plan(ctx, ts=now, actions=actions)

    # Architectural boundary check: repositories expose NO update or delete API for evidence/docs
    assert not hasattr(ctx.evidence_records, "update")
    assert not hasattr(ctx.evidence_records, "delete")
    assert not hasattr(ctx.source_documents, "update")
    assert not hasattr(ctx.source_documents, "delete")

    # Scenario A: Mutate evidence_records payload directly in SQLite WITHOUT altering created_at
    with ctx.db.transaction() as tx:
        tx.execute(
            "UPDATE evidence_records SET normalized_payload_json = ? WHERE evidence_id = ?;",
            ('{"lot":"LOT-ALPHA-01","quantity_text":"400","unit":"boxes"}', ev.evidence_id),
        )
    with pytest.raises(IntegrityViolationError, match="rebuilt case evidence snapshot hash"):
        ctx.containment_tasks.create(
            ContainmentTaskRecord(
                task_id="task-tamper-ev",
                plan_id=plan.plan_id,
                action_key="hold:plan-bind-1:LOT-ALPHA-01:FAC-NORTH",
                target_batch_id="LOT-ALPHA-01",
                target_facility_id="FAC-NORTH",
                quantity_text="40",
                unit="boxes",
                status=TaskStatus.PENDING,
                created_at=now,
                created_by="exec-1",
            ),
            verify_approver=_live_verifier,
        )

    # Restore ev, then Scenario B: Insert extra evidence row with SAME timestamp (bypasses ts!)
    with ctx.db.transaction() as tx:
        tx.execute(
            "UPDATE evidence_records SET normalized_payload_json = ? WHERE evidence_id = ?;",
            (ev.normalized_payload_json, ev.evidence_id),
        )
        tx.execute(
            """
            INSERT INTO evidence_records (
                evidence_id, case_id, document_id, record_type,
                original_payload_json, normalized_payload_json, provenance_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?);
            """,
            (
                "ev-sneaky-same-ts",
                case.case_id,
                doc.document_id,
                "transfer",
                '{"qty":"10 boxes"}',
                '{"quantity_text":"10","unit":"boxes"}',
                '{"locator":"row:99"}',
                now,
            ),
        )
    with pytest.raises(IntegrityViolationError, match="rebuilt case evidence snapshot hash"):
        ctx.containment_tasks.create(
            ContainmentTaskRecord(
                task_id="task-sneaky-add",
                plan_id=plan.plan_id,
                action_key="hold:plan-bind-1:LOT-ALPHA-01:FAC-NORTH",
                target_batch_id="LOT-ALPHA-01",
                target_facility_id="FAC-NORTH",
                quantity_text="40",
                unit="boxes",
                status=TaskStatus.PENDING,
                created_at=now,
                created_by="exec-1",
            ),
            verify_approver=_live_verifier,
        )

    # Remove sneaky row, then Scenario C: Mutate linked source_document sha256 without changing ts
    with ctx.db.transaction() as tx:
        tx.execute("DELETE FROM evidence_records WHERE evidence_id = 'ev-sneaky-same-ts';")
        tx.execute(
            "UPDATE source_documents SET sha256 = ? WHERE document_id = ?;",
            ("9" * 64, doc.document_id),
        )
    with pytest.raises(IntegrityViolationError, match="rebuilt case evidence snapshot hash"):
        ctx.containment_tasks.create(
            ContainmentTaskRecord(
                task_id="task-tamper-doc",
                plan_id=plan.plan_id,
                action_key="hold:plan-bind-1:LOT-ALPHA-01:FAC-NORTH",
                target_batch_id="LOT-ALPHA-01",
                target_facility_id="FAC-NORTH",
                quantity_text="40",
                unit="boxes",
                status=TaskStatus.PENDING,
                created_at=now,
                created_by="exec-1",
            ),
            verify_approver=_live_verifier,
        )

    # Restore original sha256 -> execution now succeeds because live snapshot matches again
    with ctx.db.transaction() as tx:
        tx.execute(
            "UPDATE source_documents SET sha256 = ? WHERE document_id = ?;",
            (doc.sha256, doc.document_id),
        )
    ok = ctx.containment_tasks.create(
        ContainmentTaskRecord(
            task_id="task-restored-ok",
            plan_id=plan.plan_id,
            action_key="hold:plan-bind-1:LOT-ALPHA-01:FAC-NORTH",
            target_batch_id="LOT-ALPHA-01",
            target_facility_id="FAC-NORTH",
            quantity_text="40",
            unit="boxes",
            status=TaskStatus.PENDING,
            created_at=now,
            created_by="exec-1",
        ),
        verify_approver=_live_verifier,
    )
    assert ctx.containment_tasks.get_by_id(ok.task_id) == ok


def test_evidence_snapshot_canonical_order_and_failure_when_unrebuildable(
    tmp_path: Path,
) -> None:
    """Different SQLite insertion order yields identical hash; corrupt/empty fails closed."""
    ctx_a = initialize_database(StorageConfig(db_path=tmp_path / "order_a.db"))
    ctx_b = initialize_database(StorageConfig(db_path=tmp_path / "order_b.db"))
    now = utc_now_iso()

    def _create_case(ctx: StorageContext) -> None:
        ctx.cases.create(
            CaseRecord(
                case_id="case-order",
                title="Canonical Order Case",
                status=CaseStatus.AWAITING_APPROVAL,
                created_at=now,
                updated_at=now,
            )
        )
        ctx.investigations.create(
            InvestigationRecord(
                investigation_id="inv-order",
                case_id="case-order",
                status="AWAITING_APPROVAL",
                graph_thread_id="thread-order",
                state_version=1,
                state_json={},
                created_at=now,
                updated_at=now,
            )
        )

    doc_1 = SourceDocumentRecord(
        document_id="doc-a",
        case_id="case-order",
        source_type="synthetic_csv",
        source_uri="data/scenarios/a.csv",
        filename="a.csv",
        sha256=sha256_text("a"),
        media_type="text/csv",
        imported_at=now,
    )
    doc_2 = SourceDocumentRecord(
        document_id="doc-b",
        case_id="case-order",
        source_type="synthetic_csv",
        source_uri="data/scenarios/b.csv",
        filename="b.csv",
        sha256=sha256_text("b"),
        media_type="text/csv",
        imported_at=now,
    )
    ev_1 = EvidenceRecord(
        evidence_id="ev-1",
        case_id="case-order",
        document_id="doc-a",
        record_type="receipt",
        original_payload_json={"b": 2, "a": 1},
        normalized_payload_json={
            "batch_id": "L1", "lot": "L1", "facility_id": "F1",
            "quantity_text": "10", "unit": "boxes",
        },
        provenance_json={"source_label": "a.csv", "locator": "row:1"},
        created_at=now,
    )
    ev_2 = EvidenceRecord(
        evidence_id="ev-2",
        case_id="case-order",
        document_id="doc-b",
        record_type="transfer",
        original_payload_json={"a": 1, "b": 2},
        normalized_payload_json={"lot": "L1"},
        provenance_json={"source_label": "b.csv", "locator": "row:2"},
        created_at=now,
    )

    _create_case(ctx_a)
    ctx_a.source_documents.create(doc_1)
    ctx_a.source_documents.create(doc_2)
    ctx_a.evidence_records.create(ev_1)
    ctx_a.evidence_records.create(ev_2)

    _create_case(ctx_b)
    ctx_b.source_documents.create(doc_2)
    ctx_b.source_documents.create(doc_1)
    ctx_b.evidence_records.create(ev_2)
    ctx_b.evidence_records.create(ev_1)

    sha_a = ctx_a.source_documents.compute_case_evidence_snapshot_sha256("case-order")
    sha_b = ctx_b.source_documents.compute_case_evidence_snapshot_sha256("case-order")
    direct_domain_sha = compute_evidence_snapshot_sha256(
        case_id="case-order",
        source_documents=[doc_2, doc_1],
        evidence_records=[ev_2, ev_1],
    )
    assert sha_a == sha_b == direct_domain_sha

    # Cannot approve when plan.evidence_snapshot_sha256 disagrees with live rebuilt DB snapshot
    payload = {
        "actions": [
            {
                "action_key": "hold:plan-order:L1:F1",
                "action_type": "HOLD_TASK",
                "target_batch_id": "L1",
                "target_facility_id": "F1",
                "quantity_text": "10",
                "unit": "boxes",
                "evidence_refs": [{
                    "evidence_id": "ev-1",
                    "document_id": "doc-a",
                    "record_type": "receipt",
                    "source_label": "a.csv",
                    "locator": "row:1",
                    "content_sha256": sha256_text("a"),
                }],
            }
        ]
    }
    bad_snap_plan = _create_test_plan(ctx_a, 
        PlanRecord(
            plan_id="plan-bad-snap",
            investigation_id="inv-order",
            version=1,
            plan_json=payload,
            evidence_snapshot_sha256="a" * 64,
            plan_sha256=sha256_canonical_json(payload),
            verification_status="PASSED",
            created_at=now,
        )
    )
    gw_a = ApprovalGateway(ctx_a, authorizer=_Authorizer())
    assert bad_snap_plan.verification_status == "FAILED"
    bad_verification = ctx_a.plans.get_latest_verification_for_plan(bad_snap_plan.plan_id)
    assert bad_verification is not None and bad_verification.result == "FAILED"
    with pytest.raises(IntegrityViolationError, match="verification_status"):
        gw_a.submit_decision(
            ApprovalRequest(
                approval_id="appr-bad-snap",
                plan_id=bad_snap_plan.plan_id,
                plan_sha256=bad_snap_plan.plan_sha256,
                evidence_snapshot_sha256=bad_snap_plan.evidence_snapshot_sha256,
                approver_id="lead-pharmacist",
                decision=ApprovalDecision.APPROVE,
            ),
            context=ApprovalSubmissionContext(
                actor_id="lead-pharmacist",
                actor_source=ActorSource.HUMAN_SESSION,
                session_id="sess-pr1",
                credentials_token="tok-pr1",
            ),
            decided_at=now,
        )

    # Plan matching live sha_b approves and executes cleanly in ctx_b
    good_plan = _create_test_plan(ctx_b, 
        PlanRecord(
            plan_id="plan-order",
            investigation_id="inv-order",
            version=1,
            plan_json=payload,
            evidence_snapshot_sha256=sha_b,
            plan_sha256=sha256_canonical_json(payload),
            verification_status="PASSED",
            created_at=now,
        )
    )
    gw_b = ApprovalGateway(ctx_b, authorizer=_Authorizer())
    gw_b.submit_decision(
        ApprovalRequest(
            approval_id="appr-order",
            plan_id=good_plan.plan_id,
            plan_sha256=good_plan.plan_sha256,
            evidence_snapshot_sha256=good_plan.evidence_snapshot_sha256,
            approver_id="lead-pharmacist",
            decision=ApprovalDecision.APPROVE,
        ),
        context=ApprovalSubmissionContext(
            actor_id="lead-pharmacist",
            actor_source=ActorSource.HUMAN_SESSION,
            session_id="sess-pr1",
            credentials_token="tok-pr1",
        ),
        decided_at=now,
    )

    # Corrupt evidence row in SQLite (cannot rebuild valid EvidenceRecord) -> execution blocked
    with ctx_b.db.transaction() as tx:
        tx.execute(
            "UPDATE evidence_records SET provenance_json = 'null' WHERE evidence_id = 'ev-1';"
        )
    with pytest.raises(IntegrityViolationError, match="Failed to rebuild authoritative evidence"):
        ctx_b.containment_tasks.create(
            ContainmentTaskRecord(
                task_id="task-corrupt-ev",
                plan_id=good_plan.plan_id,
                action_key="hold:plan-order:L1:F1",
                target_batch_id="L1",
                target_facility_id="F1",
                status=TaskStatus.PENDING,
                created_at=now,
                created_by="exec-1",
            ),
            verify_approver=_live_verifier,
        )

    # Deleting all evidence and source documents -> unrebuildable empty snapshot rejected
    with ctx_b.db.transaction() as tx:
        tx.execute("DELETE FROM evidence_records WHERE case_id = 'case-order';")
        tx.execute("DELETE FROM source_documents WHERE case_id = 'case-order';")
    with pytest.raises(IntegrityViolationError, match="no source_documents or evidence_records"):
        ctx_b.containment_tasks.create(
            ContainmentTaskRecord(
                task_id="task-empty-snap",
                plan_id=good_plan.plan_id,
                action_key="hold:plan-order:L1:F1",
                target_batch_id="L1",
                target_facility_id="F1",
                status=TaskStatus.PENDING,
                created_at=now,
                created_by="exec-1",
            ),
            verify_approver=_live_verifier,
        )


# ---------------------------------------------------------------------------
# Atomicity, Rollback & Concurrent Modification Protection
# ---------------------------------------------------------------------------


def test_atomicity_rollback_on_insert_failure_and_concurrent_evidence_mutation(
    tmp_path: Path,
) -> None:
    db_file = tmp_path / "atomic_gate.db"
    ctx = initialize_database(StorageConfig(db_path=db_file, busy_timeout_ms=5000))
    now = utc_now_iso()
    actions: list[dict[str, object]] = [
        {
            "action_key": "hold:plan-bind-1:LOT-ALPHA-01:FAC-NORTH",
            "action_type": "HOLD_TASK",
            "target_batch_id": "LOT-ALPHA-01",
            "target_facility_id": "FAC-NORTH",
            "quantity_text": "40",
            "unit": "boxes",
        }
    ]
    _, _, ev, _, plan = _seed_case_and_approved_plan(ctx, ts=now, actions=actions)

    # Outer transaction rollback after successful containment_task insert rolls back cleanly
    with pytest.raises(RuntimeError, match="Aborted after insert"):
        with ctx.db.transaction() as tx:
            ctx.containment_tasks.create(
                ContainmentTaskRecord(
                    task_id="task-outer-rb",
                    plan_id=plan.plan_id,
                    action_key="hold:plan-bind-1:LOT-ALPHA-01:FAC-NORTH",
                    target_batch_id="LOT-ALPHA-01",
                    target_facility_id="FAC-NORTH",
                    quantity_text="40",
                    unit="boxes",
                    status=TaskStatus.CREATED,
                    created_at=now,
                    created_by="exec-1",
                ),
                verify_approver=_live_verifier,
                conn=tx,
            )
            raise RuntimeError("Aborted after insert")
    assert ctx.containment_tasks.list_by_plan(plan.plan_id) == []

    # Concurrent evidence tampering vs containment_tasks.create serialized via BEGIN IMMEDIATE
    barrier = threading.Barrier(2)
    unexpected_errors: list[Exception] = []
    created_before_tamper = False

    def create_worker() -> None:
        nonlocal created_before_tamper
        worker_ctx = StorageContext(DatabaseManager(StorageConfig(db_path=db_file)))
        barrier.wait()
        try:
            worker_ctx.containment_tasks.create(
                ContainmentTaskRecord(
                    task_id="task-race-snapshot",
                    plan_id=plan.plan_id,
                    action_key="hold:plan-bind-1:LOT-ALPHA-01:FAC-NORTH",
                    target_batch_id="LOT-ALPHA-01",
                    target_facility_id="FAC-NORTH",
                    quantity_text="40",
                    unit="boxes",
                    status=TaskStatus.CREATED,
                    created_at=now,
                    created_by="exec-1",
                ),
                verify_approver=_live_verifier,
            )
            created_before_tamper = True
        except IntegrityViolationError:
            created_before_tamper = False
        except Exception as exc:  # pragma: no cover
            unexpected_errors.append(exc)

    def tamper_worker() -> None:
        worker_ctx = StorageContext(DatabaseManager(StorageConfig(db_path=db_file)))
        barrier.wait()
        try:
            with worker_ctx.db.transaction() as tx:
                tx.execute(
                    "UPDATE evidence_records SET normalized_payload_json = ? "
                    "WHERE evidence_id = ?;",
                    ('{"lot":"LOT-ALPHA-01","quantity_text":"999","unit":"boxes"}', ev.evidence_id),
                )
        except Exception as exc:  # pragma: no cover
            unexpected_errors.append(exc)

    t1 = threading.Thread(target=create_worker)
    t2 = threading.Thread(target=tamper_worker)
    t1.start()
    t2.start()
    t1.join(timeout=10)
    t2.join(timeout=10)

    assert unexpected_errors == []
    tasks = ctx.containment_tasks.list_by_plan(plan.plan_id)
    assert len(tasks) == (1 if created_before_tamper else 0)
    # Any attempt AFTER evidence mutation is strictly blocked
    with pytest.raises(IntegrityViolationError, match="rebuilt case evidence snapshot hash"):
        ctx.containment_tasks.create(
            ContainmentTaskRecord(
                task_id="task-after-tamper",
                plan_id=plan.plan_id,
                action_key="hold:plan-bind-1:LOT-ALPHA-01:FAC-NORTH",
                target_batch_id="LOT-ALPHA-01",
                target_facility_id="FAC-NORTH",
                quantity_text="40",
                unit="boxes",
                status=TaskStatus.PENDING,
                created_at=now,
                created_by="exec-1",
            ),
            verify_approver=_live_verifier,
        )
