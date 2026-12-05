"""Execution-time provenance validation for local containment tasks."""

from __future__ import annotations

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
from pharmashield.exceptions import IntegrityViolationError
from pharmashield.services import (
    ActorSource,
    ApprovalGateway,
    ApprovalSubmissionContext,
    AuthorizationCheckResult,
)
from pharmashield.storage import StorageContext, initialize_database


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
    plan = ctx.plans.create(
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
    with pytest.raises(IntegrityViolationError, match="no evidence_refs"):
        ctx.containment_tasks.create(_task(plan.plan_id, now), verify_approver=_live_verifier)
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
    with pytest.raises(IntegrityViolationError, match=message):
        ctx.containment_tasks.create(_task(plan.plan_id, now), verify_approver=_live_verifier)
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
    new_plan = ctx.plans.create(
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
    gateway = ApprovalGateway(ctx, authorizer=_HumanAuthorizer())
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
    with pytest.raises(IntegrityViolationError, match="none directly proves"):
        ctx.containment_tasks.create(
            _task(new_plan.plan_id, now),
            verify_approver=_live_verifier,
        )
    assert ctx.containment_tasks.list_by_plan(new_plan.plan_id) == []
