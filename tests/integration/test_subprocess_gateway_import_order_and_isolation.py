"""Fresh-subprocess isolation tests verifying import-order independence and anti-claim."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path


def test_fresh_subprocess_storage_import_before_gateway_cannot_hijack_or_disable(
    tmp_path: Path,
) -> None:
    """Execute the exact V4 exploit scenario in a brand-new Python subprocess.

    1. Start a fresh Python process.
    2. Import `pharmashield.storage._approval_grant` BEFORE `ApprovalGateway`.
    3. Attempt to find/invoke any grant-issuing/claiming API or forge `authorized=True`.
    4. Import `pharmashield.services.approval_gateway` in the same process.
    5. Verify `ApprovalGateway` imports and initializes normally.
    6. Verify untrusted paths persist 0 approvals in SQLite.
    7. Verify genuine `ApprovalGateway` + trusted authorizer persists cleanly.
    """
    src_root = Path(__file__).resolve().parents[2] / "src"
    db_file = tmp_path / "subprocess_isolation.db"

    script = r"""
from __future__ import annotations
import sys
from pathlib import Path

# Step 2: Import storage._approval_grant FIRST (before ApprovalGateway is ever imported)
import pharmashield.storage._approval_grant as ag
assert "pharmashield.services.approval_gateway" not in sys.modules

# Step 3: Verify no pre-claimable / issue functions exist in _approval_grant
assert not hasattr(ag, "claim_gateway_grant_issuer")
assert not hasattr(ag, "issue_gateway_approval_grant")
assert not hasattr(ag, "mint_verified_grant")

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
from pharmashield.exceptions import ApprovalAuthorizationError
from pharmashield.storage import initialize_database

db_path = Path(sys.argv[1])
ctx = initialize_database(StorageConfig(db_path=db_path))
now = utc_now_iso()
ctx.cases.create(
    CaseRecord(
        case_id="case-sub-1",
        title="Subprocess Security Case",
        status=CaseStatus.AWAITING_APPROVAL,
        created_at=now,
        updated_at=now,
    )
)
doc = ctx.source_documents.create(
    SourceDocumentRecord(
        document_id="doc-sub-1",
        case_id="case-sub-1",
        source_type="synthetic_csv",
        source_uri="data/scenarios/sub.csv",
        filename="sub.csv",
        sha256=sha256_text("subprocess-synthetic-document"),
        media_type="text/csv",
        imported_at=now,
    )
)
ev = ctx.evidence_records.create(
    EvidenceRecord(
        evidence_id="ev-sub-1",
        case_id="case-sub-1",
        document_id=doc.document_id,
        record_type="inventory_balance",
        original_payload_json={"lot": "LOT-SUB", "facility": "FAC-SUB"},
        normalized_payload_json={
            "batch_id": "LOT-SUB",
            "lot": "LOT-SUB",
            "facility_id": "FAC-SUB",
        },
        provenance_json={"source_label": doc.filename, "locator": "row:1"},
        created_at=now,
    )
)
inv = ctx.investigations.create(
    InvestigationRecord(
        investigation_id="inv-sub-1",
        case_id="case-sub-1",
        status="AWAITING_APPROVAL",
        graph_thread_id="thread-sub-1",
        state_version=1,
        state_json={"stage": "verify"},
        created_at=now,
        updated_at=now,
    )
)
payload = {
    "actions": [
        {
            "action_key": "hold:plan-sub-1:LOT-SUB:FAC-SUB",
            "action_type": "HOLD_TASK",
            "target_batch_id": "LOT-SUB",
            "target_facility_id": "FAC-SUB",
            "quantity_text": "5",
            "unit": "boxes",
            "evidence_refs": [{
                "evidence_id": ev.evidence_id,
                "document_id": doc.document_id,
                "record_type": ev.record_type,
                "source_label": doc.filename,
                "locator": "row:1",
                "content_sha256": doc.sha256,
            }],
        }
    ]
}
plan = ctx.plans.create(
    PlanRecord(
        plan_id="plan-sub-1",
        investigation_id=inv.investigation_id,
        version=1,
        plan_json=payload,
        evidence_snapshot_sha256=ctx.source_documents.compute_case_evidence_snapshot_sha256(
            "case-sub-1"
        ),
        plan_sha256=sha256_canonical_json(payload),
        verification_status="PENDING",
        created_at=now,
    )
)
ctx.verification.verify_plan(plan.plan_id)

fake_record = ApprovalRecord(
    approval_id="appr-forged-sub",
    plan_id=plan.plan_id,
    plan_sha256=plan.plan_sha256,
    evidence_snapshot_sha256=plan.evidence_snapshot_sha256,
    approver_id="forged-actor",
    decision=ApprovalDecision.APPROVE,
    decided_at=now,
)

# Step 4: Attempt direct ApprovalAuthorizationGrant instantiation & authorized=True abuse
try:
    ag.ApprovalAuthorizationGrant(
        grant_id="g-fake",
        nonce="n-fake",
        signature="0" * 64,
        issued_at=now,
        record=fake_record,
        _seal=b"0" * 32,
    )
    raise AssertionError("Direct grant instantiation unexpectedly succeeded")
except ApprovalAuthorizationError:
    pass

# Attempt calling execute_verified_gateway_approval with dummy gateway & authorized=True
class _FakeAuthorizer:
    authorized = True
    def verify_approver(self, **kwargs):
        return {"authorized": True}

class _FakeGateway:
    _authorizer = _FakeAuthorizer()

try:
    ag.execute_verified_gateway_approval(
        gateway=_FakeGateway(),
        storage=ctx,
        request=ApprovalRequest(
            approval_id="appr-forged-gw",
            plan_id=plan.plan_id,
            plan_sha256=plan.plan_sha256,
            evidence_snapshot_sha256=plan.evidence_snapshot_sha256,
            approver_id="forged-actor",
            decision=ApprovalDecision.APPROVE,
        ),
        context=None,
        decided_utc=now,
        authorized=True,
    )
    raise AssertionError("Unexpected acceptance of authorized=True")
except (TypeError, ApprovalAuthorizationError):
    pass

try:
    ag.execute_verified_gateway_approval(
        gateway=_FakeGateway(),
        storage=ctx,
        request=ApprovalRequest(
            approval_id="appr-forged-gw2",
            plan_id=plan.plan_id,
            plan_sha256=plan.plan_sha256,
            evidence_snapshot_sha256=plan.evidence_snapshot_sha256,
            approver_id="forged-actor",
            decision=ApprovalDecision.APPROVE,
        ),
        context=None,
        decided_utc=now,
    )
    raise AssertionError("Fake gateway unexpectedly succeeded")
except ApprovalAuthorizationError:
    pass

try:
    ctx.approvals.create(fake_record)
    raise AssertionError("Direct ApprovalRepository.create unexpectedly succeeded")
except ApprovalAuthorizationError:
    pass

assert ctx.approvals.list_by_plan(plan.plan_id) == []

# Step 5 & 6: Now import ApprovalGateway AFTER storage._approval_grant was loaded and probed
from pharmashield.services.approval_gateway import (
    ActorSource,
    ApprovalGateway,
    ApprovalSubmissionContext,
    AuthorizationCheckResult,
)

# Default fail-closed gateway still blocks untrusted attempts
default_gw = ApprovalGateway(ctx)
try:
    default_gw.submit_decision(
        ApprovalRequest(
            approval_id="appr-default-sub",
            plan_id=plan.plan_id,
            plan_sha256=plan.plan_sha256,
            evidence_snapshot_sha256=plan.evidence_snapshot_sha256,
            approver_id="forged-actor",
            decision=ApprovalDecision.APPROVE,
        ),
        context=ApprovalSubmissionContext(
            actor_id="forged-actor",
            actor_source=ActorSource.HUMAN_SESSION,
            session_id="sess-sub",
        ),
        decided_at=now,
    )
    raise AssertionError("Default gateway unexpectedly allowed approval")
except ApprovalAuthorizationError:
    pass

# Step 7: Untrusted paths created 0 approvals
assert ctx.approvals.list_by_plan(plan.plan_id) == []

# Step 8: Trusted ApprovalGateway with real ApproverAuthorizer works normally in same process
class _TrustedSubAuthorizer:
    def verify_approver(self, *, request, context):
        ok = (
            request.approver_id == "pharmacist-sub"
            and context.session_id == "sess-sub-ok"
            and context.credentials_token == "tok-sub-ok"
        )
        return AuthorizationCheckResult(authorized=ok, reason="Subprocess auth check.")

trusted_gw = ApprovalGateway(ctx, authorizer=_TrustedSubAuthorizer())
saved = trusted_gw.submit_decision(
    ApprovalRequest(
        approval_id="appr-valid-sub",
        plan_id=plan.plan_id,
        plan_sha256=plan.plan_sha256,
        evidence_snapshot_sha256=plan.evidence_snapshot_sha256,
        approver_id="pharmacist-sub",
        decision=ApprovalDecision.APPROVE,
    ),
    context=ApprovalSubmissionContext(
        actor_id="pharmacist-sub",
        actor_source=ActorSource.HUMAN_SESSION,
        session_id="sess-sub-ok",
        credentials_token="tok-sub-ok",
    ),
    decided_at=now,
)
assert [a.approval_id for a in ctx.approvals.list_by_plan(plan.plan_id)] == ["appr-valid-sub"]

task = ctx.containment_tasks.create(
    ContainmentTaskRecord(
        task_id="task-sub-ok",
        plan_id=plan.plan_id,
        action_key="hold:plan-sub-1:LOT-SUB:FAC-SUB",
        target_batch_id="LOT-SUB",
        target_facility_id="FAC-SUB",
        quantity_text="5",
        unit="boxes",
        status=TaskStatus.PENDING,
        created_at=now,
        created_by="executor-sub",
    ),
    verify_approver=lambda appr: appr.approver_id == "pharmacist-sub",
)
assert ctx.containment_tasks.get_by_id(task.task_id) == task
print("SUBPROCESS_ISOLATION_OK")
"""

    env = os.environ.copy()
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{src_root}{os.pathsep}{existing_pp}" if existing_pp else str(src_root)

    proc = subprocess.run(
        [sys.executable, "-c", script, str(db_file)],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    assert "SUBPROCESS_ISOLATION_OK" in proc.stdout
