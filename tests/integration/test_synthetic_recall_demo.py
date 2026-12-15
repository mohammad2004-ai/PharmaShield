"""Domain-lane acceptance; test sessions simulate humans and are not live human consent."""

import json

import pytest

from pharmashield.app.recall_demo import SyntheticRecallDemo
from pharmashield.config import StorageConfig
from pharmashield.exceptions import (
    ApprovalAuthorizationError,
    DataValidationError,
    IntegrityViolationError,
)
from pharmashield.services import RecallSupplyChainMatchingService
from pharmashield.storage import initialize_database

SECRET = "synthetic-test-credential-not-for-production-12345"


@pytest.fixture
def demo(tmp_path):
    storage = initialize_database(StorageConfig(db_path=tmp_path / "new-demo.db"))
    return SyntheticRecallDemo(storage, approval_secret=SECRET)


def test_match_review_and_hold_are_bound_persisted_and_idempotent(demo):
    case = demo.seed("A")
    matching = RecallSupplyChainMatchingService(demo.storage).assess_case(case_id=case.case_id)
    assert len(matching.candidate_matches) == 1
    match = matching.candidate_matches[0]
    assert match.match_disposition == "EXACT_BATCH_ID_PRESENT"
    assert match.evidence_status == "POTENTIAL"
    plan = demo.prepare_plan(case.case_id)
    assert demo.prepare_plan(case.case_id).plan_id == plan.plan_id
    assert plan.verification_status == "PASSED"
    action = json.loads(plan.plan_json)["actions"][0]
    assert action["quantity_text"] == "12"  # on-hand, not receipt quantity 100
    assert demo.storage.containment_tasks.list_by_plan(plan.plan_id) == []
    session = demo.sessions.login(SECRET)
    with pytest.raises(IntegrityViolationError, match="no active approval"):
        demo.execute(case.case_id, plan.plan_id, context=session)
    approval = demo.decide(
        case.case_id,
        plan.plan_id,
        context=session,
        decision="APPROVE",
        reason="Synthetic test review of exact plan.",
    )
    assert approval.plan_sha256 == plan.plan_sha256
    first = demo.execute(case.case_id, plan.plan_id, context=session)
    second = demo.execute(case.case_id, plan.plan_id, context=session)
    assert first == second and len(first) == 1
    assert first[0].quantity_text == "12"
    assert len(demo.storage.audit_logs.list_events()) == 1
    assert demo.storage.cases.get_by_id(case.case_id).status == "EXECUTED"
    reopened = initialize_database(demo.storage.db.config)
    assert reopened.containment_tasks.list_by_plan(plan.plan_id) == first
    assert len(reopened.audit_logs.list_events()) == 1
    report = demo.export_result(demo.storage.db.config.db_path.parent / "acceptance.json")
    assert report["status"] == "COMPLETE"
    assert report["cases"][0]["tasks"][0]["task_id"] == first[0].task_id
    assert SECRET not in json.dumps(report)


@pytest.mark.parametrize("decision", ["REJECT", "REQUEST_MORE_EVIDENCE"])
def test_nonapproval_never_executes(demo, decision):
    case = demo.seed("B")
    plan = demo.prepare_plan(case.case_id)
    session = demo.sessions.login(SECRET)
    demo.decide(
        case.case_id, plan.plan_id, context=session, decision=decision, reason="Test review."
    )
    with pytest.raises(IntegrityViolationError, match="explicit.*APPROVE"):
        demo.execute(case.case_id, plan.plan_id, context=session)
    assert not demo.storage.containment_tasks.list_by_plan(plan.plan_id)


def test_cross_case_and_revoked_session_fail_closed(demo):
    a, b = demo.seed("A"), demo.seed("B")
    plan = demo.prepare_plan(a.case_id)
    session = demo.sessions.login(SECRET)
    with pytest.raises(DataValidationError):
        demo.decide(
            b.case_id, plan.plan_id, context=session, decision="APPROVE", reason="Wrong case."
        )
    demo.decide(a.case_id, plan.plan_id, context=session, decision="APPROVE", reason="Test review.")
    demo.sessions.logout(session)
    with pytest.raises(ApprovalAuthorizationError):
        demo.execute(a.case_id, plan.plan_id, context=session)


def test_source_and_normalized_tampering_fail_closed(demo):
    case = demo.seed()
    plan = demo.prepare_plan(case.case_id)
    session = demo.sessions.login(SECRET)
    demo.decide(
        case.case_id, plan.plan_id, context=session, decision="APPROVE", reason="Test review."
    )
    with demo.storage.db.transaction() as conn:
        conn.execute(
            "UPDATE evidence_records SET normalized_payload_json = ? WHERE case_id = ? "
            "AND record_type = 'inventory_balance'",
            ("{}", case.case_id),
        )
    with pytest.raises((DataValidationError, IntegrityViolationError)):
        demo.execute(case.case_id, plan.plan_id, context=session)
    assert not demo.storage.containment_tasks.list_by_plan(plan.plan_id)


def test_missing_or_wrong_operator_credential_denied(demo):
    with pytest.raises(ApprovalAuthorizationError):
        demo.sessions.login("wrong")
    disabled = SyntheticRecallDemo(demo.storage)
    assert not disabled.sessions.is_configured
    with pytest.raises(ApprovalAuthorizationError):
        disabled.sessions.login(SECRET)


def test_expired_session_fails_closed(tmp_path, monkeypatch):
    from pharmashield.app import recall_demo as recall_demo_mod

    now = [1000.0]
    monkeypatch.setattr(recall_demo_mod.time, "monotonic", lambda: now[0])
    storage = initialize_database(StorageConfig(db_path=tmp_path / "ttl-demo.db"))
    demo = SyntheticRecallDemo(storage, approval_secret=SECRET)
    demo.sessions = recall_demo_mod.LocalDemoSessions(SECRET, session_ttl_seconds=10.0)
    case = demo.seed("A")
    plan = demo.prepare_plan(case.case_id)
    session = demo.sessions.login(SECRET)
    assert demo.sessions.is_active(session)
    now[0] += 10.5
    assert not demo.sessions.is_active(session)
    with pytest.raises(ApprovalAuthorizationError):
        demo.decide(
            case.case_id, plan.plan_id, context=session, decision="APPROVE", reason="Late."
        )


def test_prepare_demo_store_resumes_existing_cases_with_new_secret(tmp_path, monkeypatch):
    from pathlib import Path

    scripts_dir = Path(__file__).parents[2] / "scripts"
    monkeypatch.syspath_prepend(str(scripts_dir))
    from recall_demo import prepare_demo_store

    store_root = tmp_path / "existing-run"
    store_root.mkdir()
    storage = initialize_database(StorageConfig(db_path=store_root / "store" / "pharmashield.db"))
    old_demo = SyntheticRecallDemo(storage, approval_secret=SECRET)
    case_a = old_demo.seed("A")
    plan_a = old_demo.prepare_plan(case_a.case_id)
    resumed_dir, new_secret, summary = prepare_demo_store(
        repo=Path(__file__).parents[2], store_dir=store_root
    )
    assert resumed_dir == store_root.resolve()
    assert new_secret != SECRET
    assert len(new_secret) >= 32
    assert summary[0][1] == case_a.case_id
    assert summary[0][2] == plan_a.plan_id
    assert summary[0][3] == "PASSED"
