"""Comprehensive regression tests for Phases II–VI: credentials, reference E2E, LanceDB, UI."""

from __future__ import annotations

import asyncio
import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import lancedb
import pytest
from streamlit.testing.v1 import AppTest

from pharmashield.agents.ollama_adapter import OllamaSettings
from pharmashield.app import recall_demo as recall_demo_mod
from pharmashield.app.recall_demo import LocalDemoSessions, SyntheticRecallDemo
from pharmashield.app.service import PharmaShieldApplication
from pharmashield.domain import ApprovalDecision
from pharmashield.exceptions import (
    ApprovalAuthorizationError,
    DataValidationError,
    IntegrityViolationError,
)
from pharmashield.retrieval.provenance import load_persisted_evidence_document
from pharmashield.retrieval.sag_adapter import SAGUnavailableError


def test_credential_whitespace_prefix_linewrap_and_expiration_regressions(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clock = [500.0]
    monkeypatch.setattr(recall_demo_mod.time, "monotonic", lambda: clock[0])
    raw_secret = "standalone-launcher-token-0123456789-abcdefgh"
    sessions = LocalDemoSessions(
        f"  {raw_secret}\n",
        session_ttl_seconds=30.0,
        credential_ttl_seconds=60.0,
    )
    assert sessions.is_configured

    # Direct programmatic call with surrounding whitespace succeeds cleanly
    ctx = sessions.login(f"  {raw_secret}\r\n")
    assert sessions.is_active(ctx)

    # Accidental paste of terminal label prefix fails with specific guidance and no secret leak
    with pytest.raises(ApprovalAuthorizationError, match="omit the terminal label prefix"):
        sessions.login(f"LOCAL DEMO CREDENTIAL (do not share): {raw_secret}")

    # Accidental 80-col console line-wrap break inside token fails with specific guidance
    wrapped = raw_secret[:20] + "\r\n" + raw_secret[20:]
    with pytest.raises(ApprovalAuthorizationError, match="internal whitespace or line-wrap"):
        sessions.login(wrapped)

    # Credential expiration invalidates login and active sessions
    clock[0] += 61.0
    assert not sessions.is_configured
    assert not sessions.is_active(ctx)
    with pytest.raises(ApprovalAuthorizationError, match="expired"):
        sessions.login(raw_secret)


def test_launcher_prints_unwrapped_standalone_token_and_nonsecret_session_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    scripts_dir = Path(__file__).parents[2] / "scripts"
    monkeypatch.syspath_prepend(str(scripts_dir))
    import recall_demo as launcher_script

    monkeypatch.setattr(launcher_script, "native_guard", lambda: None)
    captured_env: dict[str, str] = {}

    def fake_call(cmd, cwd=None, env=None):
        captured_env.update(env or {})
        return 0

    monkeypatch.setattr(launcher_script.subprocess, "call", fake_call)
    store_root, secret, _ = launcher_script.prepare_demo_store(repo=tmp_path)
    rc = launcher_script.main(["--store-dir", str(store_root)])
    assert rc == 0
    out_lines = [line.strip() for line in capsys.readouterr().out.splitlines() if line.strip()]
    rotated_secret = captured_env["PHARMASHIELD_DEMO_APPROVAL_SECRET"]
    assert rotated_secret != secret
    # Token must appear on its own standalone line (<80 cols so default PowerShell never wraps it)
    assert rotated_secret in out_lines
    assert len(rotated_secret) < 80
    meta_file = store_root / "store" / "launcher-session.json"
    assert meta_file.is_file()
    meta_text = meta_file.read_text(encoding="utf-8")
    assert rotated_secret not in meta_text
    assert json.loads(meta_text)["launcher_session_id"] == captured_env[
        "PHARMASHIELD_LAUNCHER_SESSION_ID"
    ]


def test_full_20_step_e2e_reference_scenario_human_overwrite_guard_and_reopen(
    tmp_path: Path,
) -> None:
    store_dir = tmp_path / "e2e-ref-store"
    app = PharmaShieldApplication(
        store_dir,
        OllamaSettings(
            base_url="http://127.0.0.1:11434",
            chat_model=None,
            embedding_model=None,
        ),
    )

    async def sag_down(_):
        raise SAGUnavailableError("Offline deterministic test")

    app.retriever.index_document = sag_down  # type: ignore[method-assign]
    app.retriever.retrieve = sag_down  # type: ignore[method-assign]

    # Steps 1-3: Load synthetic reference scenario & verify provenance
    case = app.load_synthetic_reference_scenario()
    ev_rows = app.storage.evidence_records.list_by_case(case.case_id)
    assert len(ev_rows) >= 25
    for row in ev_rows:
        assert (
            load_persisted_evidence_document(
                app.storage, case_id=case.case_id, evidence_id=row.evidence_id
            )
            is not None
        )

    # Steps 4-9: Retrieve case-bound evidence, match recall reference data, assess impact
    snapshot = asyncio.run(
        app.investigate(case.case_id, "SynthAmox LOT-AMOX-2026A", allow_sqlite_fallback=True)
    )
    assert snapshot.retrieved_evidence
    assert all(item.case_id == case.case_id for item in snapshot.retrieved_evidence)

    # Steps 10-11: Generate proposed containment plan & validate deterministically
    plan = app.prepare_containment_plan(case.case_id, snapshot.investigation_id)
    assert plan.verification_status == "PASSED"
    payload = json.loads(plan.plan_json)
    action_targets = {
        (a["target_batch_id"], a["target_facility_id"]): a["quantity_text"]
        for a in payload["actions"]
    }
    # Only active, unambiguous, exact-matched confirmed balances are held!
    assert action_targets == {
        ("LOT-AMOX-2026A", "WH-CENTRAL"): "60",
        ("LOT-AMOX-2026A", "PHARM-NORTH-01"): "24",
        ("LOT-AMOX-2026A", "PHARM-SOUTH-02"): "15",
    }
    excluded_lots = {item["lot_value"] for item in payload.get("excluded_review_items", [])}
    assert {"LOT-SHARED-77", "LOT-HIST-2023"}.issubset(excluded_lots)

    # Steps 12-16: Human review with failed-attempt logging, REQUEST_MORE_EVIDENCE -> APPROVE,
    # and overwrite protection
    secret = "operator-e2e-reference-secret-0123456789abcdef"
    sessions = LocalDemoSessions(secret)
    ctx = sessions.login(secret)

    # Failed empty-reason decision is rejected AND recorded in lifecycle audit
    with pytest.raises(DataValidationError, match="reason is required"):
        app.submit_human_decision(
            case.case_id,
            plan.plan_id,
            authorizer=sessions,
            context=ctx,
            decision=ApprovalDecision.APPROVE,
            reason="   ",
        )

    # Non-terminal REQUEST_MORE_EVIDENCE followed by explicit APPROVE succeeds
    app.submit_human_decision(
        case.case_id,
        plan.plan_id,
        authorizer=sessions,
        context=ctx,
        decision=ApprovalDecision.REQUEST_MORE_EVIDENCE,
        reason="Verify cold-chain transfer manifest before approving hold.",
    )
    approval = app.submit_human_decision(
        case.case_id,
        plan.plan_id,
        authorizer=sessions,
        context=ctx,
        decision=ApprovalDecision.APPROVE,
        reason="Verified SynthAmox LOT-AMOX-2026A quantities across 3 synthetic facilities.",
    )
    assert approval.decision == ApprovalDecision.APPROVE

    # Active APPROVE cannot be silently overwritten on the same plan version
    with pytest.raises(IntegrityViolationError, match="cannot be silently overwritten"):
        app.submit_human_decision(
            case.case_id,
            plan.plan_id,
            authorizer=sessions,
            context=ctx,
            decision=ApprovalDecision.REJECT,
            reason="Attempted silent overwrite.",
        )

    # Steps 17-19: Create synthetic local demo holds, verify idempotency, acknowledge completion
    tasks = app.execute_approved_containment(
        case.case_id, plan.plan_id, verifier=sessions.verifier(ctx)
    )
    assert len(tasks) == 3
    assert app.execute_approved_containment(
        case.case_id, plan.plan_id, verifier=sessions.verifier(ctx)
    ) == tasks

    report_created = app.build_investigation_report(case.case_id)
    assert report_created["workflow_lifecycle_state"] == "CONTAINMENT_TASK_CREATED"

    app.acknowledge_synthetic_containment(
        case.case_id, plan.plan_id, verifier=sessions.verifier(ctx)
    )

    # Step 20: Reopen store from scratch and verify complete persisted state & audit chain
    reopened = PharmaShieldApplication(store_dir)
    report = reopened.build_investigation_report(case.case_id)
    assert report["workflow_lifecycle_state"] == "CONTAINMENT_COMPLETED"
    assert report["case"]["status"] == "EXECUTED"
    assert len(report["containment_tasks"]) == 3
    assert len(report["containment_audit_events"]) == 3
    assert len(report["approvals"]) == 2  # REQUEST_MORE_EVIDENCE + APPROVE both preserved
    lifecycle_types = [e["event_type"] for e in report["lifecycle_audit_events"]]
    assert "HUMAN_DECISION_FAILED" in lifecycle_types
    assert "HUMAN_REQUESTED_MORE_EVIDENCE" in lifecycle_types
    assert "HUMAN_APPROVED" in lifecycle_types
    assert "SYNTHETIC_CONTAINMENT_EXECUTED" in lifecycle_types
    assert "SYNTHETIC_CONTAINMENT_COMPLETED" in lifecycle_types
    assert secret not in json.dumps(report)


def test_atomic_recall_json_and_csv_post_ingestion_tamper_detection(tmp_path: Path) -> None:
    app = PharmaShieldApplication(tmp_path)
    case = app.create_case("Provenance & atomicity regression")

    # Invalid recall JSON must leave zero orphan source_documents rows
    with pytest.raises(DataValidationError):
        app.ingest_recall_json(case.case_id, b'{"results": []}', "empty-results.json")
    assert app.storage.source_documents.list_by_case(case.case_id) == []

    # Ingest valid CSV and verify post-ingestion SQLite tampering of payload is caught
    rows = app.ingest_inventory_csv(
        case.case_id,
        (
            b"balance_id,batch_id,facility_id,observed_at,status,quantity_text,unit\n"
            b"b1,LOT-PROV-1,FAC-1,2026-12-05T10:00:00Z,CONFIRMED,15,boxes\n"
        ),
        "inv.csv",
    )
    assert len(rows) == 1
    with app.storage.db.transaction() as conn:
        conn.execute(
            "UPDATE evidence_records SET normalized_payload_json = ? WHERE evidence_id = ?",
            (
                '{"balance_id":"b1","batch_id":"LOT-PROV-1","facility_id":"FAC-1",'
                '"observed_at":"2026-12-05T10:00:00.000000Z","quantity_text":"999",'
                '"status":"CONFIRMED","unit":"boxes"}',
                rows[0].evidence_id,
            ),
        )
    with pytest.raises(IntegrityViolationError):
        load_persisted_evidence_document(
            app.storage, case_id=case.case_id, evidence_id=rows[0].evidence_id
        )


def test_lancedb_native_persistence_manifest_reopen_and_concurrent_reads(tmp_path: Path) -> None:
    lance_dir = tmp_path / "lancedb-native"
    db = lancedb.connect(str(lance_dir))
    rows = [
        {"id": f"chunk-{i}", "source_id": "src-1", "text": f"batch-{i}", "vector": [0.1 * i] * 16}
        for i in range(1, 6)
    ]
    tbl = db.create_table("source_chunks", data=rows)
    assert tbl.count_rows() == 5
    versions_dir = lance_dir / "source_chunks.lance" / "_versions"
    assert versions_dir.is_dir() and list(versions_dir.glob("*.manifest"))

    # Reopen across independent handles and execute concurrent vector queries
    def _worker(idx: int) -> int:
        conn = lancedb.connect(str(lance_dir))
        opened = conn.open_table("source_chunks")
        hits = opened.search([0.1 * idx] * 16).limit(2).to_list()
        return len(hits)

    with ThreadPoolExecutor(max_workers=4) as pool:
        counts = list(pool.map(_worker, [1, 2, 3, 4]))
    assert counts == [2, 2, 2, 2]


def test_ui_reference_dataset_and_ref_demo_bundle(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PHARMASHIELD_APP_DATA", str(tmp_path / "ui-ref"))
    monkeypatch.delenv("PHARMASHIELD_SYNTHETIC_DEMO", raising=False)
    script = Path(__file__).parents[2] / "src/pharmashield/app/streamlit_app.py"
    at = AppTest.from_file(str(script), default_timeout=25).run()
    assert not at.exception
    next(b for b in at.button if b.label == "Load synthetic reference dataset").click().run()
    assert not at.exception
    assert any("Multi-rule recall reference" in m.value for m in at.markdown)

    # Also test REF variant inside SyntheticRecallDemo
    demo = SyntheticRecallDemo(
        PharmaShieldApplication(tmp_path / "demo-ref").storage,
        approval_secret="r" * 40,
    )
    ref_case = demo.seed("REF")
    ref_plan = demo.prepare_plan(ref_case.case_id)
    assert ref_plan.verification_status == "PASSED"
    assert len(json.loads(ref_plan.plan_json)["actions"]) == 3
