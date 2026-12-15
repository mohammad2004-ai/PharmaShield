"""Degraded-operation and adversarial security test matrix (Phases VI & VII)."""

from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import httpx
import pytest

from pharmashield.agents.ollama_adapter import OllamaSettings
from pharmashield.app.recall_demo import LocalDemoSessions
from pharmashield.app.service import PharmaShieldApplication
from pharmashield.domain import ApprovalDecision
from pharmashield.exceptions import (
    ApprovalAuthorizationError,
    DataValidationError,
    IntegrityViolationError,
)
from pharmashield.retrieval.contracts import RetrievalQuery
from pharmashield.retrieval.provenance import load_persisted_evidence_document
from pharmashield.retrieval.sag_adapter import SAGUnavailableError


def test_malicious_filenames_nulls_and_no_unsafe_html(tmp_path: Path) -> None:
    app = PharmaShieldApplication(tmp_path)
    case = app.create_case("Adversarial filename & null safety")

    for bad_name in ("evil\x00.txt", "line\r\ninject.txt", "..", ".", "dir/..", "dir/.", ""):
        with pytest.raises(DataValidationError):
            app.submit_text(case.case_id, "Synthetic content", bad_name)

    for bad_text in (None, "", "   "):
        with pytest.raises(DataValidationError):
            app.submit_text(case.case_id, bad_text)  # type: ignore[arg-type]

    # Static UI check: unsafe_allow_html must never be enabled in Streamlit app files
    app_dir = Path(__file__).parents[2] / "src" / "pharmashield" / "app"
    for py_file in app_dir.glob("*.py"):
        assert "unsafe_allow_html" not in py_file.read_text(encoding="utf-8")


def test_degraded_modes_ollama_down_missing_models_and_sag_lancedb_unavailable(
    tmp_path: Path,
) -> None:
    # 1. Ollama down -> strict mode fails safely; fallback mode succeeds deterministically
    app = PharmaShieldApplication(
        tmp_path / "degraded",
        OllamaSettings(
            base_url="http://127.0.0.1:11434",
            chat_model="qwen3:4b-instruct",
            embedding_model="bge-m3:latest",
        ),
    )

    def down_transport(_: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("Connection refused")

    app.ollama._transport = httpx.MockTransport(down_transport)
    case = app.create_case("Degraded Ollama down")
    app.submit_text(case.case_id, "Synthetic batch LOT-DEG-01 delivered to PHARM-DEG")

    with pytest.raises(DataValidationError, match="Analysis unavailable"):
        asyncio.run(app.investigate(case.case_id, "LOT-DEG-01", allow_sqlite_fallback=False))

    async def sag_down(_):
        raise SAGUnavailableError("LanceDB / SAG index unavailable")

    app.retriever.index_document = sag_down  # type: ignore[method-assign]
    app.retriever.retrieve = sag_down  # type: ignore[method-assign]

    snap = asyncio.run(app.investigate(case.case_id, "LOT-DEG-01", allow_sqlite_fallback=True))
    assert snap.status == "NEEDS_REVIEW"
    assert snap.retrieved_evidence
    assert app.last_retrieval_status is not None
    assert "LanceDB / SAG index unavailable" in app.last_retrieval_status["sag_errors"][0]

    # 2. Ollama reachable, chat model present, embedding model missing
    def missing_embed_transport(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/api/tags":
            return httpx.Response(200, json={"models": [{"name": "qwen3:4b-instruct"}]})
        return httpx.Response(500, json={"error": "unexpected"})

    app.ollama._transport = httpx.MockTransport(missing_embed_transport)
    health = asyncio.run(app.ollama.healthcheck())
    assert health.available is True
    assert health.configured_chat_model is True
    assert health.configured_embedding_model is False
    with pytest.raises(DataValidationError, match="Analysis unavailable"):
        asyncio.run(app.investigate(case.case_id, "LOT-DEG-01", allow_sqlite_fallback=False))


def test_cross_case_isolation_concurrent_audit_and_invalid_transitions(tmp_path: Path) -> None:
    app = PharmaShieldApplication(tmp_path / "iso")
    case_a = app.load_synthetic_reference_scenario(case_title="Isolated Case A")
    case_b = app.create_case("Isolated Case B")
    ev_b = app.submit_text(case_b.case_id, "Foreign evidence LOT-FOREIGN-999 at PHARM-B")

    # Case A cannot retrieve Case B evidence even when explicitly passing Case B's evidence_id
    hits_a = asyncio.run(
        app.sqlite_retriever.retrieve(
            RetrievalQuery(
                case_id=case_a.case_id,
                investigation_id="inv-iso",
                query="LOT-FOREIGN-999",
                evidence_ids=(ev_b.evidence_id,),
            )
        )
    )
    assert hits_a == []
    with pytest.raises(IntegrityViolationError, match="cross-case"):
        load_persisted_evidence_document(
            app.storage, case_id=case_a.case_id, evidence_id=ev_b.evidence_id
        )

    # Concurrent lifecycle audit writes preserve strict sequence and hash chain
    def _audit_worker(idx: int) -> None:
        app.lifecycle_audit.record(
            event_type="CONCURRENT_CHECK",
            case_id=case_b.case_id,
            details={"worker": idx},
        )

    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(_audit_worker, range(8)))
    all_events = app.lifecycle_audit.list_events()
    assert [e.sequence for e in all_events] == list(range(1, len(all_events) + 1))

    # Invalid state transition: acknowledging synthetic completion before task creation fails
    async def sag_down(_):
        raise SAGUnavailableError("offline")

    app.retriever.index_document = sag_down  # type: ignore[method-assign]
    app.retriever.retrieve = sag_down  # type: ignore[method-assign]
    snap_a = asyncio.run(
        app.investigate(case_a.case_id, "LOT-AMOX-2026A", allow_sqlite_fallback=True)
    )
    plan_a = app.prepare_containment_plan(case_a.case_id, snap_a.investigation_id)
    sessions = LocalDemoSessions("z" * 40)
    ctx = sessions.login("z" * 40)
    app.submit_human_decision(
        case_a.case_id,
        plan_a.plan_id,
        authorizer=sessions,
        context=ctx,
        decision=ApprovalDecision.APPROVE,
        reason="Approved for transition test.",
    )
    with pytest.raises(IntegrityViolationError, match="before hold tasks are created"):
        app.acknowledge_synthetic_containment(
            case_a.case_id, plan_a.plan_id, verifier=sessions.verifier(ctx)
        )

    # Rejected plan cannot be silently overwritten with APPROVE on the same plan version
    snap_a2 = asyncio.run(
        app.investigate(case_a.case_id, "LOT-AMOX-2026A second", allow_sqlite_fallback=True)
    )
    plan_rej = app.prepare_containment_plan(case_a.case_id, snap_a2.investigation_id)
    app.submit_human_decision(
        case_a.case_id,
        plan_rej.plan_id,
        authorizer=sessions,
        context=ctx,
        decision=ApprovalDecision.REJECT,
        reason="Rejected intentionally.",
    )
    with pytest.raises(IntegrityViolationError, match="cannot be silently overwritten"):
        app.submit_human_decision(
            case_a.case_id,
            plan_rej.plan_id,
            authorizer=sessions,
            context=ctx,
            decision=ApprovalDecision.APPROVE,
            reason="Attempted flip from REJECT to APPROVE.",
        )
    with pytest.raises(IntegrityViolationError, match="explicit 'APPROVE' is required"):
        app.execute_approved_containment(
            case_a.case_id, plan_rej.plan_id, verifier=sessions.verifier(ctx)
        )
    with pytest.raises(ApprovalAuthorizationError):
        app.execute_approved_containment(
            case_a.case_id, plan_a.plan_id, verifier=lambda _: False
        )
