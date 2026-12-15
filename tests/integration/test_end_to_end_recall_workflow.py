"""End-to-end recall workflow, PDF/XLSX ingestion, recall scenarios, and approval/execution."""

from __future__ import annotations

import asyncio
import io
import json
from pathlib import Path

import fitz
import httpx
import openpyxl
import pytest

from pharmashield.agents.ollama_adapter import OllamaSettings
from pharmashield.app.recall_demo import LocalDemoSessions
from pharmashield.app.service import PharmaShieldApplication
from pharmashield.domain import ApprovalDecision, ApprovalRequest, PlanRecord, sha256_canonical_json
from pharmashield.exceptions import (
    ApprovalAuthorizationError,
    AuditIntegrityError,
    DataValidationError,
    DuplicateRecordError,
    IntegrityViolationError,
)
from pharmashield.retrieval.sag_adapter import SAGUnavailableError
from pharmashield.services import ActorSource, ApprovalGateway, ApprovalSubmissionContext


def _make_pdf_bytes(pages: list[str]) -> bytes:
    doc = fitz.open()
    for text in pages:
        page = doc.new_page()
        page.insert_text((72, 72), text)
    data = doc.tobytes()
    doc.close()
    return data


def _make_xlsx_bytes(sheets: dict[str, list[list[object]]]) -> bytes:
    wb = openpyxl.Workbook()
    first = True
    for name, rows in sheets.items():
        ws = wb.active if first else wb.create_sheet(title=name)
        ws.title = name
        first = False
        for row in rows:
            ws.append(row)
    buf = io.BytesIO()
    wb.save(buf)
    wb.close()
    return buf.getvalue()


def _recall_json(results: list[dict[str, object]], last_updated: str = "2026-12-01") -> bytes:
    return json.dumps({"meta": {"last_updated": last_updated}, "results": results}).encode("utf-8")


def _offline_app(tmp_path: Path) -> PharmaShieldApplication:
    app = PharmaShieldApplication(
        tmp_path,
        OllamaSettings(
            base_url="http://127.0.0.1:11434",
            chat_model="qwen3:4b-instruct",
            embedding_model="missing-embed",
        ),
    )

    # Deterministic mock transport for offline CI tests (live Ollama is tested separately)
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/tags":
            return httpx.Response(
                200,
                json={"models": [{"name": "qwen3:4b-instruct"}]},
            )
        if request.url.path == "/api/chat":
            body = json.loads(request.content)
            user_text = body["messages"][-1]["content"]
            payload = json.loads(user_text)
            if "evidence_candidates" in payload and payload["evidence_candidates"]:
                ev_id = payload["evidence_candidates"][0]["evidence_id"]
                return httpx.Response(
                    200,
                    json={
                        "done": True,
                        "message": {
                            "content": json.dumps(
                                {
                                    "summary": "Potential match requires qualified human review.",
                                    "findings": [
                                        {
                                            "statement": "Batch lead extracted from source.",
                                            "status": "POTENTIAL",
                                            "evidence_ids": [ev_id],
                                        }
                                    ],
                                    "evidence_gaps": [],
                                    "conflicts_to_review": [],
                                }
                            )
                        },
                    },
                )
            return httpx.Response(
                200,
                json={
                    "done": True,
                    "message": {
                        "content": json.dumps(
                            {
                                "reason": "Search for additional trace or inventory context.",
                                "queries": ["receipt inventory"],
                            }
                        )
                    },
                },
            )
        return httpx.Response(404, json={"error": "not found"})

    app.ollama._transport = httpx.MockTransport(handler)

    async def sag_unavailable(_):
        raise SAGUnavailableError("Offline test: SAG unavailable")

    app.retriever.index_document = sag_unavailable  # type: ignore[method-assign]
    app.retriever.retrieve = sag_unavailable  # type: ignore[method-assign]
    return app


def test_pdf_and_xlsx_ingestion_validation_and_error_handling(tmp_path: Path) -> None:
    app = _offline_app(tmp_path)
    case = app.create_case("PDF & XLSX ingestion case")

    pdf_bytes = _make_pdf_bytes(
        ["Page 1: Synthetic recall reference LOT-PDF-01", "Page 2: Pharmacy stock note"]
    )
    pdf_records = app.ingest_pdf(case.case_id, pdf_bytes, "notice.pdf")
    assert len(pdf_records) == 2
    assert json.loads(pdf_records[0].provenance_json)["locator"] == "page:1"
    assert json.loads(pdf_records[1].provenance_json)["locator"] == "page:2"
    # Duplicate ingestion is idempotent
    assert [r.evidence_id for r in app.ingest_pdf(case.case_id, pdf_bytes, "notice.pdf")] == [
        r.evidence_id for r in pdf_records
    ]

    xlsx_bytes = _make_xlsx_bytes(
        {
            "Inventory": [
                [
                    "balance_id",
                    "batch_id",
                    "facility_id",
                    "observed_at",
                    "status",
                    "quantity_text",
                    "unit",
                ],
                ["bal-1", "LOT-XLSX-1", "FAC-X", "2026-12-02T10:00:00Z", "CONFIRMED", "9", "boxes"],
            ],
            "Notes": [["note_id", "detail"], ["n1", "Synthetic note"]],
        }
    )
    xlsx_records = app.ingest_xlsx(case.case_id, xlsx_bytes, "workbook.xlsx")
    assert len(xlsx_records) == 2
    assert xlsx_records[0].record_type == "inventory_balance"
    assert json.loads(xlsx_records[0].provenance_json)["locator"] == "Inventory!row:2"
    assert xlsx_records[1].record_type == "spreadsheet_row"
    assert json.loads(xlsx_records[1].provenance_json)["locator"] == "Notes!row:2"

    # Invalid/corrupt files fail closed
    with pytest.raises(DataValidationError):
        app.ingest_pdf(case.case_id, b"not-a-pdf", "bad.pdf")
    with pytest.raises(DataValidationError):
        app.ingest_xlsx(case.case_id, b"not-an-xlsx", "bad.xlsx")
    with pytest.raises(DataValidationError):
        app.ingest_pdf(case.case_id, b"", "empty.pdf")


def test_recall_intelligence_and_matching_scenarios(tmp_path: Path) -> None:
    app = _offline_app(tmp_path)

    # 1. Exact Batch Match + Non-matching Batch + Multiple Products + Multiple Lots
    case1 = app.create_case("Multi-product multi-lot recall")
    recall_bytes = _recall_json(
        [
            {
                "event_id": "EV-101",
                "recall_number": "REC-101",
                "product_description": "Synthetic Drug Alpha 10mg",
                "recalling_firm": "Synthetic Pharma A",
                "classification": "Class II",
                "reason_for_recall": "Synthetic packaging mismatch",
                "recall_initiation_date": "20261201",
                "code_info": "Lot #: LOT-HIT-1, Batch #: LOT-MISS-9",
            },
            {
                "event_id": "EV-102",
                "recall_number": "REC-102",
                "product_description": "Synthetic Drug Beta 20mg",
                "recalling_firm": "Synthetic Pharma B",
                "classification": "Class I",
                "reason_for_recall": "Synthetic labeling issue",
                "recall_initiation_date": "2026-12-01",
                "code_info": "No lot specified",
            },
        ]
    )
    intake = app.ingest_recall_json(case1.case_id, recall_bytes, "multi-recall.json")
    assert len(intake.products) == 2
    app.ingest_trace_csv(
        case1.case_id,
        (
            b"relationship_id,relationship_type,batch_id,from_node_type,from_node_id,"
            b"to_node_type,to_node_id,status,quantity_text,unit\n"
            b"r1,RECEIPT,LOT-HIT-1,SUPPLIER,SUP-1,FACILITY,FAC-1,CONFIRMED,50,boxes\n"
            b"r2,RECEIPT,LOT-UNRELATED,SUPPLIER,SUP-1,FACILITY,FAC-1,CONFIRMED,30,boxes\n"
        ),
        "trace.csv",
    )
    app.ingest_inventory_csv(
        case1.case_id,
        (
            b"balance_id,batch_id,facility_id,observed_at,status,quantity_text,unit\n"
            b"b1,LOT-HIT-1,FAC-1,2026-12-02T10:00:00Z,CONFIRMED,8,boxes\n"
            b"b2,LOT-UNRELATED,FAC-1,2026-12-02T10:00:00Z,CONFIRMED,20,boxes\n"
        ),
        "inv.csv",
    )
    snapshot1 = asyncio.run(
        app.investigate(case1.case_id, "LOT-HIT-1", allow_sqlite_fallback=True)
    )
    rm1 = snapshot1.deterministic_assessments["recall_matching"]
    assert rm1 != {"status": "NOT_AVAILABLE"}
    dispositions = {m["lot_value"]: m["match_disposition"] for m in rm1["candidate_matches"]}
    assert dispositions["LOT-HIT-1"] == "EXACT_BATCH_ID_PRESENT"
    assert dispositions["LOT-MISS-9"] == "NO_EXACT_BATCH_ID_EVIDENCE"
    assert all(m["evidence_status"] == "POTENTIAL" for m in rm1["candidate_matches"])
    # Model never promotes to CONFIRMED
    if snapshot1.agent_analysis:
        assert all(f.status != "CONFIRMED" for f in snapshot1.agent_analysis.findings)

    # Plan includes ONLY matched affected batch (8 boxes), NEVER unrelated batch (20 boxes)
    plan1 = app.prepare_containment_plan(case1.case_id, snapshot1.investigation_id)
    actions1 = json.loads(plan1.plan_json)["actions"]
    assert len(actions1) == 1
    assert actions1[0]["target_batch_id"] == "LOT-HIT-1"
    assert actions1[0]["quantity_text"] == "8"

    # 2. Missing Batch Information + Recall with No Inventory Match
    case2 = app.create_case("Missing batch and no inventory match")
    app.ingest_recall_json(
        case2.case_id,
        _recall_json(
            [
                {
                    "event_id": "EV-201",
                    "recall_number": "REC-201",
                    "product_description": "Synthetic Drug Gamma",
                    "code_info": "Lot #: Not Available",
                }
            ]
        ),
        "missing-lot.json",
    )
    snapshot2 = asyncio.run(
        app.investigate(case2.case_id, "Check recall", allow_sqlite_fallback=True)
    )
    assert snapshot2.deterministic_assessments["recall_matching"]["candidate_matches"] == []
    with pytest.raises(DataValidationError, match="No matched"):
        app.prepare_containment_plan(case2.case_id, snapshot2.investigation_id)

    # 3. Ambiguous / Conflicting Evidence blocks automatic hold plan
    case3 = app.create_case("Conflicting evidence case")
    app.ingest_recall_json(
        case3.case_id,
        _recall_json(
            [
                {
                    "event_id": "EV-301",
                    "recall_number": "REC-301",
                    "product_description": "Synthetic Drug Delta",
                    "code_info": "Batch #: LOT-CONFLICT-1",
                }
            ]
        ),
        "conflict-recall.json",
    )
    app.ingest_trace_csv(
        case3.case_id,
        (
            b"relationship_id,relationship_type,batch_id,from_node_type,from_node_id,"
            b"to_node_type,to_node_id,status,quantity_text,unit\n"
            b"c1,RECEIPT,LOT-CONFLICT-1,SUPPLIER,S1,FACILITY,F1,CONFLICTING,10,boxes\n"
        ),
        "conflict-trace.csv",
    )
    app.ingest_inventory_csv(
        case3.case_id,
        (
            b"balance_id,batch_id,facility_id,observed_at,status,quantity_text,unit\n"
            b"bi1,LOT-CONFLICT-1,F1,2026-12-02T10:00:00Z,POTENTIAL,5,boxes\n"
        ),
        "conflict-inv.csv",
    )
    snapshot3 = asyncio.run(
        app.investigate(case3.case_id, "LOT-CONFLICT-1", allow_sqlite_fallback=True)
    )
    rm3 = snapshot3.deterministic_assessments["recall_matching"]
    assert rm3["candidate_matches"][0]["matched_trace_conflicts"]
    with pytest.raises(DataValidationError, match="No matched, fully reconciled"):
        app.prepare_containment_plan(case3.case_id, snapshot3.investigation_id)


def test_full_e2e_approval_rejection_and_security_boundaries(tmp_path: Path) -> None:
    app = _offline_app(tmp_path)
    secret = "e2e-operator-approval-secret-0123456789abcdef"
    sessions = LocalDemoSessions(secret)
    case_a = app.create_case("E2E Case A")
    case_b = app.create_case("E2E Case B")

    for case, batch, qty in ((case_a, "LOT-E2E-A", "12"), (case_b, "LOT-E2E-B", "7")):
        app.ingest_recall_json(
            case.case_id,
            _recall_json(
                [
                    {
                        "event_id": f"EV-{batch}",
                        "recall_number": f"REC-{batch}",
                        "product_description": f"Synthetic {batch}",
                        "recalling_firm": "Synthetic Supplier",
                        "code_info": f"Lot #: {batch}",
                    }
                ]
            ),
            f"{batch}-recall.json",
        )
        app.ingest_trace_csv(
            case.case_id,
            (
                "relationship_id,relationship_type,batch_id,from_node_type,from_node_id,"
                "to_node_type,to_node_id,status,quantity_text,unit\n"
                f"rel-{batch},RECEIPT,{batch},SUPPLIER,SUP-1,FACILITY,PHARM-1,"
                "CONFIRMED,100,boxes\n"
            ).encode(),
            f"{batch}-trace.csv",
        )
        app.ingest_inventory_csv(
            case.case_id,
            (
                "balance_id,batch_id,facility_id,observed_at,status,quantity_text,unit\n"
                f"bal-{batch},{batch},PHARM-1,2026-12-02T10:00:00Z,CONFIRMED,{qty},boxes\n"
            ).encode(),
            f"{batch}-inv.csv",
        )

    snap_a = asyncio.run(app.investigate(case_a.case_id, "LOT-E2E-A", allow_sqlite_fallback=True))
    snap_b = asyncio.run(app.investigate(case_b.case_id, "LOT-E2E-B", allow_sqlite_fallback=True))
    assert app.last_retrieval_status is not None
    assert app.last_retrieval_status["sag_errors"]  # SAG failure explicitly surfaced, not hidden

    plan_a = app.prepare_containment_plan(case_a.case_id, snap_a.investigation_id)
    plan_b = app.prepare_containment_plan(case_b.case_id, snap_b.investigation_id)

    ctx = sessions.login(secret)

    # Unauthorized non-human actor blocked
    with pytest.raises(ApprovalAuthorizationError):
        app.submit_human_decision(
            case_a.case_id,
            plan_a.plan_id,
            authorizer=sessions,
            context=ApprovalSubmissionContext(
                actor_id="llm", actor_source=ActorSource.LLM_AGENT
            ),
            decision=ApprovalDecision.APPROVE,
            reason="Automated LLM attempt",
        )

    # Cross-case approval blocked
    with pytest.raises(DataValidationError):
        app.submit_human_decision(
            case_b.case_id,
            plan_a.plan_id,
            authorizer=sessions,
            context=ctx,
            decision=ApprovalDecision.APPROVE,
            reason="Wrong case",
        )

    # Approval before verification blocked (unverified plan)
    unverified_payload = json.loads(plan_a.plan_json)
    unverified_payload["version"] = 2
    unverified_plan = app.storage.plans.create(
        PlanRecord(
            plan_id="unverified-plan-id",
            investigation_id=plan_a.investigation_id,
            version=2,
            plan_json=unverified_payload,
            plan_sha256=sha256_canonical_json(unverified_payload),
            evidence_snapshot_sha256=plan_a.evidence_snapshot_sha256,
            verification_status="PENDING",
            created_at=plan_a.created_at,
        )
    )
    with pytest.raises(IntegrityViolationError):
        app.submit_human_decision(
            case_a.case_id,
            unverified_plan.plan_id,
            authorizer=sessions,
            context=ctx,
            decision=ApprovalDecision.APPROVE,
            reason="Unverified plan",
        )

    # Case B: Reject -> execution blocked
    app.submit_human_decision(
        case_b.case_id,
        plan_b.plan_id,
        authorizer=sessions,
        context=ctx,
        decision=ApprovalDecision.REJECT,
        reason="Human rejected Case B hold.",
    )
    with pytest.raises(IntegrityViolationError, match="explicit.*APPROVE"):
        app.execute_approved_containment(
            case_b.case_id, plan_b.plan_id, verifier=sessions.verifier(ctx)
        )

    # Case A: Verify v2 plan and approve it
    app.storage.verification.verify_plan(unverified_plan.plan_id)
    first_approval = app.submit_human_decision(
        case_a.case_id,
        unverified_plan.plan_id,
        authorizer=sessions,
        context=ctx,
        decision=ApprovalDecision.APPROVE,
        reason="Human reviewed Case A evidence and verified plan.",
    )

    # Cross-case execution blocked
    with pytest.raises(DataValidationError):
        app.execute_approved_containment(
            case_b.case_id, unverified_plan.plan_id, verifier=sessions.verifier(ctx)
        )

    # Duplicate approval_id replay blocked
    with pytest.raises(DuplicateRecordError):
        ApprovalGateway(app.storage, authorizer=sessions).submit_decision(
            ApprovalRequest(
                approval_id=first_approval.approval_id,
                plan_id=unverified_plan.plan_id,
                plan_sha256=unverified_plan.plan_sha256,
                evidence_snapshot_sha256=unverified_plan.evidence_snapshot_sha256,
                approver_id=first_approval.approver_id,
                decision=ApprovalDecision.APPROVE,
                reason="Replay attempt",
            ),
            context=ctx,
        )

    # Valid execution + idempotency
    tasks1 = app.execute_approved_containment(
        case_a.case_id, unverified_plan.plan_id, verifier=sessions.verifier(ctx)
    )
    tasks2 = app.execute_approved_containment(
        case_a.case_id, unverified_plan.plan_id, verifier=sessions.verifier(ctx)
    )
    assert len(tasks1) == 1
    assert tasks1 == tasks2
    assert tasks1[0].quantity_text == "12"

    # Stale evidence snapshot invalidates approval if new evidence arrives
    app.submit_text(case_a.case_id, "Late arriving note after execution", "late.txt")
    assert (
        app.storage.approvals.get_active_for_plan(unverified_plan.plan_id) is None
    )

    # Full report + audit integrity verification
    report = app.build_investigation_report(case_a.case_id)
    assert report["case"]["status"] == "EXECUTED"
    assert len(report["containment_tasks"]) == 1
    assert len(report["containment_audit_events"]) == 1
    event_types = {e["event_type"] for e in report["lifecycle_audit_events"]}
    assert {
        "CASE_CREATED",
        "DOCUMENT_INGESTED",
        "EVIDENCE_PERSISTED",
        "EVIDENCE_RETRIEVED",
        "INVESTIGATION_COMPLETED",
        "RECALL_MATCHING_ASSESSED",
        "IMPACT_ASSESSED",
        "PLAN_GENERATED",
        "PLAN_VERIFIED",
        "HUMAN_APPROVED",
        "EXECUTION_AUTHORIZED",
        "SYNTHETIC_CONTAINMENT_EXECUTED",
    }.issubset(event_types)
    assert secret not in json.dumps(report)

    # Tampering lifecycle audit log fails closed
    raw_log = app.lifecycle_audit.path.read_text(encoding="utf-8")
    app.lifecycle_audit.path.write_text(raw_log.replace("CASE_CREATED", "TAMPERED"), "utf-8")
    with pytest.raises(AuditIntegrityError):
        app.lifecycle_audit.list_events()
