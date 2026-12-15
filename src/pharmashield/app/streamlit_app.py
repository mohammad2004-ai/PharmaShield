"""Local synthetic-evidence investigation UI. Start using scripts/start-demo.ps1."""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
from pathlib import Path

import streamlit as st

from pharmashield.agents.state import InvestigationSnapshot
from pharmashield.agents.workflow import InvestigationWorkflow
from pharmashield.app.recall_demo import DEMO_VERSION, LocalDemoSessions, SyntheticRecallDemo
from pharmashield.app.recall_demo_ui import render_recall_demo
from pharmashield.app.service import MAX_SOURCE_BYTES, PharmaShieldApplication
from pharmashield.diagnostics import record_failure
from pharmashield.domain import ApprovalDecision
from pharmashield.exceptions import DataValidationError, IntegrityViolationError
from pharmashield.retrieval.provenance import revalidate_retrieved_evidence
from pharmashield.services import (
    InventoryReconciliationService,
    RecallIntelligenceService,
    RecallReferenceMatchingService,
    RecallSupplyChainMatchingService,
    TraceService,
)

st.set_page_config(page_title="PharmaShield AI", page_icon="🛡️", layout="wide")
st.title("PharmaShield AI")
st.caption(
    "Synthetic evidence investigation · Local Ollama + SAG/LanceDB · "
    "Deterministic recall matching · Human review"
)
st.warning(
    "Research prototype. Synthetic data only. No prescribing, treatment decisions, regulatory "
    "certification or autonomous containment. Missing records never establish medicine safety."
)
st.caption(
    "Status key: CONFIRMED = deterministic source-backed service result; "
    "POTENTIAL / UNRESOLVED = review; UNVERIFIED = submitted source; REJECTED = invalid provenance."
)


@st.cache_resource
def application(root: str):
    return PharmaShieldApplication(Path(root))


app = application(os.environ.get("PHARMASHIELD_APP_DATA", "data/runtime/app"))


def _secret_fingerprint(secret: str | None) -> str:
    cleaned = secret.strip() if isinstance(secret, str) else ""
    if not cleaned:
        return "unconfigured"
    return hashlib.sha256(cleaned.encode("utf-8")).hexdigest()


@st.cache_resource
def synthetic_demo(root: str, secret_fingerprint: str):
    return SyntheticRecallDemo(
        application(root).storage,
        approval_secret=os.environ.get("PHARMASHIELD_DEMO_APPROVAL_SECRET"),
    )


@st.cache_resource
def operator_sessions(secret_fingerprint: str):
    return LocalDemoSessions(os.environ.get("PHARMASHIELD_DEMO_APPROVAL_SECRET"))


secret_fp = _secret_fingerprint(os.environ.get("PHARMASHIELD_DEMO_APPROVAL_SECRET"))
demo = (
    synthetic_demo(str(app.root), secret_fp)
    if os.environ.get("PHARMASHIELD_SYNTHETIC_DEMO") == "1"
    else None
)
sessions = demo.sessions if demo is not None else operator_sessions(secret_fp)

with st.sidebar:
    st.header("Cases")
    launcher_sid = os.environ.get("PHARMASHIELD_LAUNCHER_SESSION_ID")
    if launcher_sid:
        st.caption(f"Launcher session: `{launcher_sid}`")
    if demo is not None:
        variant = st.selectbox("Synthetic recall bundle", ["A", "B", "REF"])
        if st.button("Create synthetic recall bundle"):
            demo.seed(variant)
            st.rerun()
    with st.form("new-case"):
        title = st.text_input("Synthetic case title", max_chars=200)
        if st.form_submit_button("Create case"):
            try:
                app.create_case(title)
                st.rerun()
            except DataValidationError as exc:
                st.error(str(exc))
    if st.button("Load synthetic reference dataset"):
        try:
            app.load_synthetic_reference_scenario()
            st.rerun()
        except Exception as exc:
            st.error(f"Could not load synthetic reference dataset: {exc}")
    cases = app.storage.cases.list_all()
    if not cases:
        st.info("Create a synthetic case to begin.")
        st.stop()
    case = st.selectbox(
        "Selected case", cases, format_func=lambda x: f"{x.title} [{x.status.value}]"
    )
    st.code(case.case_id)
    st.caption(f"Case status: {case.status.value}")
    try:
        lifecycle_events = [
            e.model_dump(mode="json")
            for e in app.lifecycle_audit.list_events(case_id=case.case_id)
        ]
        wf_state = RecallReferenceMatchingService(app.storage).determine_lifecycle_state(
            case_id=case.case_id,
            lifecycle_events=lifecycle_events,
        )
        st.caption(f"Workflow state: `{wf_state}`")
    except Exception:
        pass
    st.caption("Model conclusions always require qualified human review.")

(
    source_tab,
    dashboard_tab,
    analysis_tab,
    impact_tab,
    recall_tab,
    audit_tab,
) = st.tabs([
    "Source evidence",
    "Dashboard",
    "Investigation",
    "Impact assessment",
    "Synthetic recall & containment",
    "Audit & reports",
])

with source_tab:
    st.subheader("Source evidence & recall management")
    with st.form("submit-source", clear_on_submit=True):
        text = st.text_area("Synthetic source text", height=170, max_chars=100_000)
        upload = st.file_uploader("Or upload UTF-8 synthetic text", type=["txt"])
        if st.form_submit_button("Persist original evidence"):
            try:
                if upload is not None:
                    if upload.size > MAX_SOURCE_BYTES:
                        raise DataValidationError("Upload exceeds 25 MiB.")
                    text = upload.getvalue().decode("utf-8")
                row = app.submit_text(case.case_id, text, upload.name if upload else "source.txt")
                st.success(f"Evidence persisted (not yet verified): {row.evidence_id}")
            except (ValueError, DataValidationError) as exc:
                st.error(str(exc))

    col_recall, col_files = st.columns(2)
    with col_recall:
        with st.form("structured-recall-intake", clear_on_submit=False):
            st.markdown("**Structured synthetic recall notice**")
            recall_id = st.text_input("Recall number", value="SYNTH-REC-001")
            event_id = st.text_input("Event ID", value="SYNTH-EVT-001")
            product_desc = st.text_input(
                "Product description", value="SYNTHETIC DEMO PRODUCT - NOT A REAL RECALL"
            )
            firm = st.text_input("Recalling firm / manufacturer", value="Synthetic Supplier")
            classification = st.selectbox("Classification", ["Class I", "Class II", "Class III"])
            lot_code = st.text_input("Lot / Batch code info", value="Lot #: SYNTH-LOT-001")
            reason_recall = st.text_input(
                "Reason for recall", value="Synthetic exercise only; no clinical claim."
            )
            init_date = st.text_input("Initiation date (YYYY-MM-DD)", value="2026-12-15")
            if st.form_submit_button("Ingest structured recall notice"):
                try:
                    payload = {
                        "meta": {"last_updated": init_date.strip() or "2026-12-15"},
                        "results": [
                            {
                                "event_id": event_id.strip(),
                                "recall_number": recall_id.strip(),
                                "product_description": product_desc.strip(),
                                "recalling_firm": firm.strip(),
                                "classification": classification,
                                "reason_for_recall": reason_recall.strip(),
                                "recall_initiation_date": init_date.strip(),
                                "code_info": lot_code.strip(),
                            }
                        ],
                    }
                    assessment = app.ingest_recall_json(
                        case.case_id,
                        json.dumps(payload, ensure_ascii=False).encode("utf-8"),
                        f"{recall_id.strip() or 'recall'}.json",
                    )
                    st.success(
                        f"Ingested {len(assessment.products)} recall product(s) "
                        "with SHA-256 provenance."
                    )
                    st.rerun()
                except (ValueError, DataValidationError, IntegrityViolationError) as exc:
                    st.error(str(exc))

    with col_files:
        with st.form("structured-file-upload", clear_on_submit=True):
            st.markdown("**Upload supported files (JSON, CSV, PDF, XLSX)**")
            file_kind = st.selectbox(
                "File role",
                [
                    "Recall notice (openFDA JSON)",
                    "Product catalog (synthetic JSON)",
                    "Supply-chain trace (CSV)",
                    "Inventory balance (CSV)",
                    "Evidence document (PDF)",
                    "Workbook (XLSX)",
                ],
            )
            structured_file = st.file_uploader(
                "Choose file", type=["json", "csv", "pdf", "xlsx"], key="structured-uploader"
            )
            if st.form_submit_button("Ingest supported file"):
                if structured_file is None:
                    st.error("Select a supported file before ingesting.")
                else:
                    try:
                        raw_bytes = structured_file.getvalue()
                        fname = structured_file.name
                        if file_kind.startswith("Recall notice"):
                            res = app.ingest_recall_json(case.case_id, raw_bytes, fname)
                            st.success(
                                f"Ingested {len(res.products)} recall product(s) from {fname}."
                            )
                        elif file_kind.startswith("Product catalog"):
                            rows = app.ingest_product_catalog_json(case.case_id, raw_bytes, fname)
                            st.success(f"Ingested {len(rows)} catalog product(s) from {fname}.")
                        elif file_kind.startswith("Supply-chain trace"):
                            rows = app.ingest_trace_csv(case.case_id, raw_bytes, fname)
                            st.success(f"Ingested {len(rows)} trace edge record(s) from {fname}.")
                        elif file_kind.startswith("Inventory balance"):
                            rows = app.ingest_inventory_csv(case.case_id, raw_bytes, fname)
                            st.success(f"Ingested {len(rows)} inventory record(s) from {fname}.")
                        elif file_kind.startswith("Evidence document"):
                            rows = app.ingest_pdf(case.case_id, raw_bytes, fname)
                            st.success(f"Ingested {len(rows)} PDF page record(s) from {fname}.")
                        else:
                            rows = app.ingest_xlsx(case.case_id, raw_bytes, fname)
                            st.success(f"Ingested {len(rows)} XLSX row record(s) from {fname}.")
                        st.rerun()
                    except (ValueError, DataValidationError, IntegrityViolationError) as exc:
                        st.error(str(exc))

    recall_rows = app.storage.evidence_records.list_by_case(
        case.case_id, record_type="recall_product"
    )
    if recall_rows:
        st.markdown("**Extracted recall products & potential lots**")
        try:
            targets = RecallIntelligenceService(app.storage).list_case_targets(
                case_id=case.case_id
            )
            for prod in targets.products:
                label = prod.recall_number or prod.event_id
                with st.expander(f"RECALL PRODUCT · {label} · {prod.product_description}"):
                    st.json(prod.model_dump(mode="json"))
        except Exception as exc:
            st.error(f"Recall provenance check failed: {exc}")

    for row in app.storage.evidence_records.list_by_case(case.case_id):
        with st.expander(f"UNVERIFIED SOURCE · {row.evidence_id}"):
            st.json({
                "document_id": row.document_id,
                "record_type": row.record_type,
                "provenance": row.provenance_json,
            })
            st.text(row.original_payload_json)

with dashboard_tab:
    st.subheader("System & case overview")
    st.info(
        "Operational separation: Synthetic Demo data is strictly isolated from real-world "
        "action; AI findings are non-authoritative (POTENTIAL/MISSING/UNRESOLVED) and never "
        "override deterministic matching."
    )
    all_cases = app.storage.cases.list_all()
    total_investigations = sum(
        len(app.storage.investigations.list_by_case(c.case_id)) for c in all_cases
    )
    total_recalls = sum(
        len(app.storage.evidence_records.list_by_case(c.case_id, record_type="recall_product"))
        for c in all_cases
    )
    pending_approvals = sum(
        1 for c in all_cases if c.status.value == "AWAITING_APPROVAL"
    )
    completed_tasks = sum(
        len(app.storage.containment_tasks.list_by_plan(p.plan_id))
        for c in all_cases
        for inv in app.storage.investigations.list_by_case(c.case_id)
        for p in app.storage.plans.list_by_investigation(inv.investigation_id)
    )
    m1, m2, m3, m4, m5 = st.columns(5)
    m1.metric("Cases", len(all_cases))
    m2.metric("Investigations", total_investigations)
    m3.metric("Recall products", total_recalls)
    m4.metric("Awaiting approval", pending_approvals)
    m5.metric("Synthetic holds", completed_tasks)

    if st.button("Check Ollama & SAG runtime status"):
        try:
            o_health = asyncio.run(app.ollama.healthcheck())
            s_health = asyncio.run(app.retriever.healthcheck())
            st.session_state["runtime_health"] = {
                "ollama": o_health.model_dump(mode="json"),
                "sag": s_health.model_dump(mode="json"),
            }
        except Exception as exc:
            st.error(f"Healthcheck failed: {exc}")
    if "runtime_health" in st.session_state:
        st.json(st.session_state["runtime_health"])
    else:
        st.caption("Click 'Check Ollama & SAG runtime status' to probe local Ollama and SAG.")

with analysis_tab:
    st.subheader("LangGraph investigation & deterministic trace")
    retrieval_mode = st.radio(
        "Retrieval mode",
        ["Require SAG (strict)", "Allow SQLite fallback when SAG is unavailable"],
        horizontal=True,
    )
    objective = st.text_input(
        "Evidence question", value="Trace the synthetic batch source evidence",
    )
    if st.button("Run real investigation", type="primary"):
        try:
            with st.spinner("Real local processing: Index → Extract → Search → analysis…"):
                result = asyncio.run(
                    app.investigate(
                        case.case_id,
                        objective,
                        allow_sqlite_fallback=(retrieval_mode != "Require SAG (strict)"),
                    )
                )
            st.info(f"Investigation state: {result.status}")
            st.session_state["last_retrieval_status"] = app.last_retrieval_status
        except DataValidationError as exc:
            st.error(str(exc))
        except Exception as exc:
            ref = record_failure(exc, context={"stage": "ui_investigate", "case_id": case.case_id})
            st.error(
                f"Investigation incomplete. Inspect case history and private diagnostics ({ref})."
            )

    if "last_retrieval_status" in st.session_state and st.session_state["last_retrieval_status"]:
        r_status = st.session_state["last_retrieval_status"]
        if r_status.get("sag_errors"):
            st.warning(
                "SAG unavailable — SQLite lexical fallback was used. "
                f"SAG errors: {r_status['sag_errors']}"
            )
        else:
            st.success(f"Retrieval backends observed: {r_status.get('backends_observed')}")

    records = [row for row in app.storage.investigations.list_by_case(case.case_id)
               if json.loads(row.state_json).get("lane") != DEMO_VERSION]
    if records:
        snapshot = InvestigationSnapshot.model_validate_json(records[-1].state_json)
        st.subheader(snapshot.status)
        st.write("Completed workflow stages:", snapshot.stage_history)
        for error in snapshot.errors:
            st.error(error)
        for gap in snapshot.evidence_gaps:
            st.warning(gap)
        for conflict in snapshot.conflicts:
            st.warning(f"Conflict to review: {conflict}")
        with st.expander("Historical deterministic assessments and source references"):
            st.caption("Recorded at investigation time; no clinical or regulatory certification.")
            st.json(snapshot.deterministic_assessments)
        verified_ids = set()
        try:
            trusted_list = InvestigationWorkflow.revalidate_snapshot(app.storage, snapshot)
            verified_ids = {item.evidence_id for item in trusted_list}
        except Exception:
            for item in snapshot.retrieved_evidence:
                try:
                    verified_ids.add(revalidate_retrieved_evidence(app.storage, item).evidence_id)
                except Exception:
                    pass
        if snapshot.agent_analysis:
            st.markdown("**AI Findings (Non-authoritative — requires human review)**")
            for finding in snapshot.agent_analysis.findings:
                if set(finding.evidence_ids).issubset(verified_ids):
                    st.warning(f"{finding.status} · {finding.authoritative_statement}")
                    st.write("Evidence references:", finding.evidence_ids)
                else:
                    st.error("REJECTED FINDING · Source evidence is no longer verified.")
            st.caption("Model prose is non-authoritative and is not rendered as a conclusion.")
        for item in snapshot.retrieved_evidence:
            try:
                trusted = revalidate_retrieved_evidence(app.storage, item)
                ev_hdr = (
                    f"Source-backed evidence ({trusted.retrieval_method}) · "
                    f"{trusted.evidence_id}"
                )
                with st.expander(ev_hdr):
                    st.text(trusted.content)
                    st.json({
                        "source": trusted.document_id,
                        "locator": trusted.locator,
                        "source_sha256": trusted.source_sha256,
                        "content_sha256": trusted.content_sha256,
                    })
            except Exception:
                st.error("REJECTED EVIDENCE · Stored provenance is no longer valid.")

    trace_graph = TraceService(app.storage).build_graph(case_id=case.case_id)
    with st.expander("Deterministic supply-chain trace graph"):
        st.json(trace_graph.model_dump(mode="json"))

with impact_tab:
    st.subheader("Deterministic impact & recall matching assessment")
    ev_rows = app.storage.evidence_records.list_by_case(case.case_id)
    has_recall = any(r.record_type == "recall_product" for r in ev_rows)
    if has_recall:
        try:
            matching = RecallSupplyChainMatchingService(app.storage).assess_case(
                case_id=case.case_id
            )
            st.markdown("**Deterministic recall-to-supply-chain candidate matches**")
            for m in matching.candidate_matches:
                st.warning(
                    f"{m.evidence_status} · {m.lot_value} · {m.match_disposition} — "
                    f"{m.product_description}"
                )
            with st.expander("Full recall matching breakdown"):
                st.json(matching.model_dump(mode="json"))

            ref_matching = RecallReferenceMatchingService(app.storage).assess_case(
                case_id=case.case_id
            )
            st.markdown("**Multi-rule recall reference & confidence evaluation**")
            st.caption(f"Summary counts: `{ref_matching.summary_counts}`")
            for finding in ref_matching.findings:
                label_id = finding.lot_or_batch_id or finding.recall_number or finding.finding_id
                st.write(
                    f"- `{finding.classification}` (`{finding.confidence}`, rule "
                    f"`{finding.rule_id}`) · **{label_id}** — {finding.rationale}"
                )
            with st.expander("Full multi-rule reference matching JSON"):
                st.json(ref_matching.model_dump(mode="json"))
        except Exception as exc:
            st.error(f"Recall matching failed: {exc}")
    else:
        st.info("Ingest a recall notice (JSON) to compute deterministic recall matching.")

    try:
        inv_assessment = InventoryReconciliationService(app.storage).assess_case(
            case_id=case.case_id
        )
        st.markdown("**Inventory reconciliation & impact calculation**")
        if inv_assessment.impact_assessment:
            for line in inv_assessment.impact_assessment.lines:
                st.write(
                    f"Batch `{line.batch_id}` @ `{line.facility_id}` — "
                    f"confirmed={line.confirmed_quantity_text or '0'} {line.unit or ''}, "
                    f"potential={line.potential_quantity_text or '0'}, "
                    f"unknown={line.unknown_quantity}"
                )
        with st.expander("Full inventory & impact JSON"):
            st.json(inv_assessment.model_dump(mode="json"))
    except Exception as exc:
        st.error(f"Inventory assessment failed: {exc}")

    non_demo_invs = [
        row for row in app.storage.investigations.list_by_case(case.case_id)
        if json.loads(row.state_json).get("lane") != DEMO_VERSION
    ]
    if non_demo_invs and has_recall:
        if st.button("Generate & verify containment plan from investigation"):
            try:
                plan = app.prepare_containment_plan(
                    case.case_id, non_demo_invs[-1].investigation_id
                )
                st.success(f"Verified schema-v2 plan {plan.plan_id} ({plan.verification_status}).")
                st.rerun()
            except Exception as exc:
                st.error(f"Plan generation blocked: {exc}")

with recall_tab:
    if demo is not None:
        render_recall_demo(demo, case, app.root)
    else:
        non_demo_invs = [
            row for row in app.storage.investigations.list_by_case(case.case_id)
            if json.loads(row.state_json).get("lane") != DEMO_VERSION
        ]
        plans = [
            p
            for inv in non_demo_invs
            for p in app.storage.plans.list_by_investigation(inv.investigation_id)
        ]
        if not plans:
            st.info(
                "Generate a verified plan in 'Impact assessment' or launch with "
                "scripts/start-recall-demo.ps1 for the pre-seeded synthetic recall demo."
            )
        else:
            latest_plan = plans[-1]
            st.subheader("Human review & synthetic containment")
            st.write(
                f"Plan {latest_plan.plan_id} · v{latest_plan.version} · "
                f"{latest_plan.verification_status}"
            )
            st.code(latest_plan.plan_sha256)
            st.json(json.loads(latest_plan.plan_json))
            s_key = "operator_approval_session"
            if s_key in st.session_state and not sessions.is_active(st.session_state[s_key]):
                del st.session_state[s_key]
            if s_key not in st.session_state:
                if not sessions.is_configured:
                    st.error(
                        "Operator approval credential is not configured "
                        "(PHARMASHIELD_DEMO_APPROVAL_SECRET)."
                    )
                else:
                    with st.form("operator-login"):
                        op_secret = st.text_input("Operator credential", type="password")
                        if st.form_submit_button("Unlock human review"):
                            try:
                                st.session_state[s_key] = sessions.login(op_secret.strip())
                                st.rerun()
                            except Exception as exc:
                                ref = record_failure(exc, context={"stage": "operator_login"})
                                st.error(f"Credential rejected. Diagnostic: {ref}")
            else:
                ctx = st.session_state[s_key]
                if st.button("Lock human review", key="operator-lock"):
                    sessions.logout(ctx)
                    del st.session_state[s_key]
                    st.rerun()
                active_appr = app.storage.approvals.get_active_for_plan(latest_plan.plan_id)
                finalized_op = active_appr is not None and active_appr.decision in {
                    ApprovalDecision.APPROVE,
                    ApprovalDecision.REJECT,
                }
                with st.form("operator-decision"):
                    dec = st.selectbox(
                        "Decision",
                        ["REQUEST_MORE_EVIDENCE", "REJECT", "APPROVE"],
                        disabled=finalized_op,
                    )
                    rsn = st.text_area("Review reason", disabled=finalized_op)
                    confirmed_op = st.checkbox(
                        "I reviewed this exact synthetic plan, source references and quantity.",
                        disabled=finalized_op,
                    )
                    if st.form_submit_button("Submit human decision", disabled=finalized_op):
                        if not confirmed_op or not rsn.strip():
                            st.error(
                                "Confirm plan review and enter a non-empty reason before deciding."
                            )
                        else:
                            try:
                                app.submit_human_decision(
                                    case.case_id,
                                    latest_plan.plan_id,
                                    authorizer=sessions,
                                    context=ctx,
                                    decision=ApprovalDecision(dec),
                                    reason=rsn,
                                )
                                st.rerun()
                            except Exception as exc:
                                st.error(f"Decision rejected: {exc}")
                active_appr = app.storage.approvals.get_active_for_plan(latest_plan.plan_id)
                st.write("Active approval:", active_appr.decision.value if active_appr else "NONE")
                if active_appr is not None:
                    st.caption(
                        f"Actor `{active_appr.approver_id}` · `{active_appr.decided_at}` · "
                        f"Reason: {active_appr.reason or 'N/A'}"
                    )
                if st.button(
                    "Execute approved synthetic hold",
                    disabled=not (active_appr and active_appr.decision == ApprovalDecision.APPROVE),
                ):
                    try:
                        created_tasks = app.execute_approved_containment(
                            case.case_id, latest_plan.plan_id, verifier=sessions.verifier(ctx)
                        )
                        st.success(f"Created {len(created_tasks)} synthetic hold task(s).")
                        st.rerun()
                    except Exception as exc:
                        st.error(f"Execution blocked: {exc}")
                existing_tasks = app.storage.containment_tasks.list_by_plan(latest_plan.plan_id)
                for t in existing_tasks:
                    st.success(
                        f"SYNTHETIC HOLD TASK {t.status.value}: {t.quantity_text} {t.unit} · "
                        f"{t.target_batch_id} @ {t.target_facility_id} (`{t.task_id}`)"
                    )
                if existing_tasks and st.button("Mark synthetic containment simulation completed"):
                    try:
                        app.acknowledge_synthetic_containment(
                            case.case_id, latest_plan.plan_id, verifier=sessions.verifier(ctx)
                        )
                        st.rerun()
                    except Exception as exc:
                        st.error(f"Completion acknowledgment blocked: {exc}")

with audit_tab:
    st.subheader("Investigation history, audit trail & final report")
    for row in app.storage.investigations.list_by_case(case.case_id):
        st.json({
            "investigation_id": row.investigation_id,
            "status": row.status,
            "version": row.state_version,
            "updated_at": row.updated_at,
        })
    try:
        report = app.build_investigation_report(case.case_id)
        st.markdown("**Containment ledger (`audit_events` hash-chained)**")
        st.json(report["containment_audit_events"])
        st.markdown("**Lifecycle audit events (hash-chained JSONL)**")
        st.json(report["lifecycle_audit_events"])
        with st.expander("Full investigation report JSON"):
            st.json(report)
        st.download_button(
            "Download final investigation report (JSON)",
            data=json.dumps(report, indent=2, ensure_ascii=False),
            file_name=f"pharmashield-report-{case.case_id}.json",
            mime="application/json",
        )
    except Exception as exc:
        st.error(f"Audit/report verification failed: {exc}")
