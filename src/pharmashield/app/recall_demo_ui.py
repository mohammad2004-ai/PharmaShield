"""Human-operated synthetic matching, review and local hold task screens."""

from __future__ import annotations

import json
from pathlib import Path

import streamlit as st

from pharmashield.app.recall_demo import DEMO_VERSION
from pharmashield.diagnostics import record_failure
from pharmashield.services import RecallSupplyChainMatchingService


def render_recall_demo(demo, case, root):
    st.subheader("Synthetic recall → human review → local hold")
    st.warning(
        "Synthetic exercise only. Exact batch matching remains POTENTIAL. "
        "A hold creates a local demo task, not a real pharmacy action."
    )
    try:
        demo._check_case(case.case_id)
    except Exception:
        st.info("Create a synthetic recall bundle in the sidebar to use this workflow.")
        return
    matching = RecallSupplyChainMatchingService(demo.storage).assess_case(case_id=case.case_id)
    for match in matching.candidate_matches:
        st.warning(f"{match.evidence_status} · {match.lot_value} · {match.match_disposition}")
        st.text(match.product_description)
        st.caption(
            "Literal source-backed batch lead; product identity is not independently confirmed."
        )
        for balance in match.matched_inventory_balances:
            st.write(
                f"Recorded stock: {balance.quantity_text} {balance.unit} at {balance.facility_id}"
            )
        with st.expander("Recall source and stock references"):
            st.json(match.model_dump(mode="json"))
    if st.button("Prepare verified synthetic hold plan"):
        try:
            demo.prepare_plan(case.case_id)
            st.rerun()
        except Exception as exc:
            ref = record_failure(exc, context={"stage": "prepare_synthetic_plan"})
            st.error(f"Plan preparation failed. No approval granted. Diagnostic: {ref}")
    investigations = [
        row
        for row in demo.storage.investigations.list_by_case(case.case_id)
        if json.loads(row.state_json).get("lane") == DEMO_VERSION
    ]
    if not investigations:
        st.info("Prepare a plan before requesting human review.")
        return
    plan = demo.storage.plans.get_latest_for_investigation(investigations[-1].investigation_id)
    st.write(f"Plan version {plan.version} · verification {plan.verification_status}")
    st.code(plan.plan_id)
    st.caption("Plan SHA256 (approval is bound to this exact plan and evidence snapshot):")
    st.code(plan.plan_sha256)
    payload = json.loads(plan.plan_json)
    for action in payload["actions"]:
        st.write(
            f"PROPOSED SYNTHETIC HOLD: {action['quantity_text']} {action['unit']} · "
            f"{action['target_batch_id']} · {action['target_facility_id']}"
        )
    with st.expander("Plan evidence and verification details"):
        st.json(payload)
    session_key = "synthetic_approval_session"
    if session_key in st.session_state and not demo.sessions.is_active(
        st.session_state[session_key]
    ):
        del st.session_state[session_key]
        st.warning("Human review session expired or was reset. Re-authenticate to continue.")
    if session_key not in st.session_state:
        if not demo.sessions.is_configured:
            st.error(
                "Human review credential is not configured in this server process. "
                "Start the demo with scripts/start-recall-demo.ps1."
            )
            return
        with st.form("demo-login"):
            secret = st.text_input(
                "Local demo credential from the launcher terminal", type="password"
            )
            if st.form_submit_button("Unlock human demo review"):
                cleaned = secret.strip() if isinstance(secret, str) else ""
                try:
                    st.session_state[session_key] = demo.sessions.login(cleaned)
                    st.rerun()
                except Exception as exc:
                    ref = record_failure(
                        exc,
                        context={
                            "stage": "synthetic_demo_login",
                            "case_id": case.case_id,
                            "credential_configured": demo.sessions.is_configured,
                            "provided_length": len(cleaned),
                        },
                    )
                    st.error(
                        "Demo credential rejected. Use the current local launcher credential. "
                        f"Diagnostic: {ref}"
                    )
        return
    context = st.session_state[session_key]
    if st.button("Lock human review"):
        demo.sessions.logout(context)
        del st.session_state[session_key]
        st.rerun()
    with st.form(f"review-{plan.plan_id}"):
        decision = st.selectbox("Human decision", ["REQUEST_MORE_EVIDENCE", "REJECT", "APPROVE"])
        reason = st.text_area("Human review reason")
        reviewed = st.checkbox(
            "I reviewed this exact synthetic plan, source references and quantity."
        )
        if st.form_submit_button("Record human decision"):
            if not reviewed or not reason.strip():
                st.error("Review the plan and provide a reason before recording a decision.")
            else:
                try:
                    demo.decide(
                        case.case_id,
                        plan.plan_id,
                        context=context,
                        decision=decision,
                        reason=reason,
                    )
                    demo.export_result(Path(root) / "recall-result.json")
                    st.rerun()
                except Exception as exc:
                    ref = record_failure(exc, context={"stage": "synthetic_human_decision"})
                    st.error(f"Decision not verified. Inspect recorded history. Diagnostic: {ref}")
    approval = demo.storage.approvals.get_active_for_plan(plan.plan_id)
    st.write("Current recorded decision:", approval.decision.value if approval else "NONE")
    if st.button(
        "Create approved local demo hold",
        disabled=not (approval and approval.decision == "APPROVE"),
    ):
        try:
            tasks = demo.execute(case.case_id, plan.plan_id, context=context)
            demo.export_result(Path(root) / "recall-result.json")
            st.success(f"Persisted {len(tasks)} local synthetic hold task(s); audit verified.")
        except Exception as exc:
            ref = record_failure(exc, context={"stage": "synthetic_hold_execution"})
            st.error(
                f"Execution was not verified. Inspect history before retrying. Diagnostic: {ref}"
            )
    for task in demo.storage.containment_tasks.list_by_plan(plan.plan_id):
        st.success(
            f"LOCAL DEMO TASK {task.status.value}: {task.quantity_text} {task.unit} · "
            f"{task.target_batch_id} · {task.target_facility_id}"
        )
        st.caption(f"Task reference: {task.task_id}")
