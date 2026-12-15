"""Local synthetic-evidence investigation UI. Start using scripts/start-demo.ps1."""
from __future__ import annotations

import asyncio
import os
from pathlib import Path

import streamlit as st

from pharmashield.agents.state import InvestigationSnapshot
from pharmashield.app.service import MAX_SOURCE_BYTES, PharmaShieldApplication
from pharmashield.exceptions import DataValidationError
from pharmashield.retrieval.provenance import revalidate_retrieved_evidence

st.set_page_config(page_title="PharmaShield AI", page_icon="🛡️", layout="wide")
st.title("PharmaShield AI")
st.caption("Synthetic evidence investigation · Local Ollama + SAG/LanceDB · Human review")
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
with st.sidebar:
    st.header("Cases")
    with st.form("new-case"):
        title = st.text_input("Synthetic case title", max_chars=200)
        if st.form_submit_button("Create case"):
            try:
                app.create_case(title)
                st.rerun()
            except DataValidationError as exc:
                st.error(str(exc))
    cases = app.storage.cases.list_all()
    if not cases:
        st.info("Create a synthetic case to begin.")
        st.stop()
    case = st.selectbox("Selected case", cases, format_func=lambda x: x.title)
    st.code(case.case_id)
    st.caption("Model conclusions always require qualified human review.")

source_tab, analysis_tab, history_tab = st.tabs(["Source evidence", "Investigation", "History"])
with source_tab:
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
    for row in app.storage.evidence_records.list_by_case(case.case_id):
        with st.expander(f"UNVERIFIED SOURCE · {row.evidence_id}"):
            st.json({"document_id": row.document_id, "provenance": row.provenance_json})
            st.text(row.original_payload_json)

with analysis_tab:
    objective = st.text_input(
        "Evidence question", value="Trace the synthetic batch source evidence",
    )
    if st.button("Run real investigation", type="primary"):
        try:
            with st.spinner("Real local processing: Index → Extract → Search → analysis…"):
                result = asyncio.run(app.investigate(case.case_id, objective))
            st.info(f"Investigation state: {result.status}")
        except DataValidationError as exc:
            st.error(str(exc))
        except Exception:
            st.error("Investigation incomplete. Inspect case history and private diagnostics.")
    records = app.storage.investigations.list_by_case(case.case_id)
    if records:
        snapshot = InvestigationSnapshot.model_validate_json(records[-1].state_json)
        st.subheader(snapshot.status)
        st.write("Completed workflow stages:", snapshot.stage_history)
        for error in snapshot.errors:
            st.error(error)
        for gap in snapshot.evidence_gaps:
            st.warning(gap)
        with st.expander("Historical deterministic assessments and source references"):
            st.caption("Recorded at investigation time; no clinical or regulatory certification.")
            st.json(snapshot.deterministic_assessments)
        if snapshot.agent_analysis:
            for finding in snapshot.agent_analysis.findings:
                st.warning(f"{finding.status} · {finding.authoritative_statement}")
                st.write("Evidence references:", finding.evidence_ids)
            st.caption("Model prose is non-authoritative and is not rendered as a conclusion.")
        for item in snapshot.retrieved_evidence:
            try:
                trusted = revalidate_retrieved_evidence(app.storage, item)
                with st.expander(f"Source-backed evidence · {trusted.evidence_id}"):
                    st.text(trusted.content)
                    st.json({"source": trusted.document_id, "locator": trusted.locator,
                             "sha256": trusted.source_sha256})
            except Exception:
                st.error("REJECTED EVIDENCE · Stored provenance is no longer valid.")
with history_tab:
    for row in app.storage.investigations.list_by_case(case.case_id):
        st.json({"investigation_id": row.investigation_id, "status": row.status,
                 "version": row.state_version, "updated_at": row.updated_at})
