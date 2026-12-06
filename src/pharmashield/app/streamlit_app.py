"""Streamlit local UI entrypoint for PharmaShield AI.

Strictly presentation-only and read-only:
- Bootstraps via `ApplicationWorkspaceService.from_env()` (`AppSettings.from_env()` and
  `StorageContext`).
- Never executes direct SQL or imports storage repositories.
- Never recomputes inventory impact math or promotes POTENTIAL evidence to CONFIRMED.
- Keeps approval submission and containment task creation/execution disabled.
"""

from __future__ import annotations

import streamlit as st

from pharmashield.app.presenters import (
    build_audit_event_rows,
    build_candidate_detail_summary,
    build_case_rows,
    build_impact_line_rows,
    build_plan_action_rows,
    build_recall_candidate_lot_rows,
    build_recall_matching_rows,
    build_recall_product_rows,
    build_reconciled_balance_rows,
    build_trace_edge_rows,
    collect_trace_query_options,
    format_evidence_refs,
    split_trace_edges_by_certainty,
)
from pharmashield.domain.trace import TraceNode
from pharmashield.exceptions import PharmaShieldError
from pharmashield.services.workspace_service import (
    ApplicationWorkspaceService,
    CaseWorkspaceSnapshot,
    WorkspaceOverview,
)


def _render_overview_tab(overview: WorkspaceOverview) -> None:
    st.subheader("Overview & Cases")
    runtime = overview.runtime

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Environment", runtime.env)
    c2.metric("Cases", runtime.total_cases)
    c3.metric("Audit Events", runtime.audit_event_count)
    c4.metric(
        "Audit Chain Integrity",
        "VERIFIED" if runtime.audit_chain_valid else "INTEGRITY_ERROR",
    )

    if not runtime.audit_chain_valid and runtime.audit_chain_error:
        st.error(f"Audit ledger/projection verification failed: {runtime.audit_chain_error}")

    with st.expander("Storage & Runtime Diagnostics", expanded=True):
        diag_col1, diag_col2 = st.columns(2)
        with diag_col1:
            st.markdown("**Operational SQLite Storage**")
            st.code(
                "\n".join(
                    [
                        f"db_target: {runtime.db_target}",
                        f"audit_path: {runtime.audit_path}",
                        f"read_only_storage: {runtime.read_only_storage}",
                        f"sqlite_version: {runtime.sqlite_version}",
                        f"journal_mode: {runtime.journal_mode}",
                        f"wal_verified: {runtime.wal_verified}",
                        f"foreign_keys_enabled: {runtime.foreign_keys_enabled}",
                        f"busy_timeout_ms: {runtime.busy_timeout_ms}",
                        f"applied_migrations: {runtime.applied_migrations}",
                    ]
                ),
                language="text",
            )
        with diag_col2:
            st.markdown("**Optional AI / Retrieval Runtimes**")
            st.info(f"SAG Status ({runtime.sag_status}): {runtime.sag_notice}")
            st.info(f"Ollama Status ({runtime.ollama_status}): {runtime.ollama_notice}")
            st.caption(
                f"Configured retrieval_backend={runtime.retrieval_backend_configured} | "
                f"sag_index_path={runtime.sag_index_path or 'Not set'} | "
                f"ollama_base_url={runtime.ollama_base_url or 'Not set'}"
            )

    st.markdown("### Persisted Recall Cases")
    if not overview.cases:
        st.info(
            "Database initialized cleanly, but no recall cases have been persisted yet. "
            "Ingest a synthetic or openFDA fixture into this database to inspect investigations."
        )
        return

    st.dataframe(build_case_rows(overview.cases), use_container_width=True, hide_index=True)


def _render_recall_intelligence_tab(snapshot: CaseWorkspaceSnapshot) -> None:
    st.subheader("Recall Intelligence")
    if snapshot.recall_error is not None:
        st.warning(
            f"Recall Intelligence unavailable ({snapshot.recall_error.error_type}): "
            f"{snapshot.recall_error.message}"
        )
        return

    assessment = snapshot.recall_assessment
    if assessment is None:
        st.info("No recall intelligence records found for this case.")
        return

    st.warning(f"openFDA Snapshot Limitation: {assessment.status_notice}")
    st.info(f"Lot Candidate Policy: {assessment.lot_candidate_policy}")

    m1, m2, m3 = st.columns(3)
    m1.metric("Recall Source Documents", len(assessment.source_document_ids))
    m2.metric("Recalled Product Records", len(assessment.products))
    m3.metric("Potential Lot Candidates (POTENTIAL only)", assessment.target_count)

    if assessment.api_last_updated_by_document:
        st.caption(
            f"API Last Updated by Document: {assessment.api_last_updated_by_document}"
        )

    st.markdown("#### Product-Level Recall Records")
    st.dataframe(
        build_recall_product_rows(assessment),
        use_container_width=True,
        hide_index=True,
    )

    st.markdown("#### Extracted Lot Candidates (`code_info` — POTENTIAL Only)")
    lot_rows = build_recall_candidate_lot_rows(assessment)
    if not lot_rows:
        st.info("No explicit Lot/Batch tokens were extracted from `code_info`.")
    else:
        st.dataframe(lot_rows, use_container_width=True, hide_index=True)


def _render_traceability_tab(
    service: ApplicationWorkspaceService,
    snapshot: CaseWorkspaceSnapshot,
) -> None:
    st.subheader("Evidence & Traceability")

    st.markdown("#### Source Documents")
    if not snapshot.source_documents:
        st.info("No source documents persisted for this case.")
    else:
        doc_rows = [
            {
                "document_id": item.document.document_id,
                "filename": item.document.filename,
                "source_type": item.document.source_type,
                "media_type": item.document.media_type,
                "sha256": item.document.sha256,
                "imported_at": item.document.imported_at,
                "source_uri": item.document.source_uri,
            }
            for item in snapshot.source_documents
        ]
        st.dataframe(doc_rows, use_container_width=True, hide_index=True)

    st.markdown("#### Persisted Evidence Records Summary")
    if not snapshot.evidence_records:
        st.info("No evidence records persisted for this case.")
    else:
        ev_rows = [
            {
                "evidence_id": item.evidence.evidence_id,
                "record_type": item.evidence.record_type,
                "document_id": item.evidence.document_id or "None",
                "created_at": item.evidence.created_at,
                "normalized_summary": str(item.normalized_payload),
                "provenance": str(item.provenance),
            }
            for item in snapshot.evidence_records
        ]
        st.dataframe(ev_rows, use_container_width=True, hide_index=True)

    st.markdown("#### Deterministic Supply-Chain Trace Graph")
    if snapshot.trace_error is not None:
        st.warning(
            f"Trace Graph unavailable ({snapshot.trace_error.error_type}): "
            f"{snapshot.trace_error.message}"
        )
        return

    graph = snapshot.trace_graph
    if graph is None:
        st.info("No trace graph generated for this case.")
        return

    confirmed_edges, potential_edges = split_trace_edges_by_certainty(graph)
    c1, c2, c3, c4, c5 = st.columns(5)
    c1.metric("CONFIRMED Edges", len(confirmed_edges))
    c2.metric("POTENTIAL Edges", len(potential_edges))
    c3.metric("Conflicts", len(graph.conflicts))
    c4.metric("Unresolved / Missing", len(graph.unresolved_relationships))
    c5.metric("Extraction Issues", len(graph.extraction_issues))

    st.markdown("##### Confirmed Relationships (`CONFIRMED`)")
    if confirmed_edges:
        st.dataframe(
            build_trace_edge_rows(confirmed_edges),
            use_container_width=True,
            hide_index=True,
        )
    else:
        st.info("No CONFIRMED explicit supply-chain relationships found.")

    st.markdown("##### Potential Relationships (`POTENTIAL` — Never Merged Into Confirmed)")
    if potential_edges:
        st.dataframe(
            build_trace_edge_rows(potential_edges),
            use_container_width=True,
            hide_index=True,
        )
    else:
        st.info("No POTENTIAL explicit supply-chain relationships found.")

    if graph.conflicts:
        st.warning(
            f"{len(graph.conflicts)} relationship conflict(s) detected and excluded from traversal."
        )
        st.dataframe(
            [
                {
                    "relationship_id": item.relationship_id,
                    "batch_ids": ", ".join(item.batch_ids),
                    "reason": item.reason,
                    "evidence_refs": format_evidence_refs(item.evidence_refs),
                }
                for item in graph.conflicts
            ],
            use_container_width=True,
            hide_index=True,
        )

    if graph.unresolved_relationships:
        st.warning(
            f"{len(graph.unresolved_relationships)} MISSING/UNRESOLVED relationship(s) preserved."
        )
        st.dataframe(
            [
                {
                    "relationship_id": item.relationship_id,
                    "batch_id": item.batch_id,
                    "status": item.status,
                    "evidence_refs": format_evidence_refs(item.evidence_refs),
                }
                for item in graph.unresolved_relationships
            ],
            use_container_width=True,
            hide_index=True,
        )

    if graph.extraction_issues:
        st.warning(f"{len(graph.extraction_issues)} trace extraction issue(s) preserved.")
        st.dataframe(
            [item.model_dump(mode="json") for item in graph.extraction_issues],
            use_container_width=True,
            hide_index=True,
        )

    query_options = collect_trace_query_options(snapshot)
    if query_options:
        with st.expander("Point-to-Point Batch Trace Query (Read-Only)", expanded=False):
            labels = [
                f"{b} | {ft}:{fi} -> {tt}:{ti}"
                for (b, ft, fi, tt, ti) in query_options
            ]
            selected_idx = st.selectbox(
                "Inspect explicit batch edge endpoints",
                options=range(len(query_options)),
                format_func=lambda idx: labels[idx],
                key=f"trace_query_{snapshot.case.case_id}",
            )
            b_id, ft, fi, tt, ti = query_options[selected_idx]
            try:
                trace_res = service.trace_batch_path(
                    case_id=snapshot.case.case_id,
                    batch_id=b_id,
                    source_node=TraceNode(node_type=ft, node_id=fi),  # type: ignore[arg-type]
                    target_node=TraceNode(node_type=tt, node_id=ti),  # type: ignore[arg-type]
                )
                st.write(
                    f"Trace Status: `{trace_res.status}` | "
                    f"Confirmed paths: {len(trace_res.confirmed_paths)} | "
                    f"Potential paths: {len(trace_res.potential_paths)}"
                )
            except PharmaShieldError as exc:
                st.warning(f"Trace path query failed: {exc}")


def _render_inventory_impact_tab(snapshot: CaseWorkspaceSnapshot) -> None:
    st.subheader("Inventory & Impact")
    st.info(
        "Read-Only Deterministic Outputs: Quantities, certainty buckets, and fingerprints "
        "below are rendered verbatim from `InventoryReconciliationService` and "
        "`calculate_impact`. No client-side arithmetic, cross-unit summation, or "
        "None-to-zero substitution is performed in the UI."
    )

    if snapshot.inventory_error is not None:
        st.warning(
            f"Inventory & Impact unavailable ({snapshot.inventory_error.error_type}): "
            f"{snapshot.inventory_error.message}"
        )
        return

    assessment = snapshot.inventory_assessment
    if assessment is None:
        st.info("No inventory reconciliation assessment available.")
        return

    st.caption(
        f"reconciliation_version={assessment.reconciliation_version} | "
        f"calculator_version={assessment.calculator_version} | "
        f"assessment_sha256={assessment.assessment_sha256}"
    )

    st.markdown("#### Reconciled On-Hand Balances (Latest Timestamp Snapshot)")
    if not assessment.balances:
        st.info("No inventory balance observations persisted for this case.")
    else:
        st.dataframe(
            build_reconciled_balance_rows(assessment.balances),
            use_container_width=True,
            hide_index=True,
        )

    st.markdown("#### Deterministic Impact Summary (`calculate_impact`)")
    impact_rows = build_impact_line_rows(assessment)
    if not impact_rows:
        st.info("No impact lines generated (no balance contributions present).")
    else:
        st.dataframe(impact_rows, use_container_width=True, hide_index=True)

    if assessment.extraction_issues:
        st.warning(
            f"{len(assessment.extraction_issues)} inventory extraction issue(s) preserved."
        )
        st.dataframe(
            [item.model_dump(mode="json") for item in assessment.extraction_issues],
            use_container_width=True,
            hide_index=True,
        )


def _render_recall_matching_tab(snapshot: CaseWorkspaceSnapshot) -> None:
    st.subheader("Recall Matching")
    st.warning(
        "Certainty & Scope Guardrail: Matching uses exact, case-sensitive `batch_id` equality "
        "only. Every candidate match remains `POTENTIAL` even when local inventory or trace rows "
        "are `CONFIRMED`. A `NO_EXACT_BATCH_ID_EVIDENCE` result indicates an incomplete current "
        "snapshot gap, NEVER proof that the product is absent."
    )

    if snapshot.recall_matching_error is not None:
        st.info(
            f"Recall Matching unavailable ({snapshot.recall_matching_error.error_type}): "
            f"{snapshot.recall_matching_error.message}"
        )
        return

    assessment = snapshot.recall_matching_assessment
    if assessment is None:
        st.info("No recall-to-supply-chain matching assessment available.")
        return

    st.caption(
        f"matching_version={assessment.matching_version} | "
        f"evidence_snapshot_sha256={assessment.evidence_snapshot_sha256} | "
        f"assessment_sha256={assessment.assessment_sha256}"
    )

    if not assessment.candidate_matches:
        st.info(
            "No recall lot candidates were present to evaluate against "
            "local supply-chain records."
        )
        return

    st.dataframe(
        build_recall_matching_rows(assessment),
        use_container_width=True,
        hide_index=True,
    )

    st.markdown("#### Candidate Match Evidence Details")
    for match in assessment.candidate_matches:
        header = (
            f"{match.lot_value} — {match.match_disposition} "
            f"(evidence_status={match.evidence_status}, event_id={match.event_id})"
        )
        with st.expander(header, expanded=(match.match_disposition == "EXACT_BATCH_ID_PRESENT")):
            st.write(match.rationale)
            details = build_candidate_detail_summary(match)
            if details["trace_edges"]:
                st.markdown("**Matched Trace Edges**")
                st.dataframe(details["trace_edges"], use_container_width=True, hide_index=True)
            if details["inventory_balances"]:
                st.markdown("**Matched Reconciled Inventory Balances**")
                st.dataframe(
                    details["inventory_balances"],
                    use_container_width=True,
                    hide_index=True,
                )
            if details["trace_conflicts"]:
                st.markdown("**Matched Trace Conflicts**")
                st.dataframe(details["trace_conflicts"], use_container_width=True, hide_index=True)
            if details["unresolved_relationships"]:
                st.markdown("**Matched Unresolved Relationships**")
                st.dataframe(
                    details["unresolved_relationships"],
                    use_container_width=True,
                    hide_index=True,
                )
            if details["trace_extraction_issues"]:
                st.markdown("**Matched Trace Extraction Issues**")
                st.dataframe(
                    details["trace_extraction_issues"],
                    use_container_width=True,
                    hide_index=True,
                )
            if details["inventory_extraction_issues"]:
                st.markdown("**Matched Inventory Extraction Issues**")
                st.dataframe(
                    details["inventory_extraction_issues"],
                    use_container_width=True,
                    hide_index=True,
                )
            if (
                match.match_disposition == "NO_EXACT_BATCH_ID_EVIDENCE"
                and not any(details.values())
            ):
                st.info(
                    "No exact local `batch_id` hit in the current evidence snapshot. "
                    "Treat as a snapshot evidence gap, not proof of absence."
                )


def _render_review_and_audit_tab(
    overview: WorkspaceOverview,
    snapshot: CaseWorkspaceSnapshot,
) -> None:
    st.subheader("Review & Audit")
    st.warning(
        "Read-Only Review Boundary: Human approval decisions, plan verification overrides, "
        "and containment task execution are intentionally disabled in this UI. Authorized "
        "approvals and containment execution must go through `ApprovalGateway` and verified "
        "backend transactions."
    )

    btn_col1, btn_col2, btn_col3 = st.columns(3)
    btn_col1.button(
        "Submit Approval (Disabled — Read-Only UI)",
        disabled=True,
        key=f"disabled_approve_{snapshot.case.case_id}",
    )
    btn_col2.button(
        "Reject / Request More Evidence (Disabled — Read-Only UI)",
        disabled=True,
        key=f"disabled_reject_{snapshot.case.case_id}",
    )
    btn_col3.button(
        "Execute Containment Task (Disabled — Read-Only UI)",
        disabled=True,
        key=f"disabled_execute_{snapshot.case.case_id}",
    )

    st.markdown("#### Investigations, Plans, Verifications, Approvals & Containment Tasks")
    if not snapshot.investigations:
        st.info("No investigations persisted for this case yet.")
    else:
        for inv_view in snapshot.investigations:
            inv = inv_view.investigation
            with st.expander(
                f"Investigation `{inv.investigation_id}` — status={inv.status} "
                f"(thread={inv.graph_thread_id})",
                expanded=True,
            ):
                st.caption(
                    f"state_version={inv.state_version} | created_at={inv.created_at} | "
                    f"updated_at={inv.updated_at}"
                )
                if inv_view.parsed_state is not None:
                    st.json(inv_view.parsed_state, expanded=False)

                if inv_view.tool_invocations:
                    st.markdown("**Tool Invocations**")
                    st.dataframe(
                        [
                            {
                                "invocation_id": item.invocation_id,
                                "tool_name": item.tool_name,
                                "status": str(item.status),
                                "started_at": item.started_at,
                                "finished_at": item.finished_at or "N/A",
                                "error_code": item.error_code or "None",
                                "input_sha256": item.input_sha256,
                                "output_sha256": item.output_sha256 or "None",
                            }
                            for item in inv_view.tool_invocations
                        ],
                        use_container_width=True,
                        hide_index=True,
                    )

                if not inv_view.plans:
                    st.info("No response plans persisted for this investigation.")
                for plan_view in inv_view.plans:
                    plan = plan_view.plan
                    st.markdown(
                        f"**Plan `{plan.plan_id}` (v{plan.version})** — "
                        f"verification_status=`{plan.verification_status}` | "
                        f"current_passed_attestation=`{plan_view.has_current_passed_verification}`"
                    )
                    st.caption(
                        f"schema_version={plan_view.schema_version} | "
                        f"plan_sha256={plan.plan_sha256} | "
                        f"evidence_snapshot_sha256={plan.evidence_snapshot_sha256}"
                    )
                    if plan_view.is_legacy_schema_v1:
                        st.warning(
                            "Legacy Plan Schema v1 detected: read-only compatibility mode; "
                            "v1 plans lack live inventory-impact hash bindings."
                        )
                    if plan_view.impact_binding is not None:
                        st.json(plan_view.impact_binding, expanded=False)
                    if plan_view.plan_parse_error:
                        st.error(plan_view.plan_parse_error)

                    st.markdown("**Proposed Containment Actions**")
                    action_rows = build_plan_action_rows(plan_view)
                    if action_rows:
                        st.dataframe(action_rows, use_container_width=True, hide_index=True)
                    else:
                        st.info("No actions defined in plan_json.")

                    st.markdown("**Deterministic Verification Attestation**")
                    if plan_view.latest_verification is None:
                        st.info("No immutable `plan_verifications` attestation recorded yet.")
                    else:
                        verif = plan_view.latest_verification
                        verif_rows = [
                            {
                                "verification_id": verif.verification_id,
                                "result": verif.result,
                                "matches_current_hashes": (
                                    plan_view.has_current_passed_verification
                                ),
                                "verifier_version": verif.verifier_version,
                                "verified_at": verif.verified_at,
                                "report_sha256": verif.report_sha256,
                            }
                        ]
                        st.dataframe(
                            verif_rows,
                            use_container_width=True,
                            hide_index=True,
                        )
                        if plan_view.latest_verification_report is not None:
                            st.json(plan_view.latest_verification_report, expanded=False)

                    st.markdown("**Approvals History**")
                    if not plan_view.approvals:
                        st.info("No approval decisions recorded for this plan.")
                    else:
                        st.dataframe(
                            [
                                {
                                    "approval_id": app.approval_id,
                                    "decision": str(app.decision),
                                    "approver_id": app.approver_id,
                                    "reason": app.reason or "None",
                                    "decided_at": app.decided_at,
                                    "invalidated_at": app.invalidated_at or "Active",
                                    "plan_sha256": app.plan_sha256,
                                }
                                for app in plan_view.approvals
                            ],
                            use_container_width=True,
                            hide_index=True,
                        )

                    st.markdown("**Containment Tasks**")
                    if not plan_view.containment_tasks:
                        st.info("No local containment tasks created for this plan.")
                    else:
                        st.dataframe(
                            [
                                {
                                    "task_id": task.task_id,
                                    "action_key": task.action_key,
                                    "target_batch_id": task.target_batch_id,
                                    "target_facility_id": task.target_facility_id,
                                    "quantity_text": task.quantity_text
                                    if task.quantity_text is not None
                                    else "None",
                                    "unit": task.unit or "None",
                                    "status": str(task.status),
                                    "created_at": task.created_at,
                                    "created_by": task.created_by,
                                }
                                for task in plan_view.containment_tasks
                            ],
                            use_container_width=True,
                            hide_index=True,
                        )

    st.markdown("#### Append-Only Hash-Chained Audit Ledger")
    if snapshot.audit_error is not None:
        st.error(
            f"Audit Verification Error ({snapshot.audit_error.error_type}): "
            f"{snapshot.audit_error.message}"
        )
    elif snapshot.case_audit_events:
        st.dataframe(
            build_audit_event_rows(snapshot.case_audit_events),
            use_container_width=True,
            hide_index=True,
        )
    else:
        st.info("No audit events recorded for this case yet.")

    if overview.audit_events:
        with st.expander(
            f"Global Verified Audit Ledger ({len(overview.audit_events)} event(s))",
            expanded=False,
        ):
            st.dataframe(
                build_audit_event_rows(overview.audit_events),
                use_container_width=True,
                hide_index=True,
            )


@st.cache_resource
def _get_cached_workspace_service(
    cache_key: tuple[str, str, str, bool, int, str, str, str, str, str],
) -> ApplicationWorkspaceService:
    """Reuse one read-only ApplicationWorkspaceService across Streamlit reruns."""
    del cache_key
    return ApplicationWorkspaceService.from_env()


def render_application(service: ApplicationWorkspaceService | None = None) -> None:
    """Render the PharmaShield AI Streamlit review console."""
    st.set_page_config(
        page_title="PharmaShield AI — Evidence & Recall Review",
        layout="wide",
    )
    st.title("PharmaShield AI — Recall Investigation & Evidence Review")
    st.caption(
        "Local-Only Deterministic Review Console (127.0.0.1) | "
        "Strictly Read-Only (No Approvals / No Execution)"
    )

    try:
        if service is not None:
            active_service = service
        else:
            cache_key = ApplicationWorkspaceService.cache_key_from_env()
            active_service = _get_cached_workspace_service(cache_key)
        overview = active_service.get_overview()
    except PharmaShieldError as exc:
        st.error(f"Application bootstrap failed ({type(exc).__name__}): {exc}")
        return

    with st.sidebar:
        st.header("Workspace Navigation")
        st.caption(f"Environment: `{overview.runtime.env}`")
        st.caption(f"Cases loaded: `{overview.runtime.total_cases}`")
        selected_case_id: str | None = None
        if overview.cases:
            case_options = [item.case.case_id for item in overview.cases]
            case_labels = {
                item.case.case_id: f"{item.case.case_id} — {item.case.title} [{item.case.status}]"
                for item in overview.cases
            }
            selected_case_id = st.selectbox(
                "Select Recall Case",
                options=case_options,
                format_func=lambda cid: case_labels.get(cid, cid),
                key="selected_case_id",
            )
        else:
            st.info("No cases in database.")

        st.divider()
        st.caption("Runtime Safety Mode")
        st.caption("Approval Gate: READ-ONLY")
        st.caption(f"SAG Mode: {overview.runtime.sag_status}")
        st.caption(f"Ollama Mode: {overview.runtime.ollama_status}")

    case_snapshot: CaseWorkspaceSnapshot | None = None
    if selected_case_id is not None:
        try:
            case_snapshot = active_service.load_case_workspace(selected_case_id)
        except PharmaShieldError as exc:
            st.error(f"Failed to load case {selected_case_id!r} ({type(exc).__name__}): {exc}")

    tab_overview, tab_recall, tab_trace, tab_inventory, tab_matching, tab_review = st.tabs(
        [
            "Overview & Cases",
            "Recall Intelligence",
            "Evidence & Traceability",
            "Inventory & Impact",
            "Recall Matching",
            "Review & Audit",
        ]
    )

    with tab_overview:
        _render_overview_tab(overview)

    with tab_recall:
        if case_snapshot is None:
            st.info("Select an existing recall case to inspect Recall Intelligence.")
        else:
            _render_recall_intelligence_tab(case_snapshot)

    with tab_trace:
        if case_snapshot is None:
            st.info("Select an existing recall case to inspect Evidence & Traceability.")
        else:
            _render_traceability_tab(active_service, case_snapshot)

    with tab_inventory:
        if case_snapshot is None:
            st.info("Select an existing recall case to inspect Inventory & Impact.")
        else:
            _render_inventory_impact_tab(case_snapshot)

    with tab_matching:
        if case_snapshot is None:
            st.info("Select an existing recall case to inspect Recall Matching.")
        else:
            _render_recall_matching_tab(case_snapshot)

    with tab_review:
        if case_snapshot is None:
            st.info("Select an existing recall case to inspect Review & Audit.")
        else:
            _render_review_and_audit_tab(overview, case_snapshot)


def main() -> None:
    """Entrypoint invoked by `streamlit run src/pharmashield/app/streamlit_app.py`."""
    render_application()


if __name__ == "__main__":
    main()
