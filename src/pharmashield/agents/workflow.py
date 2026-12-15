"""LangGraph orchestration for source-backed, read-only recall investigations."""

from __future__ import annotations

import json
import uuid
from typing import Any

from langgraph.graph import END, START, StateGraph

from pharmashield.agents.ollama_adapter import OllamaAdapter, OllamaConfigurationError
from pharmashield.agents.replanning import ReplanningPolicy, ReplanSuggestion
from pharmashield.agents.state import (
    AgentAnalysis,
    InvestigationSnapshot,
    InvestigationState,
)
from pharmashield.diagnostics import record_failure
from pharmashield.domain.models import InvestigationRecord
from pharmashield.domain.utils import utc_now_iso
from pharmashield.exceptions import DataValidationError, IntegrityViolationError
from pharmashield.retrieval.contracts import (
    EvidenceRetriever,
    RetrievalQuery,
    RetrievedEvidence,
)
from pharmashield.retrieval.provenance import (
    load_persisted_evidence_document,
    revalidate_retrieved_evidence,
)
from pharmashield.services.inventory_service import InventoryReconciliationService
from pharmashield.services.recall_matching_service import RecallSupplyChainMatchingService
from pharmashield.services.trace_service import TraceService

_ANALYSIS_SYSTEM_PROMPT = (
    "You are a bounded evidence-review assistant for PharmaShield. "
    "Use only the supplied same-case evidence and deterministic assessment summaries. "
    "Never claim a batch/product identity, supply-chain relationship, quantity, or recall "
    "match is CONFIRMED. Your finding statuses may only be POTENTIAL, MISSING, or UNRESOLVED. "
    "Every item in findings MUST cite at least one non-empty evidence_id from "
    "evidence_candidates; report missing records or absent recall notices in evidence_gaps, "
    "never as a finding with empty evidence_ids. If evidence is insufficient, "
    "say so. Do not propose approvals, execution, stock changes, notifications, or patient actions."
)
_REPLAN_SYSTEM_PROMPT = (
    "You are a query planner for a pharmaceutical recall evidence investigation. "
    "Return only up to three short search queries that may locate missing source evidence. "
    "Do not invent facts, relationships, evidence IDs, quantities, or operational actions. "
    "Do not request external notifications or actions."
)


class InvestigationWorkflow:
    """Coordinates retrieval and existing deterministic services without owning domain rules."""

    def __init__(
        self,
        *,
        storage: Any,
        retriever: EvidenceRetriever,
        ollama: OllamaAdapter | None = None,
        max_replanning_rounds: int = 2,
    ) -> None:
        self._storage = storage
        self._retriever = retriever
        self._ollama = ollama
        self._policy = ReplanningPolicy(max_rounds=max_replanning_rounds)
        self._inventory = InventoryReconciliationService(storage)
        self._trace = TraceService(storage)
        self._recall_matching = RecallSupplyChainMatchingService(storage)
        self._graph = self._build_graph()

    def _build_graph(self):
        builder = StateGraph(InvestigationState)
        builder.add_node("load_case", self._load_case)
        builder.add_node("index_case_evidence", self._index_case_evidence)
        builder.add_node("retrieve_evidence", self._retrieve_evidence)
        builder.add_node("deterministic_assessment", self._deterministic_assessment)
        builder.add_node("analyze_evidence", self._analyze_evidence)
        builder.add_node("plan_retrieval", self._plan_retrieval)
        builder.add_node("apply_replan", self._apply_replan)
        builder.add_node("finalize", self._finalize)

        builder.add_edge(START, "load_case")
        builder.add_edge("load_case", "index_case_evidence")
        builder.add_edge("index_case_evidence", "retrieve_evidence")
        builder.add_edge("retrieve_evidence", "deterministic_assessment")
        builder.add_edge("deterministic_assessment", "analyze_evidence")
        builder.add_edge("analyze_evidence", "plan_retrieval")
        builder.add_conditional_edges(
            "plan_retrieval",
            self._route_after_planning,
            {"replan": "apply_replan", "finish": "finalize"},
        )
        builder.add_edge("apply_replan", "retrieve_evidence")
        builder.add_edge("finalize", END)
        return builder.compile()

    async def run(
        self,
        *,
        case_id: str,
        objective: str,
        investigation_id: str | None = None,
        thread_id: str | None = None,
    ) -> InvestigationSnapshot:
        """Create and execute one investigation, persisting the final typed state snapshot."""
        if not isinstance(case_id, str) or not case_id.strip():
            raise DataValidationError("case_id must be a non-empty string.")
        if not isinstance(objective, str) or not objective.strip():
            raise DataValidationError("objective must be a non-empty string.")

        case = self._storage.cases.get_by_id(case_id)
        if case is None:
            raise DataValidationError(f"Case {case_id!r} does not exist.")

        resolved_investigation_id = investigation_id or str(uuid.uuid4())
        resolved_thread_id = thread_id or str(uuid.uuid4())
        now = utc_now_iso()
        initial = InvestigationSnapshot(
            case_id=case_id,
            investigation_id=resolved_investigation_id,
            thread_id=resolved_thread_id,
            objective=objective.strip(),
            status="INITIALIZED",
            max_replanning_rounds=self._policy.max_rounds,
            current_queries=[objective.strip()],
        )
        self._storage.investigations.create(
            InvestigationRecord(
                investigation_id=resolved_investigation_id,
                case_id=case_id,
                status="INITIALIZED",
                graph_thread_id=resolved_thread_id,
                state_version=0,
                state_json=initial.model_dump(mode="json"),
                created_at=now,
                updated_at=now,
            )
        )

        result = initial.model_dump(mode="python")
        try:
            async for update in self._graph.astream(
                initial.model_dump(mode="python"),
                config={"configurable": {"thread_id": resolved_thread_id}},
                stream_mode="updates",
            ):
                for stage, values in update.items():
                    result.update(values)
                    result["stage_history"] = result.get("stage_history", []) + [stage]
            snapshot = InvestigationSnapshot.model_validate(result)
        except Exception as exc:
            diagnostic_id = record_failure(
                exc, context={
                    "case_id": case_id, "investigation_id": resolved_investigation_id,
                    "source_document_ids": result.get("source_document_ids", []),
                    "evidence_record_ids": result.get("evidence_record_ids", []),
                    "last_completed_stage": next(reversed(result.get("stage_history", [])), None),
                },
            )
            result.update(status="FAILED", errors=[
                f"Investigation incomplete. Diagnostic reference: {diagnostic_id}."
            ])
            failed = InvestigationSnapshot.model_validate(result)
            self._storage.investigations.update_state(
                resolved_investigation_id,
                status="FAILED",
                state_version=1,
                state_json=failed.model_dump(mode="json"),
                expected_version=0,
            )
            raise

        self._storage.investigations.update_state(
            resolved_investigation_id,
            status=snapshot.status,
            state_version=1,
            state_json=snapshot.model_dump(mode="json"),
            expected_version=0,
        )
        return snapshot

    def _load_case(self, state: InvestigationState) -> dict[str, Any]:
        case_id = state["case_id"]
        case = self._storage.cases.get_by_id(case_id)
        if case is None:
            raise DataValidationError(f"Case {case_id!r} does not exist.")
        documents = self._storage.source_documents.list_by_case(case_id)
        evidence = self._storage.evidence_records.list_by_case(case_id)
        gaps = list(state.get("evidence_gaps", []))
        if not evidence:
            gaps.append("The case has no persisted evidence records.")
        return {
            "status": "INVESTIGATING",
            "source_document_ids": [item.document_id for item in documents],
            "evidence_record_ids": [item.evidence_id for item in evidence],
            "evidence_gaps": list(dict.fromkeys(gaps)),
        }

    async def _index_case_evidence(self, state: InvestigationState) -> dict[str, Any]:
        """Index only persisted, same-case evidence with explicit source locators."""
        case_id = state["case_id"]
        gaps = list(state.get("evidence_gaps", []))
        skipped_without_locator = 0

        for record in self._storage.evidence_records.list_by_case(case_id):
            parsed = load_persisted_evidence_document(
                self._storage,
                case_id=case_id,
                evidence_id=record.evidence_id,
            )
            if parsed is None:
                skipped_without_locator += 1
                continue
            await self._retriever.index_document(parsed)

        if skipped_without_locator:
            gaps.append(
                f"{skipped_without_locator} persisted evidence record(s) were not indexed "
                "because a source document or locator was unavailable."
            )
        return {"evidence_gaps": list(dict.fromkeys(gaps))}

    def _revalidate_state_candidate(
        self,
        raw_candidate: object,
        *,
        case_id: str,
        allowed_evidence_ids: set[str],
        allowed_document_ids: set[str],
    ) -> RetrievedEvidence:
        try:
            candidate = RetrievedEvidence.model_validate(raw_candidate)
        except (TypeError, ValueError) as exc:
            message = str(exc)
            if "content_sha256" in message:
                raise IntegrityViolationError(
                    "LangGraph State retrieved evidence failed content verification."
                ) from exc
            raise IntegrityViolationError(
                "LangGraph State contains malformed retrieved-evidence data."
            ) from exc

        if candidate.case_id != case_id:
            raise IntegrityViolationError("Retrieved evidence belongs to a different case.")
        if candidate.evidence_id not in allowed_evidence_ids:
            raise IntegrityViolationError(
                "Retrieved evidence ID is not present in the current case snapshot."
            )
        if candidate.document_id not in allowed_document_ids:
            raise IntegrityViolationError(
                "Retrieved evidence document is outside the current case snapshot."
            )
        return revalidate_retrieved_evidence(self._storage, candidate)

    @staticmethod
    def revalidate_snapshot(
        storage: Any,
        snapshot: InvestigationSnapshot,
    ) -> list[RetrievedEvidence]:
        """Independently re-verify restored investigation evidence and finding bindings."""
        allowed_evidence_ids = set(snapshot.evidence_record_ids)
        allowed_document_ids = set(snapshot.source_document_ids)
        verified: list[RetrievedEvidence] = []
        verified_ids: set[str] = set()
        for item in snapshot.retrieved_evidence:
            if item.case_id != snapshot.case_id:
                raise IntegrityViolationError(
                    "Restored investigation evidence belongs to a different case."
                )
            if allowed_evidence_ids and item.evidence_id not in allowed_evidence_ids:
                raise IntegrityViolationError(
                    "Restored investigation evidence ID is outside the case snapshot."
                )
            if allowed_document_ids and item.document_id not in allowed_document_ids:
                raise IntegrityViolationError(
                    "Restored investigation document ID is outside the case snapshot."
                )
            trusted = revalidate_retrieved_evidence(storage, item)
            verified.append(trusted)
            verified_ids.add(trusted.evidence_id)
        if snapshot.agent_analysis is not None:
            for finding in snapshot.agent_analysis.findings:
                if any(ev_id not in verified_ids for ev_id in finding.evidence_ids):
                    raise IntegrityViolationError(
                        "Restored investigation finding cites unverified or missing evidence."
                    )
        return verified

    def _trusted_state_evidence(self, state: InvestigationState) -> list[RetrievedEvidence]:
        """Rebuild every existing State candidate from SQLite before downstream use."""
        case_id = state["case_id"]
        allowed_evidence_ids = set(state.get("evidence_record_ids", []))
        allowed_document_ids = set(state.get("source_document_ids", []))
        return [
            self._revalidate_state_candidate(
                raw,
                case_id=case_id,
                allowed_evidence_ids=allowed_evidence_ids,
                allowed_document_ids=allowed_document_ids,
            )
            for raw in state.get("retrieved_evidence", [])
        ]

    async def _retrieve_evidence(self, state: InvestigationState) -> dict[str, Any]:
        case_id = state["case_id"]
        allowed_evidence_ids = set(state.get("evidence_record_ids", []))
        allowed_document_ids = set(state.get("source_document_ids", []))

        # A resumed or replanned investigation cannot carry stale or forged
        # evidence objects; every existing candidate is rehydrated from SQLite.
        retrieved = {
            item.evidence_id: item.model_dump(mode="json")
            for item in self._trusted_state_evidence(state)
        }
        queries = state.get("current_queries", [])
        completed_queries = list(state.get("retrieval_queries", []))

        for query_text in queries:
            if query_text in completed_queries:
                continue
            request = RetrievalQuery(
                case_id=case_id,
                investigation_id=state["investigation_id"],
                query=query_text,
                evidence_ids=tuple(sorted(allowed_evidence_ids)),
                top_k=8,
            )
            candidates = await self._retriever.retrieve(request)
            filter_evidence_ids = set(request.evidence_ids)
            filter_record_types = set(request.record_types)
            for raw_candidate in candidates:
                candidate = self._revalidate_state_candidate(
                    raw_candidate,
                    case_id=case_id,
                    allowed_evidence_ids=allowed_evidence_ids,
                    allowed_document_ids=allowed_document_ids,
                )
                if filter_evidence_ids and candidate.evidence_id not in filter_evidence_ids:
                    raise IntegrityViolationError(
                        "Retrieved evidence violated retrieval evidence_ids filter."
                    )
                if filter_record_types and candidate.record_type not in filter_record_types:
                    raise IntegrityViolationError(
                        "Retrieved evidence violated retrieval record_types filter."
                    )
                retrieved[candidate.evidence_id] = candidate.model_dump(mode="json")
            completed_queries.append(query_text)

        return {
            "retrieval_queries": completed_queries,
            "retrieved_evidence": list(retrieved.values()),
        }

    def _deterministic_assessment(self, state: InvestigationState) -> dict[str, Any]:
        case_id = state["case_id"]
        inventory = self._inventory.assess_case(case_id=case_id)
        trace_graph = self._trace.build_graph(case_id=case_id)
        evidence = self._storage.evidence_records.list_by_case(case_id)
        recall_products = [row for row in evidence if row.record_type == "recall_product"]
        gaps = list(state.get("evidence_gaps", []))
        assessments: dict[str, Any] = {
            "inventory": inventory.model_dump(mode="json"),
            "trace_graph": trace_graph.model_dump(mode="json"),
        }
        if recall_products:
            assessments["recall_matching"] = self._recall_matching.assess_case(
                case_id=case_id
            ).model_dump(mode="json")
        else:
            assessments["recall_matching"] = {"status": "NOT_AVAILABLE"}
            gaps.append("No persisted recall_product evidence is available for recall matching.")

        return {
            "deterministic_assessments": assessments,
            "evidence_gaps": list(dict.fromkeys(gaps)),
        }

    async def _analyze_evidence(self, state: InvestigationState) -> dict[str, Any]:
        # Re-verify immediately before exposing any evidence to the language model.
        trusted_evidence = self._trusted_state_evidence(state)
        if self._ollama is None:
            return {
                "errors": list(state.get("errors", []))
                + ["Local Ollama is not configured; model analysis was skipped."]
            }
        try:
            evidence_payload = [
                {
                    "evidence_id": item.evidence_id,
                    "record_type": item.record_type,
                    "source_label": item.source_label,
                    "locator": item.locator,
                    "content": item.content[:1800],
                }
                for item in trusted_evidence[:10]
            ]
            context = {
                "case_id": state["case_id"],
                "objective": state["objective"],
                "evidence_candidates": evidence_payload,
                "deterministic_assessments": state.get("deterministic_assessments", {}),
                "known_evidence_gaps": state.get("evidence_gaps", []),
            }
            analysis = await self._ollama.chat_json(
                system_prompt=_ANALYSIS_SYSTEM_PROMPT,
                user_prompt=json.dumps(context, ensure_ascii=False, default=str)[:24000],
                response_model=AgentAnalysis,
            )
            # Model latency is a mutation window: revalidate before accepting its citations.
            self._trusted_state_evidence(state)
            known_ids = {item["evidence_id"] for item in evidence_payload}
            for finding in analysis.findings:
                if any(evidence_id not in known_ids for evidence_id in finding.evidence_ids):
                    raise IntegrityViolationError(
                        "Local model cited an evidence ID outside the supplied candidate set."
                    )
            return {
                "agent_analysis": analysis.model_dump(mode="json"),
                "evidence_gaps": list(
                    dict.fromkeys(
                        state.get("evidence_gaps", []) + analysis.evidence_gaps
                    )
                ),
                "conflicts": list(
                    dict.fromkeys(
                        state.get("conflicts", []) + analysis.conflicts_to_review
                    )
                ),
            }
        except (OllamaConfigurationError, RuntimeError, ValueError) as exc:
            diagnostic_id = record_failure(exc, context={
                "case_id": state["case_id"], "investigation_id": state["investigation_id"],
                "stage": "analyze_evidence",
            })
            return {
                "errors": list(state.get("errors", []))
                + [f"Local model analysis unavailable: {type(exc).__name__}. "
                   f"Diagnostic reference: {diagnostic_id}."]
            }

    async def _plan_retrieval(self, state: InvestigationState) -> dict[str, Any]:
        if self._ollama is None or not self._policy.should_replan(
            round_number=state.get("replan_round", 0),
            evidence_gaps=state.get("evidence_gaps", []),
        ):
            return {"replan_queries": []}
        try:
            suggestion = await self._ollama.chat_json(
                system_prompt=_REPLAN_SYSTEM_PROMPT,
                user_prompt=json.dumps(
                    {
                        "objective": state["objective"],
                        "evidence_gaps": state.get("evidence_gaps", []),
                        "queries_already_used": state.get("retrieval_queries", []),
                    },
                    ensure_ascii=False,
                ),
                response_model=ReplanSuggestion,
            )
            accepted = self._policy.accept_queries(
                current_queries=state.get("retrieval_queries", []),
                suggested_queries=suggestion.queries,
            )
            return {"replan_queries": accepted}
        except (OllamaConfigurationError, RuntimeError, ValueError):
            return {"replan_queries": []}

    def _route_after_planning(self, state: InvestigationState) -> str:
        if self._policy.should_replan(
            round_number=state.get("replan_round", 0),
            evidence_gaps=state.get("evidence_gaps", []),
        ) and state.get("replan_queries"):
            return "replan"
        return "finish"

    def _apply_replan(self, state: InvestigationState) -> dict[str, Any]:
        queries = state.get("replan_queries", [])
        accepted = self._policy.accept_queries(
            current_queries=state.get("retrieval_queries", []),
            suggested_queries=queries,
        )
        return {
            "replan_round": state.get("replan_round", 0) + 1,
            "current_queries": accepted,
            "replan_queries": [],
        }

    def _finalize(self, state: InvestigationState) -> dict[str, Any]:
        self._trusted_state_evidence(state)
        analysis = state.get("agent_analysis") or {}
        has_candidate_findings = bool(analysis.get("findings", []))
        needs_review = bool(
            state.get("evidence_gaps")
            or state.get("conflicts")
            or has_candidate_findings
            or state.get("errors")
        )
        return {
            "status": "NEEDS_REVIEW" if needs_review else "COMPLETED",
            "current_queries": [],
            "replan_queries": [],
        }
