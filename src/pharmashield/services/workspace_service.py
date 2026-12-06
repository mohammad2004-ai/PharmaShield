"""Read-only application workspace and UI coordination service.

Bridges `AppSettings`, `StorageContext`, and PharmaShield's deterministic investigation
services into typed, presentation-ready snapshots without putting SQL, repository
calls, quantity math, or approval/execution mutations inside the Streamlit UI layer.
"""

from __future__ import annotations

import importlib.util
import json
import os
from collections.abc import Mapping
from typing import TYPE_CHECKING, Any

from pydantic import BaseModel, ConfigDict, Field

from pharmashield.config import AppSettings
from pharmashield.domain.inventory import InventoryReconciliationAssessment
from pharmashield.domain.models import (
    ApprovalRecord,
    CaseRecord,
    ContainmentTaskRecord,
    EvidenceRecord,
    InvestigationRecord,
    PlanRecord,
    PlanVerificationRecord,
    SourceDocumentRecord,
    ToolInvocationRecord,
)
from pharmashield.domain.recall import RecallIntelligenceAssessment
from pharmashield.domain.recall_matching import RecallSupplyChainAssessment
from pharmashield.domain.trace import TraceGraph, TraceNode, TraceResult
from pharmashield.exceptions import (
    AuditIntegrityError,
    AuditPersistenceError,
    PharmaShieldError,
    RecordNotFoundError,
)
from pharmashield.services.inventory_service import InventoryReconciliationService
from pharmashield.services.recall_matching_service import RecallSupplyChainMatchingService
from pharmashield.services.recall_service import RecallIntelligenceService
from pharmashield.services.trace_service import TraceService
from pharmashield.storage.audit import AuditEventRecord

if TYPE_CHECKING:
    from pharmashield.storage.repositories import StorageContext


def _parse_json_dict(raw: str) -> tuple[dict[str, Any] | None, str | None]:
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        return None, f"Invalid JSON payload: {exc.msg}"
    if not isinstance(parsed, dict):
        return None, "Expected JSON object payload."
    return parsed, None


class RuntimeStatusSnapshot(BaseModel):
    """Sanitized local runtime, storage, audit, and optional backend status."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    env: str
    db_target: str
    audit_path: str
    read_only_storage: bool
    journal_mode: str
    wal_verified: bool
    foreign_keys_enabled: bool
    busy_timeout_ms: int
    sqlite_version: str
    applied_migrations: list[int]
    retrieval_backend_configured: str
    sag_index_path: str | None = None
    sag_package_available: bool
    sag_status: str
    sag_notice: str
    ollama_base_url: str | None = None
    ollama_chat_model: str | None = None
    ollama_embedding_model: str | None = None
    ollama_status: str
    ollama_notice: str
    total_cases: int = Field(ge=0)
    audit_event_count: int = Field(ge=0)
    audit_chain_valid: bool
    audit_chain_error: str | None = None


class SectionErrorNotice(BaseModel):
    """Explicit non-fatal section error or unavailability notice for the UI."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    section: str
    error_type: str
    message: str


class CaseListItem(BaseModel):
    """Case summary entry for workspace selection."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    case: CaseRecord
    source_document_count: int = Field(ge=0)
    evidence_record_count: int = Field(ge=0)
    investigation_count: int = Field(ge=0)


class SourceDocumentView(BaseModel):
    """Persisted source document with safely parsed metadata."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    document: SourceDocumentRecord
    metadata: dict[str, Any] = Field(default_factory=dict)


class EvidenceRecordView(BaseModel):
    """Persisted evidence row with safely parsed normalized/provenance views."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    evidence: EvidenceRecord
    normalized_payload: dict[str, Any] = Field(default_factory=dict)
    provenance: dict[str, Any] = Field(default_factory=dict)


class PlanInspectionView(BaseModel):
    """Read-only view of one plan version, deterministic verification, approvals, and tasks."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    plan: PlanRecord
    schema_version: int | None = None
    is_legacy_schema_v1: bool = False
    impact_binding: dict[str, Any] | None = None
    actions: list[dict[str, Any]] = Field(default_factory=list)
    plan_parse_error: str | None = None
    latest_verification: PlanVerificationRecord | None = None
    latest_verification_report: dict[str, Any] | None = None
    has_current_passed_verification: bool = False
    approvals: list[ApprovalRecord] = Field(default_factory=list)
    active_approval: ApprovalRecord | None = None
    containment_tasks: list[ContainmentTaskRecord] = Field(default_factory=list)


class InvestigationInspectionView(BaseModel):
    """Read-only view of one investigation, its plans, and recorded tool invocations."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    investigation: InvestigationRecord
    parsed_state: dict[str, Any] | None = None
    plans: list[PlanInspectionView] = Field(default_factory=list)
    tool_invocations: list[ToolInvocationRecord] = Field(default_factory=list)


class CaseWorkspaceSnapshot(BaseModel):
    """Complete read-only inspection snapshot for one operational case."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    case: CaseRecord
    evidence_snapshot_sha256: str | None = None
    source_documents: list[SourceDocumentView] = Field(default_factory=list)
    evidence_records: list[EvidenceRecordView] = Field(default_factory=list)
    recall_assessment: RecallIntelligenceAssessment | None = None
    recall_error: SectionErrorNotice | None = None
    trace_graph: TraceGraph | None = None
    trace_error: SectionErrorNotice | None = None
    inventory_assessment: InventoryReconciliationAssessment | None = None
    inventory_error: SectionErrorNotice | None = None
    recall_matching_assessment: RecallSupplyChainAssessment | None = None
    recall_matching_error: SectionErrorNotice | None = None
    investigations: list[InvestigationInspectionView] = Field(default_factory=list)
    case_audit_events: list[AuditEventRecord] = Field(default_factory=list)
    audit_error: SectionErrorNotice | None = None


class WorkspaceOverview(BaseModel):
    """Top-level read-only application overview for empty or populated databases."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    runtime: RuntimeStatusSnapshot
    cases: list[CaseListItem] = Field(default_factory=list)
    audit_events: list[AuditEventRecord] = Field(default_factory=list)


class ApplicationWorkspaceService:
    """Strictly read-only application facade coordinating deterministic services."""

    def __init__(
        self,
        storage: StorageContext,
        *,
        settings: AppSettings | None = None,
        env_map: Mapping[str, str] | None = None,
    ) -> None:
        self._storage = storage
        self._settings = settings or AppSettings(storage=storage.db.config)
        self._env_map = dict(env_map) if env_map is not None else dict(os.environ)

    @classmethod
    def cache_key_from_env(
        cls,
        env_map: Mapping[str, str] | None = None,
    ) -> tuple[str, str, str, bool, int, str, str, str, str, str]:
        """Build a deterministic cache key for reusing read-only UI resources."""
        raw_env = (
            dict(os.environ)
            if env_map is None
            else {str(k): str(v) for k, v in env_map.items()}
        )
        settings = AppSettings.from_env(raw_env)
        return (
            settings.env,
            settings.storage.resolved_db_target(),
            str(settings.storage.resolved_audit_path()),
            settings.storage.require_wal,
            settings.storage.busy_timeout_ms,
            (raw_env.get("RETRIEVAL_BACKEND") or "").strip(),
            (raw_env.get("SAG_INDEX_PATH") or "").strip(),
            (raw_env.get("OLLAMA_BASE_URL") or "").strip(),
            (raw_env.get("OLLAMA_CHAT_MODEL") or "").strip(),
            (raw_env.get("OLLAMA_EMBEDDING_MODEL") or "").strip(),
        )

    @classmethod
    def from_env(
        cls,
        env_map: Mapping[str, str] | None = None,
    ) -> ApplicationWorkspaceService:
        """Open an already-initialized operational database in strict read-only mode.

        Storage initialization (`python -m pharmashield.storage`) must be performed
        explicitly beforehand; this UI/read entrypoint never runs migrations, creates
        database directories/files, or mutates `events.jsonl`.
        """
        from pharmashield.storage.repositories import open_readonly_storage

        raw_env = (
            dict(os.environ)
            if env_map is None
            else {str(k): str(v) for k, v in env_map.items()}
        )
        settings = AppSettings.from_env(raw_env)
        storage = open_readonly_storage(settings.storage)
        return cls(storage, settings=settings, env_map=raw_env)

    @property
    def storage(self) -> StorageContext:
        """Expose underlying storage context for internal orchestration/tests."""
        return self._storage

    @property
    def settings(self) -> AppSettings:
        """Return resolved application settings."""
        return self._settings

    def _safe_list_audit_events(self) -> tuple[list[AuditEventRecord], str | None]:
        """Verify SQLite audit chain and JSONL projection without modifying files."""
        events: list[AuditEventRecord] = []
        try:
            events = self._storage.audit_logs.list_events()
            self._storage.audit_logs.verify_jsonl_projection()
        except (AuditIntegrityError, AuditPersistenceError, PharmaShieldError) as exc:
            return events, f"{type(exc).__name__}: {exc}"
        return events, None

    def get_runtime_status(self) -> RuntimeStatusSnapshot:
        """Return live storage diagnostics plus graceful Ollama/SAG availability status."""
        health = self._storage.db.verify_connection()
        migrations = self._storage.migrations.get_applied_migrations()
        audit_events, audit_error = self._safe_list_audit_events()
        with self._storage.db.connection() as conn:
            cases = self._storage.cases.list_all(conn=conn)

        retrieval_backend = (
            self._env_map.get("RETRIEVAL_BACKEND") or "sqlite_fallback"
        ).strip() or "sqlite_fallback"
        sag_index_path = (self._env_map.get("SAG_INDEX_PATH") or "").strip() or None
        sag_available = importlib.util.find_spec("zleap_sag") is not None
        if sag_available and retrieval_backend.lower() != "sqlite_fallback":
            sag_status = "INSTALLED_OPTIONAL"
            sag_notice = (
                "zleap-sag package is installed, and inspection UI operates strictly over "
                "deterministic SQLite/domain services without querying SAG internals."
            )
        else:
            sag_status = "DEGRADED_FALLBACK_ACTIVE"
            sag_notice = (
                "SAG (zleap-sag) is unavailable or fallback mode is active; "
                "all deterministic inspection views remain fully operational via SQLite."
            )

        ollama_base_url = (self._env_map.get("OLLAMA_BASE_URL") or "").strip() or None
        ollama_chat_model = (self._env_map.get("OLLAMA_CHAT_MODEL") or "").strip() or None
        ollama_embedding_model = (
            self._env_map.get("OLLAMA_EMBEDDING_MODEL") or ""
        ).strip() or None
        if ollama_base_url or ollama_chat_model:
            ollama_status = "CONFIGURED_NOT_REQUIRED_OFFLINE"
            ollama_notice = (
                "Local Ollama settings detected; UI inspection runs deterministically "
                "offline without invoking live LLM calls."
            )
        else:
            ollama_status = "UNAVAILABLE_NOT_CONFIGURED"
            ollama_notice = (
                "Local Ollama runtime is not configured or offline; deterministic review "
                "screens operate without an LLM."
            )

        return RuntimeStatusSnapshot(
            env=self._settings.env,
            db_target=health.db_target,
            audit_path=str(self._storage.db.config.resolved_audit_path()),
            read_only_storage=self._storage.db.read_only,
            journal_mode=health.journal_mode,
            wal_verified=health.wal_verified,
            foreign_keys_enabled=health.foreign_keys_enabled,
            busy_timeout_ms=health.busy_timeout_ms,
            sqlite_version=health.sqlite_version,
            applied_migrations=[item.version for item in migrations],
            retrieval_backend_configured=retrieval_backend,
            sag_index_path=sag_index_path,
            sag_package_available=sag_available,
            sag_status=sag_status,
            sag_notice=sag_notice,
            ollama_base_url=ollama_base_url,
            ollama_chat_model=ollama_chat_model,
            ollama_embedding_model=ollama_embedding_model,
            ollama_status=ollama_status,
            ollama_notice=ollama_notice,
            total_cases=len(cases),
            audit_event_count=len(audit_events),
            audit_chain_valid=audit_error is None,
            audit_chain_error=audit_error,
        )

    def get_overview(self) -> WorkspaceOverview:
        """Load workspace overview including runtime health, cases, and global audit events."""
        runtime = self.get_runtime_status()
        audit_events, _ = self._safe_list_audit_events()
        case_items: list[CaseListItem] = []
        with self._storage.db.connection() as conn:
            for case in self._storage.cases.list_all(conn=conn):
                docs = self._storage.source_documents.list_by_case(case.case_id, conn=conn)
                evidences = self._storage.evidence_records.list_by_case(case.case_id, conn=conn)
                investigations = self._storage.investigations.list_by_case(
                    case.case_id, conn=conn
                )
                case_items.append(
                    CaseListItem(
                        case=case,
                        source_document_count=len(docs),
                        evidence_record_count=len(evidences),
                        investigation_count=len(investigations),
                    )
                )
        return WorkspaceOverview(
            runtime=runtime,
            cases=case_items,
            audit_events=audit_events,
        )

    def load_case_workspace(self, case_id: str) -> CaseWorkspaceSnapshot:
        """Assemble a complete read-only investigation workspace for `case_id`."""
        with self._storage.db.connection() as conn:
            case = self._storage.cases.get_by_id(case_id, conn=conn)
            if case is None:
                raise RecordNotFoundError(f"Case {case_id!r} was not found.")
            raw_docs = self._storage.source_documents.list_by_case(case_id, conn=conn)
            raw_evidence = self._storage.evidence_records.list_by_case(case_id, conn=conn)
            snapshot_sha = (
                self._storage.source_documents.compute_case_evidence_snapshot_sha256(
                    case_id,
                    conn=conn,
                )
                if (raw_docs or raw_evidence)
                else None
            )
            raw_investigations = self._storage.investigations.list_by_case(case_id, conn=conn)

            investigation_views: list[InvestigationInspectionView] = []
            for investigation in raw_investigations:
                state_dict, _ = _parse_json_dict(investigation.state_json)
                invocations = self._storage.tool_invocations.list_by_investigation(
                    investigation.investigation_id,
                    conn=conn,
                )
                raw_plans = self._storage.plans.list_by_investigation(
                    investigation.investigation_id,
                    conn=conn,
                )
                plan_views: list[PlanInspectionView] = []
                for plan in raw_plans:
                    parsed_plan, plan_parse_error = _parse_json_dict(plan.plan_json)
                    schema_version: int | None = None
                    impact_binding: dict[str, Any] | None = None
                    actions: list[dict[str, Any]] = []
                    if parsed_plan is not None:
                        raw_sv = parsed_plan.get("schema_version")
                        if isinstance(raw_sv, int) and not isinstance(raw_sv, bool):
                            schema_version = raw_sv
                        elif raw_sv is None:
                            schema_version = 1
                        raw_binding = parsed_plan.get("impact_binding")
                        if isinstance(raw_binding, dict):
                            impact_binding = raw_binding
                        raw_actions = parsed_plan.get("actions")
                        if isinstance(raw_actions, list):
                            actions = [
                                item for item in raw_actions if isinstance(item, dict)
                            ]

                    latest_verif = self._storage.plans.get_latest_verification_for_plan(
                        plan.plan_id,
                        conn=conn,
                    )
                    verif_report: dict[str, Any] | None = None
                    if latest_verif is not None:
                        verif_report, _ = _parse_json_dict(latest_verif.report_json)
                    passed_current = self._storage.plans.has_current_passed_verification(
                        plan,
                        conn=conn,
                    )
                    approvals = self._storage.approvals.list_by_plan(plan.plan_id, conn=conn)
                    active_approval = self._storage.approvals.get_active_for_plan(
                        plan.plan_id,
                        conn=conn,
                    )
                    tasks = self._storage.containment_tasks.list_by_plan(
                        plan.plan_id,
                        conn=conn,
                    )
                    plan_views.append(
                        PlanInspectionView(
                            plan=plan,
                            schema_version=schema_version,
                            is_legacy_schema_v1=(schema_version == 1),
                            impact_binding=impact_binding,
                            actions=actions,
                            plan_parse_error=plan_parse_error,
                            latest_verification=latest_verif,
                            latest_verification_report=verif_report,
                            has_current_passed_verification=passed_current,
                            approvals=approvals,
                            active_approval=active_approval,
                            containment_tasks=tasks,
                        )
                    )
                investigation_views.append(
                    InvestigationInspectionView(
                        investigation=investigation,
                        parsed_state=state_dict,
                        plans=plan_views,
                        tool_invocations=invocations,
                    )
                )

        doc_views = [
            SourceDocumentView(
                document=doc,
                metadata=_parse_json_dict(doc.metadata_json)[0] or {},
            )
            for doc in raw_docs
        ]
        evidence_views = [
            EvidenceRecordView(
                evidence=rec,
                normalized_payload=_parse_json_dict(rec.normalized_payload_json)[0] or {},
                provenance=_parse_json_dict(rec.provenance_json)[0] or {},
            )
            for rec in raw_evidence
        ]

        recall_assessment: RecallIntelligenceAssessment | None = None
        recall_error: SectionErrorNotice | None = None
        try:
            recall_assessment = RecallIntelligenceService(self._storage).list_case_targets(
                case_id=case_id
            )
        except PharmaShieldError as exc:
            recall_error = SectionErrorNotice(
                section="recall_intelligence",
                error_type=type(exc).__name__,
                message=str(exc),
            )

        trace_graph: TraceGraph | None = None
        trace_error: SectionErrorNotice | None = None
        try:
            trace_graph = TraceService(self._storage).build_graph(case_id=case_id)
        except PharmaShieldError as exc:
            trace_error = SectionErrorNotice(
                section="traceability",
                error_type=type(exc).__name__,
                message=str(exc),
            )

        inventory_assessment: InventoryReconciliationAssessment | None = None
        inventory_error: SectionErrorNotice | None = None
        try:
            inventory_assessment = InventoryReconciliationService(self._storage).assess_case(
                case_id=case_id
            )
        except PharmaShieldError as exc:
            inventory_error = SectionErrorNotice(
                section="inventory_impact",
                error_type=type(exc).__name__,
                message=str(exc),
            )

        matching_assessment: RecallSupplyChainAssessment | None = None
        matching_error: SectionErrorNotice | None = None
        try:
            matching_assessment = RecallSupplyChainMatchingService(self._storage).assess_case(
                case_id=case_id
            )
        except PharmaShieldError as exc:
            matching_error = SectionErrorNotice(
                section="recall_matching",
                error_type=type(exc).__name__,
                message=str(exc),
            )

        all_events, audit_error_msg = self._safe_list_audit_events()
        audit_error: SectionErrorNotice | None = None
        if audit_error_msg is not None:
            audit_error = SectionErrorNotice(
                section="audit_log",
                error_type="AuditError",
                message=audit_error_msg,
            )
        case_audit_events = [event for event in all_events if event.case_id == case_id]

        return CaseWorkspaceSnapshot(
            case=case,
            evidence_snapshot_sha256=snapshot_sha,
            source_documents=doc_views,
            evidence_records=evidence_views,
            recall_assessment=recall_assessment,
            recall_error=recall_error,
            trace_graph=trace_graph,
            trace_error=trace_error,
            inventory_assessment=inventory_assessment,
            inventory_error=inventory_error,
            recall_matching_assessment=matching_assessment,
            recall_matching_error=matching_error,
            investigations=investigation_views,
            case_audit_events=case_audit_events,
            audit_error=audit_error,
        )

    def trace_batch_path(
        self,
        *,
        case_id: str,
        batch_id: str,
        source_node: TraceNode,
        target_node: TraceNode,
    ) -> TraceResult:
        """Execute read-only deterministic batch path traversal through TraceService."""
        return TraceService(self._storage).trace_batch(
            case_id=case_id,
            batch_id=batch_id,
            source_node=source_node,
            target_node=target_node,
        )
