"""Local application composition over the existing workflow and repositories."""

from __future__ import annotations

import hashlib
import json
import uuid
from pathlib import Path
from typing import Any

from pharmashield.agents.ollama_adapter import OllamaAdapter, OllamaSettings
from pharmashield.agents.workflow import InvestigationWorkflow
from pharmashield.app.containment_planner import (
    build_containment_plan_payload,
    persist_and_verify_plan,
)
from pharmashield.audit.lifecycle import LifecycleAuditLog
from pharmashield.config import StorageConfig
from pharmashield.domain import (
    PRODUCT_CATALOG_SOURCE_TYPE,
    ApprovalDecision,
    ApprovalRequest,
    CaseRecord,
    CaseStatus,
    ContainmentTaskRecord,
    EvidenceRecord,
    PlanRecord,
    SourceDocumentRecord,
    TaskStatus,
    parse_product_catalog_json,
    utc_now_iso,
)
from pharmashield.domain.recall_reference import MAX_CATALOG_BYTES
from pharmashield.exceptions import (
    DataValidationError,
    IntegrityViolationError,
)
from pharmashield.ingestion import (
    parse_inventory_balance_csv,
    parse_pdf_document,
    parse_relationship_csv,
    parse_xlsx_workbook,
)
from pharmashield.ingestion.inventory_csv import MAX_INVENTORY_CSV_BYTES
from pharmashield.ingestion.openfda_drug_enforcement import (
    MAX_OPENFDA_RESPONSE_BYTES,
    parse_openfda_drug_enforcement_response,
)
from pharmashield.ingestion.pdf_document import MAX_PDF_BYTES
from pharmashield.ingestion.trace_csv import MAX_RELATIONSHIP_CSV_BYTES
from pharmashield.ingestion.xlsx_workbook import MAX_XLSX_BYTES
from pharmashield.retrieval.contracts import ParsedEvidenceDocument, RetrievalQuery
from pharmashield.retrieval.fallback import FallbackEvidenceRetriever
from pharmashield.retrieval.provenance import load_persisted_evidence_document
from pharmashield.retrieval.sag_adapter import (
    SAGEvidenceRetriever,
    SAGSettings,
    SAGUnavailableError,
)
from pharmashield.retrieval.sqlite_adapter import SQLiteEvidenceRetriever
from pharmashield.services import (
    ApprovalGateway,
    InventoryReconciliationService,
    RecallIntelligenceService,
    RecallReferenceMatchingService,
    RecallSupplyChainMatchingService,
    TraceService,
)
from pharmashield.storage import initialize_database

MAX_SOURCE_BYTES = 25 * 1024 * 1024


class _TrackedRetriever:
    """Wrap FallbackEvidenceRetriever while explicitly recording SAG vs fallback outcome."""

    def __init__(self, primary: SAGEvidenceRetriever, fallback: SQLiteEvidenceRetriever) -> None:
        self._primary = primary
        self._fallback = fallback
        self._delegate = FallbackEvidenceRetriever(primary=primary, fallback=fallback)
        self.sag_errors: list[str] = []
        self.index_backends: list[str] = []
        self.retrieve_backends: list[str] = []

    async def index_document(self, document: ParsedEvidenceDocument):
        try:
            res = await self._primary.index_document(document)
            self.index_backends.append(res.backend)
            return res
        except SAGUnavailableError as exc:
            self.sag_errors.append(str(exc))
            res = await self._fallback.index_document(document)
            self.index_backends.append(res.backend)
            return res

    async def retrieve(self, query: RetrievalQuery):
        try:
            primary_hits = await self._primary.retrieve(query)
        except SAGUnavailableError as exc:
            self.sag_errors.append(str(exc))
            primary_hits = []

        merged = {
            item.evidence_id: item
            for item in primary_hits
            if item.case_id == query.case_id
        }
        if len(merged) >= query.top_k:
            self.retrieve_backends.append("sag")
            return list(merged.values())[: query.top_k]

        fallback_hits = await self._fallback.retrieve(query)
        for item in fallback_hits:
            if item.case_id == query.case_id and item.evidence_id not in merged:
                merged[item.evidence_id] = item
        if primary_hits and len(merged) == len(primary_hits):
            self.retrieve_backends.append("sag")
        elif primary_hits:
            self.retrieve_backends.append("sag+sqlite_lexical")
        else:
            self.retrieve_backends.append("sqlite_lexical")
        return list(merged.values())[: query.top_k]

    async def delete_case_index(self, case_id: str) -> None:
        await self._delegate.delete_case_index(case_id)

    async def healthcheck(self):
        return await self._delegate.healthcheck()


class PharmaShieldApplication:
    """Application composition uniting ingestion, SAG/fallback, LangGraph, and approvals."""

    def __init__(self, root: Path, settings: OllamaSettings | None = None):
        self.root = Path(root)
        self.storage = initialize_database(StorageConfig(db_path=self.root / "pharmashield.db"))
        self.settings = settings or OllamaSettings.from_env()
        self.ollama = OllamaAdapter(self.settings)
        self.retriever = SAGEvidenceRetriever(
            storage=self.storage,
            ollama_settings=self.settings,
            settings=SAGSettings(index_path=self.root / "sag-index", strategy="vector"),
        )
        self.sqlite_retriever = SQLiteEvidenceRetriever(self.storage)
        self.workflow = InvestigationWorkflow(
            storage=self.storage,
            retriever=self.retriever,
            ollama=self.ollama,
            max_replanning_rounds=2,
        )
        self.lifecycle_audit = LifecycleAuditLog(
            self.storage.audit_logs.audit_path.with_name(
                f"{self.storage.audit_logs.audit_path.stem}.lifecycle.jsonl"
            )
        )
        self.last_retrieval_status: dict[str, Any] | None = None

    @staticmethod
    def _clean_filename(filename: str) -> str:
        if not isinstance(filename, str) or any(ord(ch) < 32 for ch in filename):
            raise DataValidationError("Source filename contains invalid control characters.")
        normalized = filename.replace("\\", "/").strip()
        if normalized.endswith(("/.", "/..")) or normalized in {".", ".."}:
            raise DataValidationError("Source filename is invalid.")
        label = Path(normalized).name.strip()
        if not label or label in {".", ".."} or len(label) > 200:
            raise DataValidationError("Source filename is invalid.")
        return label

    def _require_case(self, case_id: str) -> CaseRecord:
        case = self.storage.cases.get_by_id(case_id)
        if case is None:
            raise DataValidationError("Select an existing case before submitting evidence.")
        return case

    def create_case(self, title: str) -> CaseRecord:
        if not title.strip() or len(title) > 200:
            raise DataValidationError("Case title must contain 1–200 characters.")
        now = utc_now_iso()
        case = self.storage.cases.create(
            CaseRecord(
                case_id=str(uuid.uuid4()),
                title=title.strip(),
                created_at=now,
                updated_at=now,
            )
        )
        self.lifecycle_audit.record(
            event_type="CASE_CREATED",
            case_id=case.case_id,
            details={"title": case.title},
        )
        return case

    def submit_text(
        self, case_id: str, text: str, filename: str = "synthetic-source.txt"
    ) -> EvidenceRecord:
        """Atomically bind original source and evidence; case+content identity deduplicates."""
        self._require_case(case_id)
        if not isinstance(text, str) or not text.strip():
            raise DataValidationError("Source text is required.")
        raw = text.encode("utf-8")
        if len(raw) > MAX_SOURCE_BYTES:
            raise DataValidationError("Source exceeds the 25 MiB limit.")
        label = self._clean_filename(filename)
        digest = hashlib.sha256(raw).hexdigest()
        document_id = str(uuid.uuid5(uuid.NAMESPACE_URL, f"{case_id}:document:{digest}"))
        evidence_id = str(uuid.uuid5(uuid.NAMESPACE_URL, f"{case_id}:evidence:{digest}"))
        now = utc_now_iso()
        canonical_content = json.dumps(
            {"normalized": {"text": text}, "original": {"text": text}},
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        )
        content_sha256 = hashlib.sha256(canonical_content.encode("utf-8")).hexdigest()
        with self.storage.db.transaction() as conn:
            existing = self.storage.evidence_records.get_by_id(evidence_id, conn=conn)
            if existing is not None:
                return existing
            document = self.storage.source_documents.create(
                SourceDocumentRecord(
                    document_id=document_id,
                    case_id=case_id,
                    source_type="synthetic_text",
                    source_uri=f"sha256:{digest}",
                    filename=label,
                    sha256=digest,
                    media_type="text/plain",
                    imported_at=now,
                ),
                conn=conn,
            )
            record = self.storage.evidence_records.create(
                EvidenceRecord(
                    evidence_id=evidence_id,
                    case_id=case_id,
                    document_id=document.document_id,
                    record_type="document_text",
                    original_payload_json={"text": text},
                    normalized_payload_json={"text": text},
                    provenance_json={
                        "source_label": label,
                        "locator": "text:entire-source",
                        "source_document_sha256": digest,
                        "evidence_content_sha256": content_sha256,
                    },
                    created_at=now,
                ),
                conn=conn,
            )
        self.lifecycle_audit.record(
            event_type="DOCUMENT_INGESTED",
            case_id=case_id,
            details={"document_id": document.document_id, "filename": label, "sha256": digest},
        )
        self.lifecycle_audit.record(
            event_type="EVIDENCE_PERSISTED",
            case_id=case_id,
            details={"evidence_ids": [record.evidence_id], "record_type": record.record_type},
        )
        return record

    def _ingest_structured_file(
        self,
        *,
        case_id: str,
        content: bytes,
        filename: str,
        source_type: str,
        media_type: str,
        max_bytes: int,
        parser: Any,
        source_uri: str | None = None,
    ) -> tuple[SourceDocumentRecord, list[EvidenceRecord]]:
        self._require_case(case_id)
        if not isinstance(content, bytes) or not content:
            raise DataValidationError("Uploaded file content must be non-empty bytes.")
        if len(content) > max_bytes:
            raise DataValidationError(f"File exceeds the configured {max_bytes}-byte limit.")
        label = self._clean_filename(filename)
        digest = hashlib.sha256(content).hexdigest()
        existing_doc = self.storage.source_documents.get_by_case_and_sha256(case_id, digest)
        if existing_doc is not None:
            existing_records = self.storage.evidence_records.list_by_document(
                existing_doc.document_id
            )
            if existing_records:
                return existing_doc, existing_records

        now = utc_now_iso()
        doc_id = str(uuid.uuid5(uuid.NAMESPACE_URL, f"{case_id}:doc:{source_type}:{digest}"))
        temp_document = SourceDocumentRecord(
            document_id=doc_id,
            case_id=case_id,
            source_type=source_type,
            source_uri=source_uri or f"upload://{case_id}/{label}",
            filename=label,
            sha256=digest,
            media_type=media_type,
            imported_at=now,
        )
        records = parser(content, document=temp_document, case_id=case_id)
        evidence_digests = {}
        for row in records:
            canonical = json.dumps(
                {
                    "normalized": json.loads(row.normalized_payload_json),
                    "original": json.loads(row.original_payload_json),
                },
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
            )
            evidence_digests[row.evidence_id] = hashlib.sha256(
                canonical.encode("utf-8")
            ).hexdigest()
        doc_meta: dict[str, Any] = {"evidence_digests": evidence_digests}
        if (
            source_type in {"synthetic_csv", PRODUCT_CATALOG_SOURCE_TYPE}
            and len(content) <= 1_048_576
        ):
            doc_meta["original_utf8"] = content.decode("utf-8-sig")
        document = temp_document.model_copy(
            update={"metadata_json": json.dumps(doc_meta, ensure_ascii=False, sort_keys=True)}
        )
        with self.storage.db.transaction() as conn:
            if self.storage.source_documents.get_by_id(document.document_id, conn=conn) is None:
                self.storage.source_documents.create(document, conn=conn)
            for row in records:
                if self.storage.evidence_records.get_by_id(row.evidence_id, conn=conn) is None:
                    self.storage.evidence_records.create(row, conn=conn)
        self.lifecycle_audit.record(
            event_type="DOCUMENT_INGESTED",
            case_id=case_id,
            details={
                "document_id": document.document_id,
                "source_type": source_type,
                "filename": label,
                "sha256": digest,
            },
        )
        self.lifecycle_audit.record(
            event_type="EVIDENCE_PERSISTED",
            case_id=case_id,
            details={"evidence_ids": [r.evidence_id for r in records]},
        )
        return document, records

    def ingest_recall_json(
        self,
        case_id: str,
        content: bytes,
        filename: str = "recall-notice.json",
        source_uri: str | None = None,
    ):
        """Atomically ingest a SHA-256-verified openFDA-format recall JSON notice into a case."""
        self._require_case(case_id)
        if not isinstance(content, bytes) or not content:
            raise DataValidationError("Recall JSON content must be non-empty bytes.")
        if len(content) > MAX_OPENFDA_RESPONSE_BYTES:
            raise DataValidationError("Recall JSON exceeds maximum size limit.")
        label = self._clean_filename(filename)
        digest = hashlib.sha256(content).hexdigest()
        now = utc_now_iso()
        doc_id = str(
            uuid.uuid5(uuid.NAMESPACE_URL, f"{case_id}:doc:openfda:{digest}")
        )
        temp_doc = SourceDocumentRecord(
            document_id=doc_id,
            case_id=case_id,
            source_type="openfda_drug_enforcement_json",
            source_uri=source_uri or f"upload://{case_id}/{label}",
            filename=label,
            sha256=digest,
            media_type="application/json",
            imported_at=now,
        )
        # Validate and parse before touching SQLite so invalid JSON never leaves orphan docs.
        parsed_intake = parse_openfda_drug_enforcement_response(
            content, document=temp_doc, case_id=case_id
        )
        evidence_digests = {}
        for row in parsed_intake.evidence_records:
            canonical = json.dumps(
                {
                    "normalized": json.loads(row.normalized_payload_json),
                    "original": json.loads(row.original_payload_json),
                },
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
            )
            evidence_digests[row.evidence_id] = hashlib.sha256(
                canonical.encode("utf-8")
            ).hexdigest()
        doc_meta: dict[str, Any] = {"evidence_digests": evidence_digests}
        if len(content) <= 1_048_576:
            doc_meta["original_utf8"] = content.decode("utf-8-sig")
        candidate_doc = temp_doc.model_copy(
            update={"metadata_json": json.dumps(doc_meta, ensure_ascii=False, sort_keys=True)}
        )

        existing = self.storage.source_documents.get_by_case_and_sha256(case_id, digest)
        doc = existing if existing is not None else self.storage.source_documents.create(
            candidate_doc
        )
        assessment = RecallIntelligenceService(self.storage).ingest_openfda_response(
            content,
            document_id=doc.document_id,
            case_id=case_id,
        )
        self.storage.cases.update_recall_source(case_id, doc.document_id)
        self.lifecycle_audit.record(
            event_type="DOCUMENT_INGESTED",
            case_id=case_id,
            details={
                "document_id": doc.document_id,
                "source_type": "openfda_drug_enforcement_json",
                "filename": label,
                "sha256": digest,
            },
        )
        self.lifecycle_audit.record(
            event_type="EVIDENCE_PERSISTED",
            case_id=case_id,
            details={"evidence_ids": [p.evidence_id for p in assessment.products]},
        )
        return assessment

    def ingest_product_catalog_json(
        self,
        case_id: str,
        content: bytes,
        filename: str = "product-catalog.json",
        source_uri: str | None = None,
    ) -> list[EvidenceRecord]:
        _, records = self._ingest_structured_file(
            case_id=case_id,
            content=content,
            filename=filename,
            source_type=PRODUCT_CATALOG_SOURCE_TYPE,
            media_type="application/json",
            max_bytes=MAX_CATALOG_BYTES,
            parser=parse_product_catalog_json,
            source_uri=source_uri,
        )
        return records

    def load_synthetic_reference_scenario(
        self, *, scenario_dir: Path | None = None, case_title: str | None = None
    ) -> CaseRecord:
        """Load the versioned synthetic recall reference scenario and record audit events."""
        case = RecallReferenceMatchingService(self.storage).load_synthetic_reference_scenario(
            scenario_dir=scenario_dir, case_title=case_title
        )
        self.lifecycle_audit.record(
            event_type="CASE_CREATED",
            case_id=case.case_id,
            details={"title": case.title, "synthetic_reference_scenario": True},
        )
        for doc in self.storage.source_documents.list_by_case(case.case_id):
            self.lifecycle_audit.record(
                event_type="DOCUMENT_INGESTED",
                case_id=case.case_id,
                details={
                    "document_id": doc.document_id,
                    "source_type": doc.source_type,
                    "filename": doc.filename,
                    "sha256": doc.sha256,
                },
            )
        ev_ids = [r.evidence_id for r in self.storage.evidence_records.list_by_case(case.case_id)]
        self.lifecycle_audit.record(
            event_type="EVIDENCE_PERSISTED",
            case_id=case.case_id,
            details={"evidence_ids": ev_ids},
        )
        return case

    def ingest_trace_csv(
        self,
        case_id: str,
        content: bytes,
        filename: str = "trace.csv",
        source_uri: str | None = None,
    ) -> list[EvidenceRecord]:
        _, records = self._ingest_structured_file(
            case_id=case_id,
            content=content,
            filename=filename,
            source_type="synthetic_csv",
            media_type="text/csv",
            max_bytes=MAX_RELATIONSHIP_CSV_BYTES,
            parser=parse_relationship_csv,
            source_uri=source_uri,
        )
        return records

    def ingest_inventory_csv(
        self,
        case_id: str,
        content: bytes,
        filename: str = "inventory.csv",
        source_uri: str | None = None,
    ) -> list[EvidenceRecord]:
        _, records = self._ingest_structured_file(
            case_id=case_id,
            content=content,
            filename=filename,
            source_type="synthetic_csv",
            media_type="text/csv",
            max_bytes=MAX_INVENTORY_CSV_BYTES,
            parser=parse_inventory_balance_csv,
            source_uri=source_uri,
        )
        return records

    def ingest_pdf(
        self,
        case_id: str,
        content: bytes,
        filename: str = "evidence.pdf",
        source_uri: str | None = None,
    ) -> list[EvidenceRecord]:
        _, records = self._ingest_structured_file(
            case_id=case_id,
            content=content,
            filename=filename,
            source_type="pdf_document",
            media_type="application/pdf",
            max_bytes=MAX_PDF_BYTES,
            parser=parse_pdf_document,
            source_uri=source_uri,
        )
        return records

    def ingest_xlsx(
        self,
        case_id: str,
        content: bytes,
        filename: str = "evidence.xlsx",
        source_uri: str | None = None,
    ) -> list[EvidenceRecord]:
        _, records = self._ingest_structured_file(
            case_id=case_id,
            content=content,
            filename=filename,
            source_type="xlsx_workbook",
            media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            max_bytes=MAX_XLSX_BYTES,
            parser=parse_xlsx_workbook,
            source_uri=source_uri,
        )
        return records

    async def investigate(
        self,
        case_id: str,
        objective: str,
        *,
        allow_sqlite_fallback: bool = False,
        max_replanning_rounds: int | None = None,
    ):
        if not self.storage.evidence_records.list_by_case(case_id):
            raise DataValidationError("Submit source evidence before starting analysis.")
        health = await self.ollama.healthcheck()
        if not allow_sqlite_fallback:
            if not (
                health.available
                and health.configured_chat_model
                and health.configured_embedding_model
            ):
                raise DataValidationError(
                    "Analysis unavailable: start local Ollama and install/configure both models."
                )
            workflow = (
                self.workflow
                if max_replanning_rounds is None
                else InvestigationWorkflow(
                    storage=self.storage,
                    retriever=self.retriever,
                    ollama=self.ollama,
                    max_replanning_rounds=max_replanning_rounds,
                )
            )
            try:
                snapshot = await workflow.run(case_id=case_id, objective=objective)
            except IntegrityViolationError as exc:
                self.lifecycle_audit.record(
                    event_type="INTEGRITY_VIOLATION_DETECTED",
                    case_id=case_id,
                    details={"stage": "investigate", "reason": str(exc)},
                )
                raise
            self.last_retrieval_status = {
                "mode": "sag_only",
                "sag_errors": [],
                "backends_observed": sorted(
                    {item.retrieval_method for item in snapshot.retrieved_evidence}
                ),
            }
        else:
            tracked = _TrackedRetriever(self.retriever, self.sqlite_retriever)
            rounds = 2 if max_replanning_rounds is None else max_replanning_rounds
            workflow = InvestigationWorkflow(
                storage=self.storage,
                retriever=tracked,
                ollama=self.ollama if health.available and health.configured_chat_model else None,
                max_replanning_rounds=rounds,
            )
            try:
                snapshot = await workflow.run(case_id=case_id, objective=objective)
            except IntegrityViolationError as exc:
                self.lifecycle_audit.record(
                    event_type="INTEGRITY_VIOLATION_DETECTED",
                    case_id=case_id,
                    details={"stage": "investigate", "reason": str(exc)},
                )
                raise
            self.last_retrieval_status = {
                "mode": "sag_with_explicit_sqlite_fallback",
                "sag_errors": list(dict.fromkeys(tracked.sag_errors)),
                "index_backends": list(dict.fromkeys(tracked.index_backends)),
                "retrieve_backends": list(dict.fromkeys(tracked.retrieve_backends)),
                "backends_observed": sorted(
                    {item.retrieval_method for item in snapshot.retrieved_evidence}
                ),
            }

        self.lifecycle_audit.record(
            event_type="EVIDENCE_RETRIEVED",
            case_id=case_id,
            investigation_id=snapshot.investigation_id,
            details={
                "count": len(snapshot.retrieved_evidence),
                "retrieval_status": self.last_retrieval_status,
            },
        )
        self.lifecycle_audit.record(
            event_type="INVESTIGATION_COMPLETED",
            case_id=case_id,
            investigation_id=snapshot.investigation_id,
            details={
                "status": snapshot.status,
                "replan_round": snapshot.replan_round,
                "stages": snapshot.stage_history,
            },
        )
        return snapshot

    def prepare_containment_plan(self, case_id: str, investigation_id: str) -> PlanRecord:
        """Build and deterministically verify a schema-v2 containment plan for a case."""
        self._require_case(case_id)
        inv = self.storage.investigations.get_by_id(investigation_id)
        if inv is None or inv.case_id != case_id:
            raise DataValidationError("Investigation does not belong to the selected case.")
        existing_plans = self.storage.plans.list_by_investigation(investigation_id)
        next_version = (max((p.version for p in existing_plans), default=0)) + 1

        payload, matching, inventory = build_containment_plan_payload(
            self.storage,
            case_id=case_id,
            version=next_version,
            extra_fields={"source_investigation_id": investigation_id},
        )
        with self.storage.db.transaction() as conn:
            plan, verification = persist_and_verify_plan(
                self.storage,
                case_id=case_id,
                investigation_id=investigation_id,
                version=next_version,
                payload=payload,
                evidence_snapshot_sha256=matching.evidence_snapshot_sha256,
                conn=conn,
            )

        self.lifecycle_audit.record(
            event_type="RECALL_MATCHING_ASSESSED",
            case_id=case_id,
            investigation_id=investigation_id,
            evidence_snapshot_sha256=matching.evidence_snapshot_sha256,
            details={"exact_matches": matching.exact_batch_id_candidate_count},
        )
        self.lifecycle_audit.record(
            event_type="IMPACT_ASSESSED",
            case_id=case_id,
            investigation_id=investigation_id,
            evidence_snapshot_sha256=matching.evidence_snapshot_sha256,
            details={
                "impact_sha256": inventory.impact_assessment.assessment_sha256
                if inventory.impact_assessment
                else None,
            },
        )
        self.lifecycle_audit.record(
            event_type="PLAN_GENERATED",
            case_id=case_id,
            investigation_id=investigation_id,
            plan_id=plan.plan_id,
            evidence_snapshot_sha256=plan.evidence_snapshot_sha256,
            details={"version": plan.version, "plan_sha256": plan.plan_sha256},
        )
        self.lifecycle_audit.record(
            event_type="PLAN_VERIFIED",
            case_id=case_id,
            investigation_id=investigation_id,
            plan_id=plan.plan_id,
            evidence_snapshot_sha256=plan.evidence_snapshot_sha256,
            details={
                "result": verification.result,
                "verification_id": verification.verification_id,
            },
        )
        return plan

    def _require_case_plan(self, case_id: str, plan_id: str) -> PlanRecord:
        self._require_case(case_id)
        plan = self.storage.plans.get_by_id(plan_id)
        inv = self.storage.investigations.get_by_id(plan.investigation_id) if plan else None
        if inv is None or inv.case_id != case_id:
            raise DataValidationError("Plan does not belong to the selected case.")
        return plan

    def submit_human_decision(
        self,
        case_id: str,
        plan_id: str,
        *,
        authorizer: Any,
        context: Any,
        decision: ApprovalDecision | str,
        reason: str,
    ):
        plan = self._require_case_plan(case_id, plan_id)
        actor_id = getattr(context, "actor_id", None) or "unknown"
        try:
            if not reason or not reason.strip():
                raise DataValidationError("A human review reason is required.")
            selected = ApprovalDecision(decision)
            request = ApprovalRequest(
                approval_id=str(uuid.uuid4()),
                plan_id=plan.plan_id,
                plan_sha256=plan.plan_sha256,
                evidence_snapshot_sha256=plan.evidence_snapshot_sha256,
                approver_id=actor_id,
                decision=selected,
                reason=reason.strip(),
            )
            from pharmashield.exceptions import ApprovalAuthorizationError
            from pharmashield.services import ActorSource, ApprovalSubmissionContext

            if (
                not isinstance(context, ApprovalSubmissionContext)
                or context.actor_source != ActorSource.HUMAN_SESSION
                or (
                    authorizer is not None
                    and not authorizer.verify_approver(request=request, context=context).authorized
                )
            ):
                raise ApprovalAuthorizationError(
                    "Unauthorized or non-human actor denied at human review boundary."
                )
            with self.storage.db.transaction() as conn:
                existing = self.storage.approvals.get_active_for_plan(plan.plan_id, conn=conn)
                if existing is not None and existing.decision in {
                    ApprovalDecision.APPROVE,
                    ApprovalDecision.REJECT,
                }:
                    raise IntegrityViolationError(
                        f"Plan {plan.plan_id!r} already has a recorded {existing.decision.value} "
                        "decision and cannot be silently overwritten."
                    )
                approval = ApprovalGateway(self.storage, authorizer=authorizer).submit_decision(
                    request,
                    context=context,
                    conn=conn,
                )
                status = {
                    ApprovalDecision.APPROVE: CaseStatus.APPROVED,
                    ApprovalDecision.REJECT: CaseStatus.REJECTED,
                    ApprovalDecision.REQUEST_MORE_EVIDENCE: CaseStatus.AWAITING_APPROVAL,
                }[selected]
                self.storage.cases.update_status(case_id, status, conn=conn)
        except Exception as exc:
            self.lifecycle_audit.record(
                event_type="HUMAN_DECISION_FAILED",
                actor_id=str(actor_id),
                case_id=case_id,
                investigation_id=plan.investigation_id,
                plan_id=plan.plan_id,
                evidence_snapshot_sha256=plan.evidence_snapshot_sha256,
                details={"error_type": type(exc).__name__, "reason": str(exc)},
            )
            raise

        event_type = {
            ApprovalDecision.APPROVE: "HUMAN_APPROVED",
            ApprovalDecision.REJECT: "HUMAN_REJECTED",
            ApprovalDecision.REQUEST_MORE_EVIDENCE: "HUMAN_REQUESTED_MORE_EVIDENCE",
        }[selected]
        self.lifecycle_audit.record(
            event_type=event_type,
            actor_id=approval.approver_id,
            case_id=case_id,
            investigation_id=plan.investigation_id,
            plan_id=plan.plan_id,
            evidence_snapshot_sha256=plan.evidence_snapshot_sha256,
            details={"approval_id": approval.approval_id, "decision": selected.value},
        )
        return approval

    def execute_approved_containment(
        self,
        case_id: str,
        plan_id: str,
        *,
        verifier: Any,
        actor_id: str = "human-operator",
    ) -> list[ContainmentTaskRecord]:
        plan = self._require_case_plan(case_id, plan_id)
        tasks: list[ContainmentTaskRecord] = []
        try:
            with self.storage.db.transaction() as conn:
                approval = self.storage.approvals.verify_execution_approval(
                    plan_id, verify_approver=verifier, conn=conn
                )
                for action in json.loads(plan.plan_json)["actions"]:
                    existing = self.storage.containment_tasks.get_by_action_key(
                        action["action_key"], conn=conn
                    )
                    if existing is not None:
                        tasks.append(existing)
                        continue
                    tasks.append(
                        self.storage.containment_tasks.create(
                            ContainmentTaskRecord(
                                task_id=str(uuid.uuid4()),
                                plan_id=plan_id,
                                action_key=action["action_key"],
                                target_batch_id=action["target_batch_id"],
                                target_facility_id=action["target_facility_id"],
                                quantity_text=action["quantity_text"],
                                unit=action["unit"],
                                status=TaskStatus.CREATED,
                                created_at=utc_now_iso(),
                                created_by=approval.approver_id,
                            ),
                            verify_approver=verifier,
                            conn=conn,
                        )
                    )
                self.storage.cases.update_status(case_id, CaseStatus.EXECUTED, conn=conn)
            self.storage.audit_logs.sync_jsonl()
        except Exception as exc:
            self.lifecycle_audit.record(
                event_type="EXECUTION_FAILED",
                actor_id=actor_id,
                case_id=case_id,
                investigation_id=plan.investigation_id,
                plan_id=plan.plan_id,
                evidence_snapshot_sha256=plan.evidence_snapshot_sha256,
                details={"error_type": type(exc).__name__, "reason": str(exc)},
            )
            raise

        self.lifecycle_audit.record(
            event_type="EXECUTION_AUTHORIZED",
            actor_id=tasks[0].created_by if tasks else actor_id,
            case_id=case_id,
            investigation_id=plan.investigation_id,
            plan_id=plan.plan_id,
            evidence_snapshot_sha256=plan.evidence_snapshot_sha256,
            details={"task_ids": [t.task_id for t in tasks]},
        )
        self.lifecycle_audit.record(
            event_type="SYNTHETIC_CONTAINMENT_EXECUTED",
            actor_id=tasks[0].created_by if tasks else actor_id,
            case_id=case_id,
            investigation_id=plan.investigation_id,
            plan_id=plan.plan_id,
            evidence_snapshot_sha256=plan.evidence_snapshot_sha256,
            details={"task_count": len(tasks), "synthetic_only": True},
        )
        return tasks

    def acknowledge_synthetic_containment(
        self,
        case_id: str,
        plan_id: str,
        *,
        verifier: Any,
        actor_id: str = "human-operator",
    ) -> list[ContainmentTaskRecord]:
        """Record explicit human completion acknowledgment of created synthetic hold tasks."""
        plan = self._require_case_plan(case_id, plan_id)
        approval = self.storage.approvals.verify_execution_approval(
            plan_id, verify_approver=verifier
        )
        tasks = self.storage.containment_tasks.list_by_plan(plan_id)
        if not tasks:
            raise IntegrityViolationError(
                "Cannot mark synthetic containment completed before hold tasks are created."
            )
        existing_done = [
            e
            for e in self.lifecycle_audit.list_events(case_id=case_id)
            if e.event_type == "SYNTHETIC_CONTAINMENT_COMPLETED" and e.plan_id == plan_id
        ]
        if not existing_done:
            self.lifecycle_audit.record(
                event_type="SYNTHETIC_CONTAINMENT_COMPLETED",
                actor_id=approval.approver_id or actor_id,
                case_id=case_id,
                investigation_id=plan.investigation_id,
                plan_id=plan.plan_id,
                evidence_snapshot_sha256=plan.evidence_snapshot_sha256,
                details={
                    "task_ids": [t.task_id for t in tasks],
                    "synthetic_simulation_only": True,
                },
            )
        return tasks

    def build_investigation_report(self, case_id: str) -> dict[str, Any]:
        """Build a traceable report linking Case -> Evidence -> Investigation -> Plan -> Audit."""
        case = self._require_case(case_id)
        documents = self.storage.source_documents.list_by_case(case_id)
        evidence_rows = self.storage.evidence_records.list_by_case(case_id)
        validated_evidence = []
        for row in evidence_rows:
            loaded = load_persisted_evidence_document(
                self.storage, case_id=case_id, evidence_id=row.evidence_id
            )
            if loaded is not None:
                validated_evidence.append(loaded.model_dump(mode="json"))

        investigations = self.storage.investigations.list_by_case(case_id)
        plans = []
        approvals = []
        tasks = []
        verifications = []
        for inv in investigations:
            for plan in self.storage.plans.list_by_investigation(inv.investigation_id):
                plans.append(plan.model_dump(mode="json"))
                ver = self.storage.plans.get_latest_verification_for_plan(plan.plan_id)
                if ver is not None:
                    verifications.append(ver.model_dump(mode="json"))
                approvals.extend(
                    a.model_dump(mode="json")
                    for a in self.storage.approvals.list_by_plan(plan.plan_id)
                )
                tasks.extend(
                    t.model_dump(mode="json")
                    for t in self.storage.containment_tasks.list_by_plan(plan.plan_id)
                )

        trace_graph = TraceService(self.storage).build_graph(case_id=case_id)
        inventory = InventoryReconciliationService(self.storage).assess_case(case_id=case_id)
        has_recall = any(row.record_type == "recall_product" for row in evidence_rows)
        matching = (
            RecallSupplyChainMatchingService(self.storage).assess_case(case_id=case_id)
            if has_recall
            else None
        )
        ref_service = RecallReferenceMatchingService(self.storage)
        reference_matching = (
            ref_service.assess_case(case_id=case_id) if has_recall else None
        )
        containment_audit = [
            e.model_dump(mode="json")
            for e in self.storage.audit_logs.list_events()
            if e.case_id == case_id
        ]
        lifecycle_audit = [
            e.model_dump(mode="json")
            for e in self.lifecycle_audit.list_events(case_id=case_id)
        ]
        lifecycle_state = ref_service.determine_lifecycle_state(
            case_id=case_id,
            lifecycle_events=lifecycle_audit,
        )

        return {
            "generated_at": utc_now_iso(),
            "synthetic_exercise_only": True,
            "workflow_lifecycle_state": lifecycle_state,
            "case": case.model_dump(mode="json"),
            "source_documents": [d.model_dump(mode="json") for d in documents],
            "validated_evidence": validated_evidence,
            "investigations": [inv.model_dump(mode="json") for inv in investigations],
            "trace_graph": trace_graph.model_dump(mode="json"),
            "inventory_assessment": inventory.model_dump(mode="json"),
            "recall_matching": matching.model_dump(mode="json") if matching else None,
            "recall_reference_matching": (
                reference_matching.model_dump(mode="json") if reference_matching else None
            ),
            "plans": plans,
            "verifications": verifications,
            "approvals": approvals,
            "containment_tasks": tasks,
            "containment_audit_events": containment_audit,
            "lifecycle_audit_events": lifecycle_audit,
        }
