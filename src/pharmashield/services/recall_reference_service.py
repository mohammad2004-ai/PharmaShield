"""SQLite-backed service for multi-rule recall reference matching and scenario loading."""

from __future__ import annotations

import hashlib
import json
import uuid
from pathlib import Path
from typing import TYPE_CHECKING

from pharmashield.domain.enums import ApprovalDecision, TaskStatus
from pharmashield.domain.inventory import reconcile_inventory_balances
from pharmashield.domain.models import CaseRecord, SourceDocumentRecord
from pharmashield.domain.recall_reference import (
    PRODUCT_CATALOG_SOURCE_TYPE,
    RecallReferenceAssessment,
    WorkflowLifecycleState,
    evaluate_recall_reference_matches,
    load_catalog_entries,
    parse_product_catalog_json,
)
from pharmashield.domain.trace import build_trace_graph
from pharmashield.domain.utils import utc_now_iso
from pharmashield.exceptions import DataValidationError
from pharmashield.ingestion.inventory_csv import parse_inventory_balance_csv
from pharmashield.ingestion.openfda_drug_enforcement import parse_openfda_drug_enforcement_response
from pharmashield.ingestion.trace_csv import parse_relationship_csv
from pharmashield.services.recall_service import RecallIntelligenceService

if TYPE_CHECKING:
    from pharmashield.storage.repositories import StorageContext

DEFAULT_SCENARIO_DIR = (
    Path(__file__).resolve().parents[3]
    / "data"
    / "scenarios"
    / "synthetic_recall_reference"
)


class RecallReferenceMatchingService:
    """Evaluate multi-rule recall reference matches and load synthetic scenario fixtures."""

    def __init__(self, storage: StorageContext) -> None:
        self._storage = storage

    def assess_case(self, *, case_id: str) -> RecallReferenceAssessment:
        """Compute explainable multi-rule recall matching from one SQLite case snapshot."""
        recall_assessment = RecallIntelligenceService(self._storage).list_case_targets(
            case_id=case_id
        )
        with self._storage.db.connection() as conn:
            documents = self._storage.source_documents.list_by_case(case_id, conn=conn)
            evidence_rows = self._storage.evidence_records.list_by_case(case_id, conn=conn)

        docs_by_id = {doc.document_id: doc for doc in documents}
        catalog_entries, ref_date = load_catalog_entries(evidence_rows, docs_by_id)
        inventory_assessment = reconcile_inventory_balances(
            case_id=case_id,
            evidence_records=evidence_rows,
            source_documents=documents,
        )
        trace_graph = build_trace_graph(evidence_rows, documents, case_id=case_id)
        return evaluate_recall_reference_matches(
            recall_assessment=recall_assessment,
            inventory_assessment=inventory_assessment,
            trace_graph=trace_graph,
            catalog_entries=catalog_entries,
            reference_date=ref_date,
        )

    def determine_lifecycle_state(
        self,
        *,
        case_id: str,
        lifecycle_events: list[dict[str, object]] | None = None,
    ) -> WorkflowLifecycleState:
        """Derive the precise case lifecycle classification across matching, approval, and tasks."""
        case = self._storage.cases.get_by_id(case_id)
        if case is None:
            raise DataValidationError(f"Case {case_id!r} does not exist.")

        completed_events = {
            str(e.get("plan_id"))
            for e in (lifecycle_events or [])
            if e.get("event_type") == "SYNTHETIC_CONTAINMENT_COMPLETED"
        }

        investigations = self._storage.investigations.list_by_case(case_id)
        plans = [
            plan
            for inv in investigations
            for plan in self._storage.plans.list_by_investigation(inv.investigation_id)
        ]
        if plans:
            latest_plan = plans[-1]
            tasks = self._storage.containment_tasks.list_by_plan(latest_plan.plan_id)
            if tasks:
                if latest_plan.plan_id in completed_events:
                    return "CONTAINMENT_COMPLETED"
                if all(t.status == TaskStatus.CREATED for t in tasks):
                    return "CONTAINMENT_TASK_CREATED"
                return "CONTAINMENT_COMPLETED"
            active_approval = self._storage.approvals.get_active_for_plan(latest_plan.plan_id)
            if active_approval is not None:
                if active_approval.decision == ApprovalDecision.REJECT:
                    return "REJECTED_PLAN"
                if active_approval.decision == ApprovalDecision.APPROVE:
                    return "APPROVED_PLAN"
                return "NEEDS_HUMAN_REVIEW"

        evidence_rows = self._storage.evidence_records.list_by_case(case_id)
        if not any(r.record_type == "recall_product" for r in evidence_rows):
            return "INSUFFICIENT_EVIDENCE"

        ref_assessment = self.assess_case(case_id=case_id)
        classes = {f.classification for f in ref_assessment.findings}
        if "NEEDS_HUMAN_REVIEW" in classes:
            return "NEEDS_HUMAN_REVIEW"
        if "CONFIRMED_DATA_MATCH" in classes:
            return "CONFIRMED_DATA_MATCH"
        if "POTENTIAL_MATCH" in classes:
            return "POTENTIAL_MATCH"
        if "INSUFFICIENT_EVIDENCE" in classes:
            return "INSUFFICIENT_EVIDENCE"
        return "NO_MATCH"

    def load_synthetic_reference_scenario(
        self,
        *,
        scenario_dir: Path | None = None,
        case_title: str | None = None,
    ) -> CaseRecord:
        """Atomically ingest the versioned synthetic multi-scenario recall reference dataset."""
        folder = (scenario_dir or DEFAULT_SCENARIO_DIR).resolve()
        manifest_path = folder / "manifest.json"
        if not manifest_path.is_file():
            raise DataValidationError(f"Synthetic scenario manifest not found: {manifest_path}")
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        if manifest.get("synthetic_only") is not True:
            raise DataValidationError("Scenario manifest must declare synthetic_only=true.")

        files = manifest["files"]
        catalog_bytes = (folder / files["product_catalog"]).read_bytes()
        recall_bytes = (folder / files["recall_notices"]).read_bytes()
        trace_bytes = (folder / files["trace_relationships"]).read_bytes()
        inventory_bytes = (folder / files["pharmacy_inventory"]).read_bytes()

        now = utc_now_iso()
        case_id = str(uuid.uuid4())
        title = case_title or str(manifest.get("title") or "SYNTHETIC Multi-Scenario Reference")

        with self._storage.db.transaction() as conn:
            self._storage.cases.create(
                CaseRecord(
                    case_id=case_id,
                    title=title,
                    created_at=now,
                    updated_at=now,
                ),
                conn=conn,
            )

            def _create_doc_with_records(
                filename: str,
                raw: bytes,
                source_type: str,
                media_type: str,
                parser_fn,
            ) -> SourceDocumentRecord:
                digest = hashlib.sha256(raw).hexdigest()
                temp_doc = SourceDocumentRecord(
                    document_id=str(uuid.uuid4()),
                    case_id=case_id,
                    source_type=source_type,
                    source_uri=f"synthetic://reference-scenario/{case_id}/{filename}",
                    filename=filename,
                    sha256=digest,
                    media_type=media_type,
                    imported_at=now,
                    metadata_json={
                        "synthetic_scenario": manifest["scenario_id"],
                        "original_utf8": raw.decode("utf-8"),
                    },
                )
                parsed_out = parser_fn(raw, document=temp_doc, case_id=case_id)
                records = (
                    parsed_out.evidence_records
                    if hasattr(parsed_out, "evidence_records")
                    else parsed_out
                )
                evidence_digests = {}
                for rec in records:
                    canonical = json.dumps(
                        {
                            "normalized": json.loads(rec.normalized_payload_json),
                            "original": json.loads(rec.original_payload_json),
                        },
                        ensure_ascii=False,
                        sort_keys=True,
                        separators=(",", ":"),
                    )
                    evidence_digests[rec.evidence_id] = hashlib.sha256(
                        canonical.encode("utf-8")
                    ).hexdigest()
                final_doc = temp_doc.model_copy(
                    update={
                        "metadata_json": json.dumps(
                            {
                                "synthetic_scenario": manifest["scenario_id"],
                                "original_utf8": raw.decode("utf-8"),
                                "evidence_digests": evidence_digests,
                            },
                            ensure_ascii=False,
                            sort_keys=True,
                        )
                    }
                )
                self._storage.source_documents.create(final_doc, conn=conn)
                for rec in records:
                    self._storage.evidence_records.create(rec, conn=conn)
                return final_doc

            _create_doc_with_records(
                files["product_catalog"],
                catalog_bytes,
                PRODUCT_CATALOG_SOURCE_TYPE,
                "application/json",
                parse_product_catalog_json,
            )
            recall_doc = _create_doc_with_records(
                files["recall_notices"],
                recall_bytes,
                "openfda_drug_enforcement_json",
                "application/json",
                parse_openfda_drug_enforcement_response,
            )
            _create_doc_with_records(
                files["trace_relationships"],
                trace_bytes,
                "synthetic_csv",
                "text/csv",
                parse_relationship_csv,
            )
            _create_doc_with_records(
                files["pharmacy_inventory"],
                inventory_bytes,
                "synthetic_csv",
                "text/csv",
                parse_inventory_balance_csv,
            )
            self._storage.cases.update_recall_source(case_id, recall_doc.document_id, conn=conn)

        return self._storage.cases.get_by_id(case_id)  # type: ignore[return-value]
