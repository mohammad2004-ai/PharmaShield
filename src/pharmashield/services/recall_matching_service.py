"""SQLite-backed service for exact recall-to-supply-chain candidate matching."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

from pharmashield.domain.inventory import reconcile_inventory_balances
from pharmashield.domain.models import compute_evidence_snapshot_sha256
from pharmashield.domain.recall import RecallIntelligenceAssessment
from pharmashield.domain.recall_matching import (
    RecallSupplyChainAssessment,
    investigate_recall_candidates,
)
from pharmashield.domain.trace import build_trace_graph
from pharmashield.exceptions import DataValidationError, IntegrityViolationError
from pharmashield.ingestion.openfda_drug_enforcement import (
    reconstruct_recall_product_from_evidence,
)

if TYPE_CHECKING:
    from pharmashield.storage.repositories import StorageContext


class RecallSupplyChainMatchingService:
    """Build a read-only recall-to-local-evidence view from one SQLite snapshot.

    Exact batch-ID hits remain POTENTIAL because current records do not independently
    establish product identity (for example, matching NDC/SKU/manufacturer identifiers).
    No inventory or containment records are written by this service.
    """

    def __init__(self, storage: StorageContext) -> None:
        self._storage = storage

    def assess_case(self, *, case_id: str) -> RecallSupplyChainAssessment:
        """Match all persisted recall lot candidates to same-case trace/inventory evidence."""
        with self._storage.db.transaction(immediate=False) as conn:
            case = self._storage.cases.get_by_id(case_id, conn=conn)
            if case is None:
                raise DataValidationError(f"Recall case {case_id!r} does not exist.")

            documents = self._storage.source_documents.list_by_case(case_id, conn=conn)
            evidence_rows = self._storage.evidence_records.list_by_case(
                case_id,
                conn=conn,
            )
            documents_by_id = {item.document_id: item for item in documents}

            products = []
            recall_document_hashes: dict[str, str] = {}
            last_updated_by_document: dict[str, str | None] = {}
            for evidence in evidence_rows:
                if evidence.record_type != "recall_product":
                    continue
                if evidence.document_id is None:
                    raise IntegrityViolationError(
                        f"Recall evidence {evidence.evidence_id!r} has no source document."
                    )
                document = documents_by_id.get(evidence.document_id)
                if document is None:
                    raise IntegrityViolationError(
                        f"Recall evidence {evidence.evidence_id!r} references a missing document."
                    )

                product = reconstruct_recall_product_from_evidence(
                    evidence=evidence,
                    document=document,
                )
                products.append(product)
                recall_document_hashes[document.document_id] = document.sha256
                provenance = json.loads(evidence.provenance_json)
                last_updated = provenance.get("api_last_updated")
                if (
                    document.document_id in last_updated_by_document
                    and last_updated_by_document[document.document_id] != last_updated
                ):
                    raise IntegrityViolationError(
                        "Recall evidence rows from one document disagree on API last_updated."
                    )
                last_updated_by_document[document.document_id] = last_updated

            if not products:
                raise DataValidationError(
                    f"Recall case {case_id!r} contains no persisted recall_product evidence."
                )

            products.sort(key=lambda item: item.evidence_id)
            recall_assessment = RecallIntelligenceAssessment(
                case_id=case_id,
                source_document_ids=sorted(recall_document_hashes),
                source_document_sha256=recall_document_hashes,
                api_last_updated_by_document=last_updated_by_document,
                products=products,
            )

            inventory_assessment = reconcile_inventory_balances(
                case_id=case_id,
                evidence_records=evidence_rows,
                source_documents=documents,
            )
            trace_graph = build_trace_graph(
                evidence_rows,
                documents,
                case_id=case_id,
            )
            snapshot_sha256 = compute_evidence_snapshot_sha256(
                case_id=case_id,
                evidence_records=evidence_rows,
                source_documents=documents,
            )
            if snapshot_sha256 != inventory_assessment.input_snapshot_sha256:
                raise IntegrityViolationError(
                    "Inventory reconciliation was not computed from the current evidence snapshot."
                )

            return investigate_recall_candidates(
                recall_assessment,
                inventory_assessment,
                trace_graph,
            )
