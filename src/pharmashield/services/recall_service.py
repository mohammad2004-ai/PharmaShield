"""Transactional application service for case-scoped openFDA recall intelligence."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

from pharmashield.domain.models import SourceDocumentRecord
from pharmashield.domain.recall import (
    OPENFDA_DRUG_ENFORCEMENT_SOURCE_TYPE,
    RecallIntelligenceAssessment,
)
from pharmashield.exceptions import DataValidationError, IntegrityViolationError
from pharmashield.ingestion.openfda_drug_enforcement import (
    ParsedRecallIntake,
    parse_openfda_drug_enforcement_response,
    reconstruct_recall_product_from_evidence,
)

if TYPE_CHECKING:
    from pharmashield.storage.repositories import StorageContext


class RecallIntelligenceService:
    """Persist validated recall products and expose only potential lot investigation targets.

    This service never performs public alerts or treats FDA's reported status as live.
    It also does not promote extracted lot candidates to confirmed supply-chain matches.
    """

    def __init__(self, storage: StorageContext) -> None:
        self._storage = storage

    def ingest_openfda_response(
        self,
        content: bytes,
        *,
        document_id: str,
        case_id: str,
    ) -> RecallIntelligenceAssessment:
        """Import one saved openFDA drug/enforcement response into an existing case."""
        with self._storage.db.connection() as conn:
            document = self._storage.source_documents.get_by_id(document_id, conn=conn)
            case = self._storage.cases.get_by_id(case_id, conn=conn)
        if document is None:
            raise DataValidationError(f"Source document {document_id!r} does not exist.")
        if case is None:
            raise DataValidationError(f"Recall case {case_id!r} does not exist.")
        if document.case_id != case_id:
            raise DataValidationError(
                "Source document does not belong to the requested recall case."
            )
        if document.source_type != OPENFDA_DRUG_ENFORCEMENT_SOURCE_TYPE:
            raise DataValidationError(
                "Source document is not registered as an openFDA drug enforcement response."
            )

        parsed: ParsedRecallIntake = parse_openfda_drug_enforcement_response(
            content,
            document=document,
            case_id=case_id,
        )

        with self._storage.db.transaction(immediate=True) as tx:
            current_document = self._storage.source_documents.get_by_id(
                document_id,
                conn=tx,
            )
            if current_document != document:
                raise IntegrityViolationError(
                    "Source document metadata changed during recall ingestion."
                )
            existing_rows = self._storage.evidence_records.list_by_case(
                case_id,
                record_type="recall_product",
                conn=tx,
            )
            existing_by_id = {item.evidence_id: item for item in existing_rows}
            incoming_by_id = {
                item.evidence_id: item for item in parsed.evidence_records
            }
            existing_incoming = {
                key: value for key, value in existing_by_id.items() if key in incoming_by_id
            }
            if existing_incoming:
                if (
                    len(existing_incoming) == len(incoming_by_id)
                    and all(
                        existing_incoming[key].model_dump(mode="json")
                        == incoming_by_id[key].model_dump(mode="json")
                        for key in incoming_by_id
                    )
                ):
                    return parsed.assessment
                raise IntegrityViolationError(
                    "Recall import is partially present or existing evidence differs; "
                    "refusing a partial or conflicting replay."
                )

            for record in parsed.evidence_records:
                self._storage.evidence_records.create(record, conn=tx)

        return parsed.assessment

    def list_case_targets(self, *, case_id: str) -> RecallIntelligenceAssessment:
        """Rebuild source-backed recall product and potential lot target views from SQLite."""
        with self._storage.db.connection() as conn:
            case = self._storage.cases.get_by_id(case_id, conn=conn)
            if case is None:
                raise DataValidationError(f"Recall case {case_id!r} does not exist.")
            documents = self._storage.source_documents.list_by_case(case_id, conn=conn)
            evidence_rows = self._storage.evidence_records.list_by_case(
                case_id,
                record_type="recall_product",
                conn=conn,
            )
        documents_by_id = {item.document_id: item for item in documents}
        products = []
        document_hashes: dict[str, str] = {}
        last_updated_by_document: dict[str, str | None] = {}

        for evidence in evidence_rows:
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
            document_hashes[document.document_id] = document.sha256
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
        return RecallIntelligenceAssessment(
            case_id=case_id,
            source_document_ids=sorted(document_hashes),
            source_document_sha256=document_hashes,
            api_last_updated_by_document=last_updated_by_document,
            products=products,
        )
