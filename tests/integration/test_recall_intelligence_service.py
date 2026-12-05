"""SQLite-backed ingestion and read-back tests for recall intelligence."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from pharmashield.config import StorageConfig
from pharmashield.domain import CaseRecord, CaseStatus, SourceDocumentRecord, utc_now_iso
from pharmashield.domain.recall import OPENFDA_DRUG_ENFORCEMENT_SOURCE_TYPE
from pharmashield.exceptions import DataValidationError, IntegrityViolationError
from pharmashield.ingestion.openfda_drug_enforcement import (
    parse_openfda_drug_enforcement_response,
)
from pharmashield.services import RecallIntelligenceService
from pharmashield.storage import initialize_database


def _response(*, products: list[dict[str, object]] | None = None) -> bytes:
    if products is None:
        products = [
            {
                "event_id": "88001",
                "recall_number": "D-001-2026",
                "product_description": "Synthetic sterile injection",
                "recalling_firm": "Example Pharma",
                "classification": "Class II",
                "status": "Ongoing",
                "reason_for_recall": "Synthetic sterility concern",
                "product_quantity": "1,000 vials",
                "recall_initiation_date": "20261101",
                "center_classification_date": "20261115",
                "report_date": "20261120",
                "termination_date": None,
                "distribution_pattern": "United States",
                "code_info": "Lot #: LOT-A-001; Lot #: LOT-A-002",
                "product_type": "Drugs",
            }
        ]
    return json.dumps(
        {
            "meta": {
                "last_updated": "2026-11-25",
                "results": {"skip": 0, "limit": len(products), "total": len(products)},
            },
            "results": products,
        },
        separators=(",", ":"),
    ).encode()


def _setup_case(tmp_path: Path, content: bytes):
    storage = initialize_database(
        StorageConfig(db_path=tmp_path / "recall-intelligence.db")
    )
    now = utc_now_iso()
    case = storage.cases.create(
        CaseRecord(
            case_id="case-recall-intelligence",
            title="Synthetic recall intelligence test",
            status=CaseStatus.INVESTIGATING,
            created_at=now,
            updated_at=now,
        )
    )
    document = storage.source_documents.create(
        SourceDocumentRecord(
            document_id="doc-openfda-recall",
            case_id=case.case_id,
            source_type=OPENFDA_DRUG_ENFORCEMENT_SOURCE_TYPE,
            source_uri="https://api.fda.gov/drug/enforcement.json?limit=2",
            filename="openfda-response.json",
            sha256=hashlib.sha256(content).hexdigest(),
            media_type="application/json",
            imported_at=now,
        )
    )
    return storage, case, document


def test_recall_service_ingests_persisted_evidence_and_rebuilds_targets(
    tmp_path: Path,
) -> None:
    content = _response()
    storage, case, document = _setup_case(tmp_path, content)
    service = RecallIntelligenceService(storage)

    imported = service.ingest_openfda_response(
        content,
        document_id=document.document_id,
        case_id=case.case_id,
    )
    persisted = storage.evidence_records.list_by_case(
        case.case_id,
        record_type="recall_product",
    )
    rebuilt = service.list_case_targets(case_id=case.case_id)

    assert len(persisted) == 1
    assert imported.products[0].evidence_id == persisted[0].evidence_id
    assert imported.target_count == 2
    assert all(item.status == "POTENTIAL" for item in imported.candidate_lots)
    assert [item.lot_value for item in rebuilt.candidate_lots] == [
        "LOT-A-001",
        "LOT-A-002",
    ]
    assert rebuilt.source_document_sha256[document.document_id] == document.sha256
    assert rebuilt.api_last_updated_by_document[document.document_id] == "2026-11-25"


def test_reimport_of_identical_response_is_idempotent(tmp_path: Path) -> None:
    content = _response()
    storage, case, document = _setup_case(tmp_path, content)
    service = RecallIntelligenceService(storage)

    first = service.ingest_openfda_response(
        content,
        document_id=document.document_id,
        case_id=case.case_id,
    )
    second = service.ingest_openfda_response(
        content,
        document_id=document.document_id,
        case_id=case.case_id,
    )

    assert first.model_dump(mode="json") == second.model_dump(mode="json")
    assert len(
        storage.evidence_records.list_by_case(
            case.case_id,
            record_type="recall_product",
        )
    ) == 1


def test_partial_conflicting_replay_fails_without_partial_inserts(
    tmp_path: Path,
) -> None:
    products = [
        {
            "event_id": "88001",
            "product_description": "Synthetic recalled product A",
            "code_info": "Lot #: LOT-A-001",
        },
        {
            "event_id": "88002",
            "product_description": "Synthetic recalled product B",
            "code_info": "Lot #: LOT-B-001",
        },
    ]
    content = _response(products=products)
    storage, case, document = _setup_case(tmp_path, content)
    parsed = parse_openfda_drug_enforcement_response(
        content,
        document=document,
        case_id=case.case_id,
    )
    storage.evidence_records.create(parsed.evidence_records[0])

    service = RecallIntelligenceService(storage)
    with pytest.raises(IntegrityViolationError, match="partially present"):
        service.ingest_openfda_response(
            content,
            document_id=document.document_id,
            case_id=case.case_id,
        )

    persisted = storage.evidence_records.list_by_case(
        case.case_id,
        record_type="recall_product",
    )
    assert [item.evidence_id for item in persisted] == [
        parsed.evidence_records[0].evidence_id
    ]


def test_recall_intelligence_is_case_scoped(tmp_path: Path) -> None:
    content = _response()
    storage, case, document = _setup_case(tmp_path, content)
    service = RecallIntelligenceService(storage)
    service.ingest_openfda_response(
        content,
        document_id=document.document_id,
        case_id=case.case_id,
    )

    with pytest.raises(DataValidationError, match="does not exist"):
        service.list_case_targets(case_id="another-case")



def test_invalid_product_in_multi_result_response_persists_nothing(
    tmp_path: Path,
) -> None:
    products = [
        {
            "event_id": "88001",
            "product_description": "Synthetic valid product",
            "code_info": "Lot #: LOT-A-001",
        },
        {
            "event_id": "88002",
            "code_info": "Lot #: LOT-B-001",
        },
    ]
    content = _response(products=products)
    storage, case, document = _setup_case(tmp_path, content)
    service = RecallIntelligenceService(storage)

    from pharmashield.exceptions import DataValidationError

    with pytest.raises(DataValidationError, match="product_description"):
        service.ingest_openfda_response(
            content,
            document_id=document.document_id,
            case_id=case.case_id,
        )

    assert storage.evidence_records.list_by_case(
        case.case_id,
        record_type="recall_product",
    ) == []
