"""SQLite-backed tests for exact recall-to-supply-chain candidate matching."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from pharmashield.config import StorageConfig
from pharmashield.domain import CaseRecord, CaseStatus, SourceDocumentRecord, utc_now_iso
from pharmashield.domain.enums import EvidenceStatus
from pharmashield.domain.recall_matching import RecallCandidateMatch
from pharmashield.exceptions import DataValidationError
from pharmashield.ingestion.inventory_csv import parse_inventory_balance_csv
from pharmashield.ingestion.trace_csv import parse_relationship_csv
from pharmashield.services import RecallIntelligenceService, RecallSupplyChainMatchingService
from pharmashield.storage import initialize_database

TRACE_HEADER = (
    b"relationship_id,relationship_type,batch_id,from_node_type,from_node_id,"
    b"to_node_type,to_node_id,status,quantity_text,unit\n"
)
INVENTORY_HEADER = (
    b"balance_id,batch_id,facility_id,observed_at,status,quantity_text,unit\n"
)


def _recall_content() -> bytes:
    return json.dumps(
        {
            "meta": {
                "last_updated": "2026-11-25",
                "results": {"skip": 0, "limit": 1, "total": 1},
            },
            "results": [
                {
                    "event_id": "99001",
                    "recall_number": "D-990-2026",
                    "product_description": "Synthetic sterile vial",
                    "recalling_firm": "Example Pharma",
                    "code_info": (
                        "Lot #: LOT-1; Lot #: lot-1; "
                        "Lot #: LOT-10; Lot #: LOT-NOT-FOUND"
                    ),
                }
            ],
        },
        separators=(",", ":"),
    ).encode("utf-8")


def _setup_case(tmp_path: Path):
    recall_content = _recall_content()
    trace_content = TRACE_HEADER + (
        b"receipt-1,RECEIPT,LOT-1,SUPPLIER,SUP-1,FACILITY,FAC-1,CONFIRMED,100,boxes\n"
    )
    inventory_content = INVENTORY_HEADER + (
        b"balance-1,LOT-1,FAC-1,2026-12-05T10:00:00Z,CONFIRMED,12,boxes\n"
        b"balance-2,LOT-10,FAC-2,2026-12-05T10:00:00Z,CONFIRMED,4,boxes\n"
    )

    storage = initialize_database(
        StorageConfig(db_path=tmp_path / "recall-supply-chain-matching.db")
    )
    now = utc_now_iso()
    case = storage.cases.create(
        CaseRecord(
            case_id="case-recall-matching",
            title="Synthetic recall matching scenario",
            status=CaseStatus.INVESTIGATING,
            created_at=now,
            updated_at=now,
        )
    )

    docs_and_bytes = [
        (
            "doc-openfda",
            "openfda-response.json",
            "openfda_drug_enforcement_json",
            "application/json",
            recall_content,
            "https://api.fda.gov/drug/enforcement.json?limit=1",
        ),
        (
            "doc-trace",
            "trace.csv",
            "synthetic_csv",
            "text/csv",
            trace_content,
            "data/scenarios/trace.csv",
        ),
        (
            "doc-inventory",
            "inventory.csv",
            "synthetic_csv",
            "text/csv",
            inventory_content,
            "data/scenarios/inventory.csv",
        ),
    ]
    documents = {}
    for document_id, filename, source_type, media_type, content, source_uri in docs_and_bytes:
        documents[document_id] = storage.source_documents.create(
            SourceDocumentRecord(
                document_id=document_id,
                case_id=case.case_id,
                source_type=source_type,
                source_uri=source_uri,
                filename=filename,
                sha256=hashlib.sha256(content).hexdigest(),
                media_type=media_type,
                imported_at=now,
            )
        )

    RecallIntelligenceService(storage).ingest_openfda_response(
        recall_content,
        document_id="doc-openfda",
        case_id=case.case_id,
    )
    trace_records = parse_relationship_csv(
        trace_content,
        document=documents["doc-trace"],
        case_id=case.case_id,
    )
    inventory_records = parse_inventory_balance_csv(
        inventory_content,
        document=documents["doc-inventory"],
        case_id=case.case_id,
    )
    for record in [*trace_records, *inventory_records]:
        storage.evidence_records.create(record)

    return storage, case


def test_exact_recall_lot_matches_inventory_and_trace_but_stays_potential(
    tmp_path: Path,
) -> None:
    storage, case = _setup_case(tmp_path)
    assessment = RecallSupplyChainMatchingService(storage).assess_case(
        case_id=case.case_id
    )
    by_lot = {item.lot_value: item for item in assessment.candidate_matches}

    exact = by_lot["LOT-1"]
    assert exact.match_disposition == "EXACT_BATCH_ID_PRESENT"
    assert exact.evidence_status == "POTENTIAL"
    assert len(exact.matched_trace_edges) == 1
    assert len(exact.matched_inventory_balances) == 1
    assert exact.matched_inventory_balances[0].facility_id == "FAC-1"
    assert exact.matched_inventory_balances[0].quantity_text == "12"
    assert exact.source_evidence_ref.content_sha256
    assert "does not establish that the local product is the recalled product" in (
        exact.rationale
    )
    assert assessment.exact_batch_id_candidate_count == 2


def test_case_sensitive_exact_matching_rejects_case_and_substring_near_matches(
    tmp_path: Path,
) -> None:
    storage, case = _setup_case(tmp_path)
    assessment = RecallSupplyChainMatchingService(storage).assess_case(
        case_id=case.case_id
    )
    by_lot = {item.lot_value: item for item in assessment.candidate_matches}

    lower_case = by_lot["lot-1"]
    assert lower_case.match_disposition == "NO_EXACT_BATCH_ID_EVIDENCE"
    assert lower_case.matched_trace_edges == []
    assert lower_case.matched_inventory_balances == []

    not_found = by_lot["LOT-NOT-FOUND"]
    assert not_found.match_disposition == "NO_EXACT_BATCH_ID_EVIDENCE"
    assert "not proof of absence" in not_found.rationale

    lot_ten = by_lot["LOT-10"]
    assert lot_ten.match_disposition == "EXACT_BATCH_ID_PRESENT"
    assert lot_ten.matched_trace_edges == []
    assert len(lot_ten.matched_inventory_balances) == 1
    assert lot_ten.matched_inventory_balances[0].trace_status == "UNRESOLVED"
    assert lot_ten.evidence_status == "POTENTIAL"


def test_matching_assessment_is_deterministic_for_the_same_sqlite_snapshot(
    tmp_path: Path,
) -> None:
    storage, case = _setup_case(tmp_path)
    service = RecallSupplyChainMatchingService(storage)

    first = service.assess_case(case_id=case.case_id)
    second = service.assess_case(case_id=case.case_id)

    assert first.model_dump(mode="json") == second.model_dump(mode="json")
    assert first.assessment_sha256 == second.assessment_sha256


def test_candidate_match_cannot_be_forged_as_confirmed(tmp_path: Path) -> None:
    storage, case = _setup_case(tmp_path)
    candidate = RecallSupplyChainMatchingService(storage).assess_case(
        case_id=case.case_id
    ).candidate_matches[0]

    with pytest.raises(ValueError):
        RecallCandidateMatch.model_validate(
            {
                **candidate.model_dump(mode="python"),
                "evidence_status": EvidenceStatus.CONFIRMED,
            }
        )


def test_matching_service_is_case_scoped(tmp_path: Path) -> None:
    storage, _ = _setup_case(tmp_path)
    with pytest.raises(DataValidationError, match="does not exist"):
        RecallSupplyChainMatchingService(storage).assess_case(
            case_id="another-case"
        )
