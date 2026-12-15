"""Unit tests for synthetic product catalog parsing and multi-rule recall reference matching."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from pharmashield.config import StorageConfig
from pharmashield.domain import (
    PRODUCT_CATALOG_SOURCE_TYPE,
    RecallReferenceAssessment,
    SourceDocumentRecord,
    parse_product_catalog_json,
    utc_now_iso,
)
from pharmashield.exceptions import DataValidationError
from pharmashield.services import RecallReferenceMatchingService
from pharmashield.storage import initialize_database


def _doc(raw: bytes, *, case_id: str = "case-cat") -> SourceDocumentRecord:
    return SourceDocumentRecord(
        document_id="doc-cat-1",
        case_id=case_id,
        source_type=PRODUCT_CATALOG_SOURCE_TYPE,
        source_uri="synthetic://catalog.json",
        filename="product_catalog.json",
        sha256=hashlib.sha256(raw).hexdigest(),
        media_type="application/json",
        imported_at=utc_now_iso(),
    )


def test_parse_product_catalog_validates_synthetic_flag_sha256_and_uniqueness() -> None:
    valid = json.dumps(
        {
            "synthetic_data_only": True,
            "reference_date": "2026-12-15",
            "products": [
                {
                    "product_id": "P1",
                    "synthetic_ndc": "99999-0101-01",
                    "product_name": "SynthDrug A",
                    "manufacturer_id": "M1",
                    "manufacturer_name": "Firm A",
                    "authorized_supplier_ids": ["SUP-A"],
                    "active_batches": [{"batch_id": "LOT-1"}],
                }
            ],
        }
    ).encode("utf-8")
    records = parse_product_catalog_json(valid, document=_doc(valid), case_id="case-cat")
    assert len(records) == 1
    assert records[0].record_type == "product_catalog_entry"

    # Tampered bytes fail SHA-256 verification
    with pytest.raises(DataValidationError, match="SHA-256"):
        parse_product_catalog_json(
            valid.replace(b"LOT-1", b"LOT-2"), document=_doc(valid), case_id="case-cat"
        )

    # Missing synthetic_data_only=true rejected
    non_synth = json.dumps(
        {"synthetic_data_only": False, "products": [{"product_id": "P1"}]}
    ).encode()
    with pytest.raises(DataValidationError, match="synthetic_data_only"):
        parse_product_catalog_json(non_synth, document=_doc(non_synth), case_id="case-cat")

    # Duplicate product_id rejected
    dup = json.dumps(
        {
            "synthetic_data_only": True,
            "products": [
                {
                    "product_id": "P1",
                    "product_name": "A",
                    "manufacturer_id": "M",
                    "manufacturer_name": "F",
                },
                {
                    "product_id": "P1",
                    "product_name": "B",
                    "manufacturer_id": "M",
                    "manufacturer_name": "F",
                },
            ],
        }
    ).encode()
    with pytest.raises(DataValidationError, match="Duplicate catalog product_id"):
        parse_product_catalog_json(dup, document=_doc(dup), case_id="case-cat")


def test_multi_rule_reference_matching_covers_all_required_dispositions(tmp_path: Path) -> None:
    storage = initialize_database(StorageConfig(db_path=tmp_path / "ref-unit.db"))
    svc = RecallReferenceMatchingService(storage)
    case = svc.load_synthetic_reference_scenario()
    assessment = svc.assess_case(case_id=case.case_id)

    by_lot = {
        (f.recall_number, f.lot_or_batch_id): f for f in assessment.findings
    }

    # 1. Exact corroborated match -> CONFIRMED_DATA_MATCH (never clinical safety claim)
    exact = by_lot[("SYNTH-REC-2026-001", "LOT-AMOX-2026A")]
    assert exact.classification == "CONFIRMED_DATA_MATCH"
    assert exact.confidence == "HIGH_CORROBORATED_DATA"
    assert exact.eligible_for_containment_plan is True
    assert exact.confirmed_quantity_by_unit == {"boxes": "99"}
    assert {s.facility_id: s.quantity_text for s in exact.affected_facilities} == {
        "WH-CENTRAL": "60",
        "PHARM-NORTH-01": "24",
        "PHARM-SOUTH-02": "15",
    }
    assert "not a clinical safety conclusion" in exact.safety_notice
    assert len(exact.supporting_evidence_refs) >= 5

    # 2. Absent recalled lot -> NO_MATCH
    absent = by_lot[("SYNTH-REC-2026-001", "LOT-AMOX-2026B")]
    assert absent.classification == "NO_MATCH"
    assert absent.eligible_for_containment_plan is False

    # 3. Partial case/prefix near-match -> POTENTIAL_MATCH, excluded from auto-hold
    partial = by_lot[("SYNTH-REC-2026-002", "lot-met-850x")]
    assert partial.classification == "POTENTIAL_MATCH"
    assert partial.confidence == "MEDIUM_NORMALIZED_LOT_AND_FIRM"
    assert partial.matched_local_batch_ids == ["LOT-MET-850X", "LOT-MET-850X-SUB"]
    assert partial.eligible_for_containment_plan is False

    # 4. Ambiguous lot shared by two distinct recall products -> NEEDS_HUMAN_REVIEW
    amb_a = by_lot[("SYNTH-REC-2026-003A", "LOT-SHARED-77")]
    amb_b = by_lot[("SYNTH-REC-2026-003B", "LOT-SHARED-77")]
    assert amb_a.classification == "NEEDS_HUMAN_REVIEW"
    assert amb_b.classification == "NEEDS_HUMAN_REVIEW"
    assert amb_a.confidence == "AMBIGUOUS_MULTI_NOTICE"
    assert amb_a.eligible_for_containment_plan is False
    assert amb_b.eligible_for_containment_plan is False

    # 5. Missing lot identifier -> INSUFFICIENT_EVIDENCE
    missing = by_lot[("SYNTH-REC-2026-004", None)]
    assert missing.classification == "INSUFFICIENT_EVIDENCE"
    assert missing.confidence == "INSUFFICIENT_IDENTIFIERS"
    assert "LOT-OMEP-UNLISTED-12" in missing.matched_local_batch_ids
    assert missing.eligible_for_containment_plan is False

    # 6. Conflicting trace & inventory -> NEEDS_HUMAN_REVIEW
    conflict = by_lot[("SYNTH-REC-2026-005", "LOT-CONFLICT-900")]
    assert conflict.classification == "NEEDS_HUMAN_REVIEW"
    assert conflict.confidence == "CONFLICTING_RECORDS"
    assert conflict.unknown_quantity_present is True
    assert conflict.eligible_for_containment_plan is False

    # 7. Terminated / expired historical recall -> EXPIRED_OR_IRRELEVANT_REFERENCE
    expired = by_lot[("SYNTH-REC-2023-099", "LOT-HIST-2023")]
    assert expired.classification == "EXPIRED_OR_IRRELEVANT_REFERENCE"
    assert expired.confidence == "EXPIRED_OR_TERMINATED"
    assert expired.eligible_for_containment_plan is False

    # 8. Unrelated local stock -> NO_MATCH
    unrelated = by_lot[(None, "LOT-SAFE-UNRELATED-555")]
    assert unrelated.classification == "NO_MATCH"
    assert unrelated.subject_type == "LOCAL_BATCH"
    assert unrelated.eligible_for_containment_plan is False

    # Tampered digest rejected
    with pytest.raises(DataValidationError, match="SHA-256 mismatch"):
        RecallReferenceAssessment.model_validate(
            {**assessment.model_dump(mode="json"), "assessment_sha256": "0" * 64}
        )
