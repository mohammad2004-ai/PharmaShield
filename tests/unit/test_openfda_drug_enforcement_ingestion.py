"""Tests for strict openFDA drug-enforcement ingestion and potential lot extraction."""

from __future__ import annotations

import hashlib
import json

import pytest

from pharmashield.domain.enums import EvidenceStatus
from pharmashield.domain.models import SourceDocumentRecord
from pharmashield.domain.recall import OPENFDA_DRUG_ENFORCEMENT_SOURCE_TYPE
from pharmashield.domain.utils import utc_now_iso
from pharmashield.exceptions import DataValidationError
from pharmashield.ingestion.openfda_drug_enforcement import (
    parse_openfda_drug_enforcement_response,
)


def _response(
    *,
    product: dict[str, object] | None = None,
    products: list[dict[str, object]] | None = None,
    last_updated: str = "2026-11-25",
) -> bytes:
    sample: dict[str, object] = {
        "status": "Terminated",
        "city": "Peoria",
        "state": "IL",
        "country": "United States",
        "classification": "Class II",
        "product_type": "Drugs",
        "event_id": "72241",
        "recalling_firm": "Kalman Health & Wellness, Inc.",
        "voluntary_mandated": "Voluntary: Firm initiated",
        "distribution_pattern": "Nationwide",
        "recall_number": "D-321-2016",
        "product_description": "Progesterone injection, 2 mL vials, Rx only.",
        "product_quantity": "1 vial",
        "reason_for_recall": "Lack of Assurance of Sterility.",
        "recall_initiation_date": "20150903",
        "center_classification_date": "20151117",
        "termination_date": "20171229",
        "report_date": "20151125",
        "code_info": "Lot #: 072915, Exp 10/29/2015",
    }
    if product is not None:
        sample.update(product)
    results = products if products is not None else [sample]
    return json.dumps(
        {
            "meta": {
                "last_updated": last_updated,
                "results": {"skip": 0, "limit": len(results), "total": len(results)},
            },
            "results": results,
        },
        separators=(",", ":"),
    ).encode()


def _document(
    content: bytes,
    *,
    case_id: str = "case-recall",
    source_type: str = OPENFDA_DRUG_ENFORCEMENT_SOURCE_TYPE,
    media_type: str = "application/json",
) -> SourceDocumentRecord:
    return SourceDocumentRecord(
        document_id="doc-openfda",
        case_id=case_id,
        source_type=source_type,
        source_uri="https://api.fda.gov/drug/enforcement.json?limit=1",
        filename="openfda-drug-enforcement.json",
        sha256=hashlib.sha256(content).hexdigest(),
        media_type=media_type,
        imported_at=utc_now_iso(),
    )


def test_parse_openfda_enforcement_response_preserves_fda_fields_and_provenance() -> None:
    content = _response()
    document = _document(content)

    parsed = parse_openfda_drug_enforcement_response(
        content,
        document=document,
        case_id=document.case_id,
    )

    assert len(parsed.evidence_records) == 1
    assert len(parsed.assessment.products) == 1
    product = parsed.assessment.products[0]
    record = parsed.evidence_records[0]

    assert product.event_id == "72241"
    assert product.recall_number == "D-321-2016"
    assert product.classification == "Class II"
    assert product.reported_status == "Terminated"
    assert product.recall_initiation_date == "2015-09-03"
    assert product.center_classification_date == "2015-11-17"
    assert product.report_date == "2015-11-25"
    assert product.termination_date == "2017-12-29"
    assert product.product_quantity_text == "1 vial"
    assert product.source_ref.document_id == document.document_id
    assert product.source_ref.content_sha256 == document.sha256
    assert product.source_ref.locator == "results[0]"
    assert record.record_type == "recall_product"
    assert record.document_id == document.document_id
    assert record.original_payload_json
    assert json.loads(record.provenance_json)["api_last_updated"] == "2026-11-25"
    assert parsed.assessment.api_last_updated_by_document[document.document_id] == "2026-11-25"


def test_lot_candidates_are_literal_potential_values_with_code_info_citations() -> None:
    content = _response(
        product={
            "code_info": (
                "Lot #: 072915, Exp 10/29/2015; Batch No: BX-100; "
                "Lots: 001-005; Lot #: 072915"
            )
        }
    )
    document = _document(content)

    parsed = parse_openfda_drug_enforcement_response(
        content,
        document=document,
        case_id=document.case_id,
    )
    candidates = parsed.assessment.products[0].candidate_lots

    assert [item.lot_value for item in candidates] == ["072915", "BX-100", "001-005"]
    assert all(item.status == EvidenceStatus.POTENTIAL for item in candidates)
    assert all(item.source_field == "code_info" for item in candidates)
    assert all(
        item.evidence_ref.evidence_id == parsed.evidence_records[0].evidence_id
        for item in candidates
    )
    assert all(item.evidence_ref.content_sha256 == document.sha256 for item in candidates)
    assert candidates[0].source_excerpt == "Lot #: 072915"
    assert candidates[2].lot_value == "001-005"


def test_code_info_without_explicit_lot_label_creates_no_targets() -> None:
    content = _response(
        product={
            "code_info": (
                "Lot numbers not specified; Expiration 10/29/2015; "
                "product code 1234-AB"
            )
        },
    )
    document = _document(content)

    parsed = parse_openfda_drug_enforcement_response(
        content,
        document=document,
        case_id=document.case_id,
    )

    assert parsed.assessment.target_count == 0


def test_missing_recall_number_and_unknown_classification_are_preserved() -> None:
    content = _response(
        product={
            "recall_number": None,
            "classification": "Not Yet Classified",
        }
    )
    document = _document(content)

    parsed = parse_openfda_drug_enforcement_response(
        content,
        document=document,
        case_id=document.case_id,
    )

    product = parsed.assessment.products[0]
    assert product.recall_number is None
    assert product.classification == "Not Yet Classified"
    assert product.event_id == "72241"


def test_reported_status_is_displayed_with_staleness_warning() -> None:
    content = _response(product={"status": "Terminated"})
    document = _document(content)

    assessment = parse_openfda_drug_enforcement_response(
        content,
        document=document,
        case_id=document.case_id,
    ).assessment

    assert "may not reflect the current recall lifecycle" in assessment.status_notice
    assert "public alerts" in assessment.status_notice
    assert assessment.products[0].reported_status == "Terminated"


@pytest.mark.parametrize(
    ("content_builder", "expected"),
    [
        (lambda: b"not-json", "malformed JSON"),
        (lambda: json.dumps({"results": []}).encode(), "non-empty results"),
        (lambda: json.dumps({"results": {}}).encode(), "non-empty results"),
        (lambda: json.dumps({"results": ["not-an-object"]}).encode(), "must be a JSON object"),
        (
            lambda: json.dumps({"results": [{"product_description": "Product"}]}).encode(),
            "event_id",
        ),
        (
            lambda: json.dumps({"results": [{"event_id": "1"}]}).encode(),
            "product_description",
        ),
    ],
)
def test_parser_rejects_malformed_or_incomplete_response(
    content_builder,
    expected: str,
) -> None:
    content = content_builder()
    document = _document(content)

    with pytest.raises(DataValidationError, match=expected):
        parse_openfda_drug_enforcement_response(
            content,
            document=document,
            case_id=document.case_id,
        )


def test_parser_rejects_duplicate_json_keys() -> None:
    content = (
        b'{"results":[{"event_id":"1","event_id":"2",'
        b'"product_description":"Product"}]}'
    )
    document = _document(content)

    with pytest.raises(DataValidationError, match="duplicate object key"):
        parse_openfda_drug_enforcement_response(
            content,
            document=document,
            case_id=document.case_id,
        )


def test_parser_rejects_wrong_hash_cross_case_and_wrong_source_type() -> None:
    content = _response()
    document = _document(content)

    with pytest.raises(DataValidationError, match="SHA-256"):
        parse_openfda_drug_enforcement_response(
            content + b" ",
            document=document,
            case_id=document.case_id,
        )
    with pytest.raises(DataValidationError, match="case_id"):
        parse_openfda_drug_enforcement_response(
            content,
            document=document,
            case_id="another-case",
        )

    unsupported = _document(content, source_type="generic_json")
    with pytest.raises(DataValidationError, match="source_type"):
        parse_openfda_drug_enforcement_response(
            content,
            document=unsupported,
            case_id=unsupported.case_id,
        )


def test_parser_rejects_non_json_media_type_and_invalid_dates() -> None:
    content = _response()
    document = _document(content, media_type="text/plain")

    with pytest.raises(DataValidationError, match="JSON media type"):
        parse_openfda_drug_enforcement_response(
            content,
            document=document,
            case_id=document.case_id,
        )

    invalid_date = _response(product={"recall_initiation_date": "20261350"})
    document = _document(invalid_date)
    with pytest.raises(DataValidationError, match="invalid value"):
        parse_openfda_drug_enforcement_response(
            invalid_date,
            document=document,
            case_id=document.case_id,
        )


def test_parser_enforces_byte_and_record_limits_and_rejects_non_utf8() -> None:
    content = _response()
    document = _document(content)

    with pytest.raises(DataValidationError, match="byte limit"):
        parse_openfda_drug_enforcement_response(
            content,
            document=document,
            case_id=document.case_id,
            max_bytes=len(content) - 1,
        )

    with pytest.raises(DataValidationError, match="max_records"):
        parse_openfda_drug_enforcement_response(
            content,
            document=document,
            case_id=document.case_id,
            max_records=0,
        )

    non_utf8 = b"\xff"
    document = _document(non_utf8)
    with pytest.raises(DataValidationError, match="UTF-8"):
        parse_openfda_drug_enforcement_response(
            non_utf8,
            document=document,
            case_id=document.case_id,
        )


def test_parser_rejects_wrong_optional_field_types_and_meta_dates() -> None:
    invalid_field = _response(product={"code_info": {"nested": "object"}})
    document = _document(invalid_field)
    with pytest.raises(DataValidationError, match="code_info"):
        parse_openfda_drug_enforcement_response(
            invalid_field,
            document=document,
            case_id=document.case_id,
        )

    invalid_meta = (
        b'{"meta":{"last_updated":"2026/11/25"},"results":'
        b'[{"event_id":"1","product_description":"Product"}]}'
    )
    document = _document(invalid_meta)
    with pytest.raises(DataValidationError, match="last_updated"):
        parse_openfda_drug_enforcement_response(
            invalid_meta,
            document=document,
            case_id=document.case_id,
        )



def test_a_lot_candidate_cannot_be_promoted_to_confirmed_by_model_input() -> None:
    from pharmashield.domain.recall import RecallLotCandidate

    content = _response()
    document = _document(content)
    parsed = parse_openfda_drug_enforcement_response(
        content,
        document=document,
        case_id=document.case_id,
    )
    reference = parsed.assessment.products[0].source_ref

    with pytest.raises(DataValidationError, match="must remain POTENTIAL"):
        RecallLotCandidate(
            candidate_id="candidate-forged",
            lot_value="072915",
            source_excerpt="Lot #: 072915",
            status=EvidenceStatus.CONFIRMED,
            evidence_ref=reference,
        )
