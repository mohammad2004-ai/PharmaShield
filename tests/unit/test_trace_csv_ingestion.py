"""Tests for strict source-hash-verified relationship CSV ingestion."""

from __future__ import annotations

import hashlib

import pytest

from pharmashield.domain.models import SourceDocumentRecord
from pharmashield.domain.trace import build_trace_graph
from pharmashield.domain.utils import utc_now_iso
from pharmashield.exceptions import DataValidationError
from pharmashield.ingestion.trace_csv import parse_relationship_csv

HEADER = (
    "relationship_id,relationship_type,batch_id,from_node_type,from_node_id,"
    "to_node_type,to_node_id,status,quantity_text,unit\n"
)
VALID_ROWS = (
    "rel-receipt,RECEIPT,LOT-CSV-01,SUPPLIER,SUP-CSV,FACILITY,WH-CSV,"
    "CONFIRMED,20,boxes\n"
    "rel-transfer,TRANSFER,LOT-CSV-01,FACILITY,WH-CSV,FACILITY,PH-CSV,"
    "CONFIRMED,12,boxes\n"
)


def _document(content: bytes, *, case_id: str = "case-csv") -> SourceDocumentRecord:
    return SourceDocumentRecord(
        document_id="doc-csv",
        case_id=case_id,
        source_type="synthetic_csv",
        source_uri="data/scenarios/relationships.csv",
        filename="relationships.csv",
        sha256=hashlib.sha256(content).hexdigest(),
        media_type="text/csv",
        imported_at=utc_now_iso(),
    )


def test_valid_csv_becomes_source_backed_explicit_relationships() -> None:
    content = (HEADER + VALID_ROWS).encode("utf-8")
    document = _document(content)
    records = parse_relationship_csv(
        content,
        document=document,
        case_id=document.case_id,
    )
    graph = build_trace_graph(
        records,
        [document],
        case_id=document.case_id,
    )

    assert len(records) == 2
    assert [item.record_type for item in records] == ["receipt", "transfer"]
    assert "row:2" in records[0].provenance_json
    assert graph.edges[0].evidence_refs[0].content_sha256 == document.sha256


def test_parser_rejects_modified_bytes_before_creating_records() -> None:
    content = (HEADER + VALID_ROWS).encode("utf-8")
    document = _document(content)
    changed = content.replace(b"LOT-CSV-01", b"LOT-TAMPERED")

    with pytest.raises(DataValidationError, match="SHA-256"):
        parse_relationship_csv(changed, document=document, case_id=document.case_id)


def test_parser_rejects_cross_case_document() -> None:
    content = (HEADER + VALID_ROWS).encode("utf-8")
    document = _document(content, case_id="other-case")
    with pytest.raises(DataValidationError, match="case_id"):
        parse_relationship_csv(content, document=document, case_id="case-csv")


@pytest.mark.parametrize(
    ("csv_text", "message"),
    [
        ("", "empty or has no header"),
        ("relationship_id,relationship_id\nx,y\n", "duplicate column headers"),
        (
            "relationship_id,relationship_type,batch_id\nx,TRANSFER,B1\n",
            "header mismatch",
        ),
        (
            HEADER.replace(",unit\n", "\n")
            + "rel-x,TRANSFER,B1,FACILITY,W,FACILITY,P,CONFIRMED,3\n",
            "quantity_text and unit",
        ),
        (
            HEADER + "rel-x,GUESS,B1,FACILITY,W,FACILITY,P,CONFIRMED,3,boxes\n",
            "unsupported relationship_type",
        ),
    ],
)
def test_parser_rejects_invalid_csv_contracts(csv_text: str, message: str) -> None:
    content = csv_text.encode("utf-8")
    document = _document(content)
    with pytest.raises(DataValidationError, match=message):
        parse_relationship_csv(content, document=document, case_id=document.case_id)


def test_parser_rejects_invalid_endpoint_direction_and_partial_quantity() -> None:
    invalid_direction = (
        HEADER
        + "rel-x,RECEIPT,B1,FACILITY,W,FACILITY,P,CONFIRMED,3,boxes\n"
    )
    content = invalid_direction.encode("utf-8")
    document = _document(content)
    with pytest.raises(DataValidationError, match="invalid relationship"):
        parse_relationship_csv(content, document=document, case_id=document.case_id)

    partial_quantity = (
        "relationship_id,relationship_type,batch_id,from_node_type,from_node_id,"
        "to_node_type,to_node_id,status,quantity_text,unit\n"
        "rel-x,TRANSFER,B1,FACILITY,W,FACILITY,P,CONFIRMED,3,\n"
    ).encode("utf-8")
    partial_document = _document(partial_quantity)
    with pytest.raises(DataValidationError, match="Quantity and unit are inseparable"):
        parse_relationship_csv(
            partial_quantity,
            document=partial_document,
            case_id=partial_document.case_id,
        )


def test_parser_enforces_byte_limit_and_rejects_non_utf8() -> None:
    content = (HEADER + VALID_ROWS).encode("utf-8")
    document = _document(content)
    with pytest.raises(DataValidationError, match="byte limit"):
        parse_relationship_csv(
            content,
            document=document,
            case_id=document.case_id,
            max_bytes=10,
        )

    invalid = b"\xff\xfe\xfa"
    invalid_document = _document(invalid)
    with pytest.raises(DataValidationError, match="UTF-8"):
        parse_relationship_csv(
            invalid,
            document=invalid_document,
            case_id=invalid_document.case_id,
        )
