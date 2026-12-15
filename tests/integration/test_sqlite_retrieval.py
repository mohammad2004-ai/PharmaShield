"""Integration tests for case-scoped, read-only SQLite evidence retrieval."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from pharmashield.config import StorageConfig
from pharmashield.domain import (
    CaseRecord,
    CaseStatus,
    EvidenceRecord,
    SourceDocumentRecord,
    sha256_text,
    utc_now_iso,
)
from pharmashield.exceptions import IntegrityViolationError
from pharmashield.retrieval.contracts import ParsedEvidenceDocument, RetrievalQuery
from pharmashield.retrieval.sqlite_adapter import SQLiteEvidenceRetriever
from pharmashield.storage import initialize_database


def _add_evidence(
    storage,
    *,
    case_id: str,
    evidence_id: str,
    locator: str,
) -> ParsedEvidenceDocument:
    now = utc_now_iso()
    if storage.cases.get_by_id(case_id) is None:
        storage.cases.create(
            CaseRecord(
                case_id=case_id,
                title=f"Synthetic {case_id}",
                status=CaseStatus.INVESTIGATING,
                created_at=now,
                updated_at=now,
            )
        )
    source_content = f"{case_id}:{evidence_id}:LOT-RETRIEVE-01"
    document_id = f"doc-{evidence_id}"
    document = storage.source_documents.create(
        SourceDocumentRecord(
            document_id=document_id,
            case_id=case_id,
            source_type="synthetic_record",
            source_uri=f"fixture://{document_id}",
            filename=f"{document_id}.json",
            sha256=sha256_text(source_content),
            media_type="application/json",
            imported_at=now,
        )
    )
    original_payload = {"batch_id": "LOT-RETRIEVE-01"}
    normalized_payload = {
        "batch_id": "LOT-RETRIEVE-01",
        "supplier": "Supplier Alpha",
        "record_note": "synthetic inbound receipt",
    }
    evidence = storage.evidence_records.create(
        EvidenceRecord(
            evidence_id=evidence_id,
            case_id=case_id,
            document_id=document_id,
            record_type="supplier_record",
            original_payload_json=original_payload,
            normalized_payload_json=normalized_payload,
            provenance_json={
                "source_label": document.filename,
                "locator": locator,
            },
            created_at=now,
        )
    )
    return ParsedEvidenceDocument(
        case_id=case_id,
        evidence_id=evidence.evidence_id,
        document_id=document.document_id,
        record_type=evidence.record_type,
        source_label=document.filename,
        locator=locator,
        source_sha256=document.sha256,
        content=json.dumps(
            {"normalized": normalized_payload, "original": original_payload},
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        ),
    )


def test_sqlite_fallback_returns_same_case_source_backed_evidence(tmp_path: Path) -> None:
    storage = initialize_database(StorageConfig(db_path=tmp_path / "retrieval.db"))
    first = _add_evidence(
        storage,
        case_id="case-retrieval-a",
        evidence_id="ev-retrieval-a",
        locator="Receipts!row:2",
    )
    _add_evidence(
        storage,
        case_id="case-retrieval-b",
        evidence_id="ev-retrieval-b",
        locator="Receipts!row:9",
    )
    adapter = SQLiteEvidenceRetriever(storage)

    result = asyncio.run(
        adapter.retrieve(
            RetrievalQuery(
                case_id=first.case_id,
                investigation_id="investigation-a",
                query="LOT-RETRIEVE-01 Supplier Alpha",
            )
        )
    )

    assert [item.evidence_id for item in result] == ["ev-retrieval-a"]
    assert result[0].case_id == first.case_id
    assert result[0].locator == "Receipts!row:2"
    assert result[0].source_sha256 == first.source_sha256
    assert result[0].retrieval_method == "sqlite_lexical"


def test_sqlite_index_operation_only_validates_existing_evidence(tmp_path: Path) -> None:
    storage = initialize_database(StorageConfig(db_path=tmp_path / "index-check.db"))
    parsed = _add_evidence(
        storage,
        case_id="case-index-check",
        evidence_id="ev-index-check",
        locator="Sheet1!row:4",
    )
    adapter = SQLiteEvidenceRetriever(storage)

    result = asyncio.run(adapter.index_document(parsed))

    assert result.status == "ALREADY_AVAILABLE"
    assert result.backend == "sqlite"
    assert len(storage.evidence_records.list_by_case(parsed.case_id)) == 1


def test_sqlite_index_rejects_cross_case_source_hash_binding(tmp_path: Path) -> None:
    storage = initialize_database(StorageConfig(db_path=tmp_path / "cross-case.db"))
    parsed = _add_evidence(
        storage,
        case_id="case-source-a",
        evidence_id="ev-source-a",
        locator="Sheet1!row:4",
    )
    now = utc_now_iso()
    storage.cases.create(
        CaseRecord(
            case_id="case-source-b",
            title="Second synthetic case",
            status=CaseStatus.INVESTIGATING,
            created_at=now,
            updated_at=now,
        )
    )
    adapter = SQLiteEvidenceRetriever(storage)
    forged = parsed.model_copy(update={"case_id": "case-source-b"})

    with pytest.raises(IntegrityViolationError, match="cross-case"):
        asyncio.run(adapter.index_document(forged))


def test_sqlite_index_rejects_caller_modified_content(tmp_path: Path) -> None:
    storage = initialize_database(StorageConfig(db_path=tmp_path / "tampered-content.db"))
    parsed = _add_evidence(
        storage,
        case_id="case-tampered-content",
        evidence_id="ev-tampered-content",
        locator="Sheet1!row:4",
    )
    forged = parsed.model_copy(update={"content": "attacker-controlled text"})

    with pytest.raises(IntegrityViolationError, match="content verification"):
        asyncio.run(SQLiteEvidenceRetriever(storage).index_document(forged))


def test_sqlite_retrieval_rebuilds_content_from_persisted_payloads(tmp_path: Path) -> None:
    storage = initialize_database(StorageConfig(db_path=tmp_path / "trusted-content.db"))
    parsed = _add_evidence(
        storage,
        case_id="case-trusted-content",
        evidence_id="ev-trusted-content",
        locator="Sheet1!row:4",
    )

    results = asyncio.run(
        SQLiteEvidenceRetriever(storage).retrieve(
            RetrievalQuery(
                case_id=parsed.case_id,
                investigation_id="investigation-trusted-content",
                query="LOT-RETRIEVE-01 Supplier Alpha synthetic inbound receipt",
            )
        )
    )

    assert len(results) == 1
    assert results[0].content == parsed.content
    assert results[0].source_sha256 == parsed.source_sha256
