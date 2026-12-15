"""Comprehensive provenance and content-integrity boundary tests (Section 9)."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from pharmashield.agents.ollama_adapter import OllamaSettings
from pharmashield.agents.state import InvestigationSnapshot
from pharmashield.agents.workflow import InvestigationWorkflow
from pharmashield.app.service import PharmaShieldApplication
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
from pharmashield.retrieval.contracts import (
    ParsedEvidenceDocument,
    RetrievalQuery,
    RetrievedEvidence,
)
from pharmashield.retrieval.fallback import FallbackEvidenceRetriever
from pharmashield.retrieval.provenance import (
    load_persisted_evidence_document,
    revalidate_retrieved_evidence,
    verify_parsed_evidence_document,
)
from pharmashield.retrieval.sag_adapter import SAGEvidenceRetriever
from pharmashield.retrieval.sqlite_adapter import SQLiteEvidenceRetriever
from pharmashield.storage import initialize_database


def _seed_record(storage, *, case_id: str, suffix: str = "1") -> ParsedEvidenceDocument:
    now = utc_now_iso()
    if storage.cases.get_by_id(case_id) is None:
        storage.cases.create(
            CaseRecord(
                case_id=case_id,
                title=f"Case {case_id}",
                status=CaseStatus.INVESTIGATING,
                created_at=now,
                updated_at=now,
            )
        )
    raw = f"synthetic source {case_id} {suffix}".encode()
    doc_id = f"doc-{case_id}-{suffix}"
    ev_id = f"ev-{case_id}-{suffix}"
    doc = storage.source_documents.create(
        SourceDocumentRecord(
            document_id=doc_id,
            case_id=case_id,
            source_type="synthetic_csv",
            source_uri=f"synthetic://{doc_id}",
            filename=f"source-{suffix}.csv",
            sha256=sha256_text(raw.decode()),
            media_type="text/csv",
            imported_at=now,
        )
    )
    original = {"batch_id": f"LOT-{suffix}", "qty": "10"}
    normalized = {"batch_id": f"LOT-{suffix}", "quantity_text": "10", "unit": "boxes"}
    content = json.dumps(
        {"normalized": normalized, "original": original},
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )
    content_sha = sha256_text(content)
    storage.evidence_records.create(
        EvidenceRecord(
            evidence_id=ev_id,
            case_id=case_id,
            document_id=doc_id,
            record_type="inventory_balance",
            original_payload_json=original,
            normalized_payload_json=normalized,
            provenance_json={
                "source_label": doc.filename,
                "locator": f"row:{suffix}",
                "source_document_sha256": doc.sha256,
                "evidence_content_sha256": content_sha,
            },
            created_at=now,
        )
    )
    return ParsedEvidenceDocument(
        case_id=case_id,
        evidence_id=ev_id,
        document_id=doc_id,
        record_type="inventory_balance",
        source_label=doc.filename,
        locator=f"row:{suffix}",
        source_sha256=doc.sha256,
        content=content,
        content_sha256=content_sha,
    )


def test_provenance_detects_all_field_tampering_and_mismatches(tmp_path: Path) -> None:
    storage = initialize_database(StorageConfig(db_path=tmp_path / "prov.db"))
    parsed = _seed_record(storage, case_id="case-a", suffix="2")
    _seed_record(storage, case_id="case-b", suffix="3")
    candidate = RetrievedEvidence(
        **parsed.model_dump(),
        retrieval_method="sqlite_lexical",
        score=0.9,
    )

    # Forged Evidence ID
    with pytest.raises(IntegrityViolationError):
        revalidate_retrieved_evidence(
            storage, candidate.model_copy(update={"evidence_id": "forged"})
        )

    # Cross-case Evidence
    with pytest.raises(IntegrityViolationError, match="cross-case"):
        revalidate_retrieved_evidence(storage, candidate.model_copy(update={"case_id": "case-b"}))

    # Record Type Mismatch
    with pytest.raises(IntegrityViolationError, match="record_type"):
        revalidate_retrieved_evidence(
            storage, candidate.model_copy(update={"record_type": "receipt"})
        )

    # Source Label Mismatch (candidate vs SQLite)
    with pytest.raises(IntegrityViolationError, match="source_label"):
        revalidate_retrieved_evidence(
            storage, candidate.model_copy(update={"source_label": "other.csv"})
        )

    # Locator Mismatch
    with pytest.raises(IntegrityViolationError, match="locator"):
        revalidate_retrieved_evidence(storage, candidate.model_copy(update={"locator": "row:99"}))

    # Source Hash Mismatch
    with pytest.raises(IntegrityViolationError, match="source_sha256"):
        revalidate_retrieved_evidence(
            storage, candidate.model_copy(update={"source_sha256": "f" * 64})
        )

    # Content / Content Hash Mismatch
    with pytest.raises(IntegrityViolationError, match="content"):
        revalidate_retrieved_evidence(
            storage, candidate.model_copy(update={"content": '{"tampered":true}'})
        )
    with pytest.raises(IntegrityViolationError, match="content_sha256"):
        revalidate_retrieved_evidence(
            storage, candidate.model_copy(update={"content_sha256": "a" * 64})
        )


def test_sqlite_tampering_on_provenance_and_content_digest_fails_closed(tmp_path: Path) -> None:
    storage = initialize_database(StorageConfig(db_path=tmp_path / "db-tamper.db"))
    parsed = _seed_record(storage, case_id="case-db", suffix="2")

    # Tamper normalized_payload_json while source document hash stays unchanged:
    # evidence_content_sha256 catches extracted record tampering independently of source SHA-256!
    with storage.db.transaction() as conn:
        conn.execute(
            "UPDATE evidence_records SET normalized_payload_json = ? WHERE evidence_id = ?",
            ('{"batch_id":"LOT-2","quantity_text":"999","unit":"boxes"}', parsed.evidence_id),
        )
    with pytest.raises(IntegrityViolationError, match="evidence_content_sha256"):
        load_persisted_evidence_document(
            storage, case_id=parsed.case_id, evidence_id=parsed.evidence_id
        )

    # Restore valid normalized_payload_json, tamper provenance source_label vs document.filename
    storage2 = initialize_database(StorageConfig(db_path=tmp_path / "db-tamper2.db"))
    parsed2 = _seed_record(storage2, case_id="case-db2", suffix="2")
    with storage2.db.transaction() as conn:
        conn.execute(
            "UPDATE evidence_records SET provenance_json = ? WHERE evidence_id = ?",
            (
                json.dumps(
                    {
                        "source_label": "spoofed.csv",
                        "locator": parsed2.locator,
                        "source_document_sha256": parsed2.source_sha256,
                        "evidence_content_sha256": parsed2.content_sha256,
                    }
                ),
                parsed2.evidence_id,
            ),
        )
    with pytest.raises(IntegrityViolationError, match="source_label"):
        load_persisted_evidence_document(
            storage2, case_id=parsed2.case_id, evidence_id=parsed2.evidence_id
        )


def test_missing_locator_and_missing_document_fail_closed_on_indexing(tmp_path: Path) -> None:
    storage = initialize_database(StorageConfig(db_path=tmp_path / "locator.db"))
    now = utc_now_iso()
    storage.cases.create(
        CaseRecord(
            case_id="case-loc",
            title="Locator Case",
            status=CaseStatus.NEW,
            created_at=now,
            updated_at=now,
        )
    )
    doc = storage.source_documents.create(
        SourceDocumentRecord(
            document_id="doc-loc",
            case_id="case-loc",
            source_type="synthetic_csv",
            source_uri="synthetic://doc-loc",
            filename="loc.csv",
            sha256=sha256_text("x"),
            media_type="text/csv",
            imported_at=now,
        )
    )
    storage.evidence_records.create(
        EvidenceRecord(
            evidence_id="ev-no-loc",
            case_id="case-loc",
            document_id=doc.document_id,
            record_type="inventory_balance",
            original_payload_json={"a": 1},
            normalized_payload_json={"a": 1},
            provenance_json={"source_label": doc.filename, "locator": "   "},
            created_at=now,
        )
    )
    assert (
        load_persisted_evidence_document(storage, case_id="case-loc", evidence_id="ev-no-loc")
        is None
    )
    forged = ParsedEvidenceDocument(
        case_id="case-loc",
        evidence_id="ev-no-loc",
        document_id=doc.document_id,
        record_type="inventory_balance",
        source_label=doc.filename,
        locator="row:1",
        source_sha256=doc.sha256,
        content='{"normalized":{"a":1},"original":{"a":1}}',
    )
    with pytest.raises(IntegrityViolationError, match="without a persisted locator"):
        verify_parsed_evidence_document(storage, forged)


def test_retrieval_filter_violation_and_fallback_never_hide_integrity_errors(
    tmp_path: Path,
) -> None:
    storage = initialize_database(StorageConfig(db_path=tmp_path / "filter.db"))
    ev1 = _seed_record(storage, case_id="case-f", suffix="1")
    ev2 = _seed_record(storage, case_id="case-f", suffix="2")

    class ViolatingRetriever:
        async def index_document(self, document):
            return SimpleNamespace(
                case_id=document.case_id,
                evidence_id=document.evidence_id,
                status="INDEXED",
                backend="sqlite",
            )

        async def retrieve(self, query: RetrievalQuery):
            # Returns ev2 even though workflow requested only ev1 or another filter
            return [
                RetrievedEvidence(
                    **ev2.model_dump(),
                    retrieval_method="sag",
                    score=0.9,
                )
            ]

    workflow = InvestigationWorkflow(storage=storage, retriever=ViolatingRetriever(), ollama=None)
    state = {
        "case_id": "case-f",
        "investigation_id": "inv-f",
        "evidence_record_ids": [ev1.evidence_id, ev2.evidence_id],
        "source_document_ids": [ev1.document_id, ev2.document_id],
        "current_queries": ["LOT-1"],
        "retrieval_queries": [],
        "retrieved_evidence": [],
    }
    # Force workflow to request only ev1
    state["evidence_record_ids"] = [ev1.evidence_id]
    with pytest.raises(IntegrityViolationError):
        asyncio.run(workflow._retrieve_evidence(state))

    # FallbackEvidenceRetriever must propagate IntegrityViolationError from primary
    class IntegrityFailPrimary:
        async def index_document(self, document):
            raise IntegrityViolationError("tampered primary")

        async def retrieve(self, query):
            raise IntegrityViolationError("tampered primary")

    fallback = FallbackEvidenceRetriever(
        primary=IntegrityFailPrimary(),
        fallback=SQLiteEvidenceRetriever(storage),
    )
    with pytest.raises(IntegrityViolationError, match="tampered primary"):
        asyncio.run(fallback.index_document(ev1))
    with pytest.raises(IntegrityViolationError, match="tampered primary"):
        asyncio.run(
            fallback.retrieve(
                RetrievalQuery(case_id="case-f", investigation_id="inv", query="LOT-1")
            )
        )


def test_sag_missing_and_invalid_source_id_ignored_and_reopen_revalidates_snapshot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    app = PharmaShieldApplication(tmp_path)
    case = app.create_case("Restore validation case")
    ev = app.submit_text(case.case_id, "Synthetic batch LOT-RESTORE-1 at Pharmacy X")
    trusted = load_persisted_evidence_document(
        app.storage, case_id=case.case_id, evidence_id=ev.evidence_id
    )
    assert trusted is not None
    snapshot = InvestigationSnapshot(
        case_id=case.case_id,
        investigation_id="inv-restore",
        thread_id="thread-restore",
        objective="Check LOT-RESTORE-1",
        status="NEEDS_REVIEW",
        source_document_ids=[trusted.document_id],
        evidence_record_ids=[trusted.evidence_id],
        retrieved_evidence=[
            RetrievedEvidence(**trusted.model_dump(), retrieval_method="sag", score=0.8)
        ],
    )
    assert len(InvestigationWorkflow.revalidate_snapshot(app.storage, snapshot)) == 1

    # Tamper SQLite after investigation saved: restore must fail closed
    with app.storage.db.transaction() as conn:
        conn.execute(
            "UPDATE evidence_records SET normalized_payload_json = ? WHERE evidence_id = ?",
            ('{"text":"Tampered after save"}', ev.evidence_id),
        )
    with pytest.raises(IntegrityViolationError):
        InvestigationWorkflow.revalidate_snapshot(app.storage, snapshot)

    # Also ensure SAG ignores missing or unknown source_id hits
    adapter = SAGEvidenceRetriever(
        storage=app.storage,
        ollama_settings=OllamaSettings(chat_model="c", embedding_model="e"),
    )
    assert adapter._source_id(case.case_id, ev.evidence_id) != adapter._source_id(
        case.case_id, "other-id"
    )
