"""Integration tests for the read-only LangGraph investigation path."""

from __future__ import annotations

import asyncio
from pathlib import Path

from pharmashield.agents.workflow import InvestigationWorkflow
from pharmashield.config import StorageConfig
from pharmashield.domain import (
    CaseRecord,
    CaseStatus,
    EvidenceRecord,
    SourceDocumentRecord,
    sha256_text,
    utc_now_iso,
)
from pharmashield.retrieval.sqlite_adapter import SQLiteEvidenceRetriever
from pharmashield.storage import initialize_database


def test_workflow_indexes_and_retrieves_same_case_evidence_without_ollama(
    tmp_path: Path,
) -> None:
    storage = initialize_database(StorageConfig(db_path=tmp_path / "workflow.db"))
    now = utc_now_iso()
    case = storage.cases.create(
        CaseRecord(
            case_id="case-workflow",
            title="Synthetic workflow case",
            status=CaseStatus.INVESTIGATING,
            created_at=now,
            updated_at=now,
        )
    )
    source_bytes = b"synthetic source document"
    document = storage.source_documents.create(
        SourceDocumentRecord(
            document_id="doc-workflow",
            case_id=case.case_id,
            source_type="synthetic_json",
            source_uri="fixture://workflow/source.json",
            filename="workflow-source.json",
            sha256=sha256_text(source_bytes.decode("utf-8")),
            media_type="application/json",
            imported_at=now,
        )
    )
    storage.evidence_records.create(
        EvidenceRecord(
            evidence_id="ev-workflow",
            case_id=case.case_id,
            document_id=document.document_id,
            record_type="supplier_record",
            original_payload_json={"batch_id": "BATCH-WORKFLOW-001"},
            normalized_payload_json={
                "batch_id": "BATCH-WORKFLOW-001",
                "supplier_name": "Synthetic Supplier",
                "note": "inbound receipt record",
            },
            provenance_json={
                "source_label": document.filename,
                "locator": "Records!row:3",
            },
            created_at=now,
        )
    )

    workflow = InvestigationWorkflow(
        storage=storage,
        retriever=SQLiteEvidenceRetriever(storage),
        ollama=None,
    )
    snapshot = asyncio.run(
        workflow.run(
            case_id=case.case_id,
            objective="Find evidence for BATCH-WORKFLOW-001",
            investigation_id="investigation-workflow",
            thread_id="thread-workflow",
        )
    )

    assert snapshot.status == "NEEDS_REVIEW"
    assert snapshot.retrieval_queries == ["Find evidence for BATCH-WORKFLOW-001"]
    assert [item.evidence_id for item in snapshot.retrieved_evidence] == ["ev-workflow"]
    assert snapshot.retrieved_evidence[0].locator == "Records!row:3"
    assert any("Ollama is not configured" in error for error in snapshot.errors)

    persisted = storage.investigations.get_by_id("investigation-workflow")
    assert persisted is not None
    assert persisted.status == "NEEDS_REVIEW"
    assert persisted.state_version == 1


def test_workflow_rejects_unknown_case_before_creating_investigation(
    tmp_path: Path,
) -> None:
    storage = initialize_database(StorageConfig(db_path=tmp_path / "missing-case.db"))
    workflow = InvestigationWorkflow(
        storage=storage,
        retriever=SQLiteEvidenceRetriever(storage),
    )

    try:
        asyncio.run(
            workflow.run(
                case_id="missing-case",
                objective="Inspect recall evidence",
                investigation_id="should-not-exist",
            )
        )
    except Exception as exc:
        assert "does not exist" in str(exc)
    else:
        raise AssertionError("workflow should reject an unknown case")

    assert storage.investigations.get_by_id("should-not-exist") is None
