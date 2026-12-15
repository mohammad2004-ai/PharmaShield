"""Application intake, durable failure history and case isolation (no live models)."""
import asyncio
from concurrent.futures import ThreadPoolExecutor

import pytest

from pharmashield.app.service import PharmaShieldApplication
from pharmashield.exceptions import DataValidationError, IntegrityViolationError
from pharmashield.retrieval.contracts import RetrievalQuery
from pharmashield.retrieval.provenance import load_persisted_evidence_document
from pharmashield.retrieval.sag_adapter import SAGUnavailableError
from pharmashield.retrieval.sqlite_adapter import SQLiteEvidenceRetriever


def test_intake_deduplicates_and_preserves_case_source_bindings(tmp_path):
    app = PharmaShieldApplication(tmp_path)
    a, b = app.create_case("Synthetic A"), app.create_case("Synthetic B")
    first = app.submit_text(a.case_id, "Synthetic Cedar LOT-001", "../../receipt.txt")
    again = app.submit_text(a.case_id, "Synthetic Cedar LOT-001")
    other = app.submit_text(b.case_id, "Synthetic Maple LOT-002")
    assert first.evidence_id == again.evidence_id
    assert len(app.storage.source_documents.list_by_case(a.case_id)) == 1
    assert first.document_id != other.document_id
    trusted = load_persisted_evidence_document(
        app.storage, case_id=a.case_id, evidence_id=first.evidence_id,
    )
    assert trusted.source_label == "receipt.txt"
    assert "LOT-001" in trusted.content
    lexical = SQLiteEvidenceRetriever(app.storage)
    hits = asyncio.run(lexical.retrieve(RetrievalQuery(
        case_id=a.case_id, investigation_id="synthetic", query="LOT-002 Maple",
        evidence_ids=(other.evidence_id,),
    )))
    assert hits == []


def test_concurrent_duplicate_submission_is_atomic(tmp_path):
    app = PharmaShieldApplication(tmp_path)
    case = app.create_case("Synthetic concurrent")
    with ThreadPoolExecutor(max_workers=2) as pool:
        rows = list(pool.map(lambda _: app.submit_text(case.case_id, "Synthetic text"), range(2)))
    assert rows[0].evidence_id == rows[1].evidence_id
    assert len(app.storage.evidence_records.list_by_case(case.case_id)) == 1


@pytest.mark.parametrize(
    "text",
    ["", "  ", "x" * (25 * 1024 * 1024 + 1)],
    ids=["empty", "whitespace", "oversized_25mib"],
)
def test_invalid_or_oversized_intake_rejected(tmp_path, text):
    app = PharmaShieldApplication(tmp_path)
    case = app.create_case("Synthetic intake")
    with pytest.raises(DataValidationError):
        app.submit_text(case.case_id, text)
    assert not app.storage.source_documents.list_by_case(case.case_id)


def test_index_failure_persists_partial_stages_without_success(tmp_path, monkeypatch):
    app = PharmaShieldApplication(tmp_path)
    case = app.create_case("Synthetic vector failure")
    app.submit_text(case.case_id, "Synthetic receipt LOT-FAIL")

    async def fail(_):
        raise SAGUnavailableError("synthetic vector failure")

    monkeypatch.setattr(app.retriever, "index_document", fail)
    monkeypatch.setenv("PHARMASHIELD_DIAGNOSTICS_PATH", str(tmp_path / "private"))
    with pytest.raises(SAGUnavailableError):
        asyncio.run(app.workflow.run(case_id=case.case_id, objective="LOT-FAIL"))
    row = app.storage.investigations.list_by_case(case.case_id)[0]
    assert row.status == "FAILED"
    assert '"load_case"' in row.state_json
    assert '"retrieve_evidence"' not in row.state_json
    assert list((tmp_path / "private").glob("*.json"))


@pytest.mark.parametrize("column", ["original_payload_json", "normalized_payload_json"])
def test_text_source_bytes_revalidated_after_storage_tamper(tmp_path, column):
    app = PharmaShieldApplication(tmp_path)
    case = app.create_case("Synthetic tamper regression")
    evidence = app.submit_text(case.case_id, "Synthetic original LOT-1")
    with app.storage.db.transaction() as conn:
        # Column is fixed by the parametrization, never accepted from user input.
        conn.execute(f"UPDATE evidence_records SET {column} = ? WHERE evidence_id = ?",
                     ('{"text":"Modified LOT-2"}', evidence.evidence_id))
    with pytest.raises(IntegrityViolationError, match="source-byte verification"):
        load_persisted_evidence_document(app.storage, case_id=case.case_id,
                                        evidence_id=evidence.evidence_id)
