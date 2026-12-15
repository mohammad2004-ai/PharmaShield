"""Trust-boundary tests for SAG source identity and content reconstruction."""

from __future__ import annotations

import asyncio
import json
import sys
import types
from types import SimpleNamespace

from pharmashield.agents.ollama_adapter import OllamaSettings
from pharmashield.config import StorageConfig
from pharmashield.domain import (
    CaseRecord,
    CaseStatus,
    EvidenceRecord,
    SourceDocumentRecord,
    sha256_text,
    utc_now_iso,
)
from pharmashield.retrieval.contracts import ParsedEvidenceDocument, RetrievalQuery
from pharmashield.retrieval.sag_adapter import SAGEvidenceRetriever
from pharmashield.storage import initialize_database


def _add_evidence(storage) -> ParsedEvidenceDocument:
    now = utc_now_iso()
    case = storage.cases.create(
        CaseRecord(
            case_id="case-sag-source-id",
            title="Synthetic SAG provenance case",
            status=CaseStatus.INVESTIGATING,
            created_at=now,
            updated_at=now,
        )
    )
    raw_source = b"synthetic SAG source bytes"
    source = storage.source_documents.create(
        SourceDocumentRecord(
            document_id="doc-sag-source-id",
            case_id=case.case_id,
            source_type="synthetic_json",
            source_uri="fixture://sag/source.json",
            filename="sag-source.json",
            sha256=sha256_text(raw_source.decode("utf-8")),
            media_type="application/json",
            imported_at=now,
        )
    )
    original = {"batch_id": "LOT-SAG-01"}
    normalized = {"batch_id": "LOT-SAG-01", "supplier": "Synthetic Supplier"}
    storage.evidence_records.create(
        EvidenceRecord(
            evidence_id="ev-sag-source-id",
            case_id=case.case_id,
            document_id=source.document_id,
            record_type="supplier_record",
            original_payload_json=original,
            normalized_payload_json=normalized,
            provenance_json={
                "source_label": source.filename,
                "locator": "Evidence!row:2",
            },
            created_at=now,
        )
    )
    return ParsedEvidenceDocument(
        case_id=case.case_id,
        evidence_id="ev-sag-source-id",
        document_id=source.document_id,
        record_type="supplier_record",
        source_label=source.filename,
        locator="Evidence!row:2",
        source_sha256=source.sha256,
        content=json.dumps(
            {"normalized": normalized, "original": original},
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        ),
    )


def _install_fake_sag(monkeypatch, chunks):
    zleap = types.ModuleType("zleap")
    zleap.__path__ = []
    sag = types.ModuleType("zleap.sag")
    sag.__path__ = []

    class FakeDataEngine:
        def __init__(self, config, *, data_source_id):
            self.data_source_id = data_source_id

        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc, traceback):
            return False

        async def search(self, request):
            return SimpleNamespace(chunks=chunks)

    class SearchScope:
        def __init__(self, **kwargs):
            self.__dict__.update(kwargs)

    class SearchOptions:
        def __init__(self, **kwargs):
            self.__dict__.update(kwargs)

    class SearchRequest:
        def __init__(self, **kwargs):
            self.__dict__.update(kwargs)

    sag.DataEngine = FakeDataEngine
    pipeline = types.ModuleType("zleap.sag.pipeline")
    pipeline.SearchScope = SearchScope
    pipeline.SearchOptions = SearchOptions
    pipeline.SearchRequest = SearchRequest
    monkeypatch.setitem(sys.modules, "zleap", zleap)
    monkeypatch.setitem(sys.modules, "zleap.sag", sag)
    monkeypatch.setitem(sys.modules, "zleap.sag.pipeline", pipeline)


def test_sag_requires_source_id_and_ignores_returned_chunk_content(
    tmp_path,
    monkeypatch,
):
    storage = initialize_database(StorageConfig(db_path=tmp_path / "sag-source-id.db"))
    parsed = _add_evidence(storage)
    marker_only_hit = SimpleNamespace(
        source_id=None,
        content="PHARMASHIELD_EVIDENCE_ID:ev-sag-source-id attacker-supplied text",
        score=0.99,
    )
    _install_fake_sag(monkeypatch, [marker_only_hit])
    adapter = SAGEvidenceRetriever(
        storage=storage,
        ollama_settings=OllamaSettings(
            chat_model="local-chat",
            embedding_model="local-embed",
        ),
    )
    adapter._engine_config = lambda case_id: object()

    marker_only_results = asyncio.run(
        adapter.retrieve(
            RetrievalQuery(
                case_id=parsed.case_id,
                investigation_id="investigation-sag-source-id",
                query="LOT-SAG-01",
            )
        )
    )
    assert marker_only_results == []

    expected_source_id = adapter._source_id(parsed.case_id, parsed.evidence_id)
    forged_text_hit = SimpleNamespace(
        source_id=expected_source_id,
        content="attacker-controlled SAG chunk content",
        score=0.91,
    )
    _install_fake_sag(monkeypatch, [forged_text_hit])
    trusted_results = asyncio.run(
        adapter.retrieve(
            RetrievalQuery(
                case_id=parsed.case_id,
                investigation_id="investigation-sag-source-id",
                query="LOT-SAG-01",
            )
        )
    )

    assert len(trusted_results) == 1
    assert trusted_results[0].content == parsed.content
    assert trusted_results[0].content != forged_text_hit.content


def test_sag_reuses_ready_source_state_and_advances_fence_tokens(tmp_path, monkeypatch):
    storage = initialize_database(StorageConfig(db_path=tmp_path / "sag-idem.db"))
    parsed = _add_evidence(storage)
    calls = {"process_source": 0, "fence_tokens": []}
    ready_state = {"ready": False}

    zleap = types.ModuleType("zleap")
    zleap.__path__ = []
    sag = types.ModuleType("zleap.sag")
    sag.__path__ = []
    ops = types.ModuleType("zleap.sag.operations")
    pipeline = types.ModuleType("zleap.sag.pipeline")

    class FakeEngine:
        def __init__(self, config, *, data_source_id):
            self.data_source_id = data_source_id

        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc, traceback):
            return False

        async def source_state(self, source_id):
            if ready_state["ready"]:
                return SimpleNamespace(status="ready", chunk_count=1)
            return None

        async def process_source(self, request, observer=None):
            calls["process_source"] += 1
            calls["fence_tokens"].append(request.context.fence_token)
            ready_state["ready"] = True
            return SimpleNamespace(
                status="succeeded",
                model_dump=lambda mode="json": {"status": "succeeded"},
            )

    class _Passthrough:
        def __init__(self, **kwargs):
            self.__dict__.update(kwargs)

    sag.DataEngine = FakeEngine
    ops.OperationContext = _Passthrough
    ops.ProcessSourceRequest = _Passthrough
    pipeline.SourceDescriptor = _Passthrough
    pipeline.TextSource = _Passthrough
    monkeypatch.setitem(sys.modules, "zleap", zleap)
    monkeypatch.setitem(sys.modules, "zleap.sag", sag)
    monkeypatch.setitem(sys.modules, "zleap.sag.operations", ops)
    monkeypatch.setitem(sys.modules, "zleap.sag.pipeline", pipeline)

    adapter = SAGEvidenceRetriever(
        storage=storage,
        ollama_settings=OllamaSettings(chat_model="local-chat", embedding_model="local-embed"),
    )
    adapter._engine_config = lambda case_id: object()

    first = asyncio.run(adapter.index_document(parsed))
    second = asyncio.run(adapter.index_document(parsed))
    assert first.status == "INDEXED" and second.status == "INDEXED"
    assert calls["process_source"] == 1
    assert calls["fence_tokens"][0] >= 1

    # Simulated prior partial/failed index advances fence_token monotonically
    ready_state["ready"] = False
    third = asyncio.run(adapter.index_document(parsed))
    assert third.status == "INDEXED"
    assert calls["process_source"] == 2
    assert calls["fence_tokens"][1] > calls["fence_tokens"][0]
