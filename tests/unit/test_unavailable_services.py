"""Malformed inventories and unavailable local providers fail closed."""
import asyncio

import httpx
import pytest

from pharmashield.agents.ollama_adapter import (
    OllamaAdapter,
    OllamaSettings,
)


@pytest.mark.parametrize("body", [[], None, {"models": None}, {"models": "wrong-shape"}])
def test_invalid_ollama_inventory_not_reported_ready(body):
    adapter = OllamaAdapter(
        OllamaSettings(chat_model="local", embedding_model="embed"),
        transport=httpx.MockTransport(lambda _: httpx.Response(200, json=body)),
    )
    health = asyncio.run(adapter.healthcheck())
    assert not health.available
    assert not health.configured_chat_model


def test_missing_models_are_not_reported_configured():
    adapter = OllamaAdapter(
        OllamaSettings(chat_model="local", embedding_model="embed"),
        transport=httpx.MockTransport(lambda _: httpx.Response(200, json={"models": []})),
    )
    health = asyncio.run(adapter.healthcheck())
    assert health.available
    assert not health.configured_chat_model
    assert not health.configured_embedding_model


def test_connection_timeout_reports_unavailable():
    def timeout(request):
        raise httpx.ConnectTimeout("synthetic timeout", request=request)

    adapter = OllamaAdapter(OllamaSettings(), transport=httpx.MockTransport(timeout))
    assert not asyncio.run(adapter.healthcheck()).available


def test_sag_case_data_dir_stays_compact_and_preserves_legacy(tmp_path):
    import hashlib

    from pharmashield.config import StorageConfig
    from pharmashield.retrieval.sag_adapter import (
        SAGEvidenceRetriever,
        SAGSettings,
        _windows_safe_data_dir,
    )
    from pharmashield.storage import initialize_database

    storage = initialize_database(StorageConfig(db_path=tmp_path / "db.sqlite"))
    retriever = SAGEvidenceRetriever(
        storage=storage,
        ollama_settings=OllamaSettings(),
        settings=SAGSettings(index_path=tmp_path / "sag-index"),
    )
    compact_dir = retriever._case_data_dir("case-new")
    assert len(compact_dir.name) == 16
    assert compact_dir != retriever._case_data_dir("case-other")

    legacy_key = hashlib.sha256(b"case-legacy").hexdigest()
    legacy_dir = tmp_path / "sag-index" / legacy_key
    legacy_dir.mkdir(parents=True, exist_ok=True)
    assert retriever._case_data_dir("case-legacy") == legacy_dir

    deep = tmp_path / ("nested_dir_segment_" * 7) / "sag-index"
    compacted = _windows_safe_data_dir(deep)
    assert len(compacted) <= len(str(deep.resolve()))
