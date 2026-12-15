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


def test_sag_loopback_no_proxy_merges_without_clobbering_existing_entries():
    from pharmashield.retrieval.sag_adapter import _ensure_loopback_no_proxy

    env: dict[str, str] = {"NO_PROXY": "internal.corp.local, 127.0.0.1"}
    merged = _ensure_loopback_no_proxy(env)
    assert merged == "internal.corp.local,127.0.0.1,localhost,::1"
    assert env["NO_PROXY"] == merged
    assert env["no_proxy"] == merged

    wildcard_env: dict[str, str] = {"no_proxy": "*"}
    assert _ensure_loopback_no_proxy(wildcard_env) == "*"


def test_ollama_chat_json_sets_sufficient_context_window_for_multi_record_prompts():
    import json

    from pharmashield.agents.ollama_adapter import OllamaConfigurationError
    from pharmashield.agents.state import AgentAnalysis

    captured: dict[str, object] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["payload"] = json.loads(request.content.decode("utf-8"))
        return httpx.Response(
            200,
            json={
                "done": True,
                "done_reason": "stop",
                "message": {
                    "content": json.dumps(
                        {
                            "summary": "Synthetic multi-record evidence reviewed.",
                            "findings": [],
                            "evidence_gaps": ["Need additional lot link."],
                            "conflicts_to_review": [],
                        }
                    )
                },
            },
        )

    settings = OllamaSettings.from_env({"OLLAMA_CHAT_MODEL": "qwen3:4b-instruct"})
    assert settings.num_ctx == 16384
    adapter = OllamaAdapter(settings, transport=httpx.MockTransport(handler))
    result = asyncio.run(
        adapter.chat_json(system_prompt="sys", user_prompt="usr", response_model=AgentAnalysis)
    )
    assert result.summary == "Synthetic multi-record evidence reviewed."
    options = captured["payload"]["options"]  # type: ignore[index]
    assert options["num_ctx"] == 16384
    assert options["num_predict"] == 1024

    with pytest.raises(OllamaConfigurationError):
        OllamaSettings.from_env({"OLLAMA_NUM_CTX": "512"})


