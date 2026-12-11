"""Compatibility smoke tests against the exact supported zleap-sag SDK."""

from __future__ import annotations

import asyncio
from importlib.metadata import version

from zleap.sag import DataEngine, EngineConfig
from zleap.sag.config import EmbeddingConfig, LLMConfig
from zleap.sag.operations import OperationContext, ProcessSourceRequest
from zleap.sag.pipeline import (
    SearchOptions,
    SearchRequest,
    SearchScope,
    SourceDescriptor,
    TextSource,
)


def _local_engine_config(data_dir: str) -> EngineConfig:
    endpoint = "http://127.0.0.1:11434/v1"
    return EngineConfig(
        storage_mode="normal",
        data_dir=data_dir,
        llm=LLMConfig(
            api_key="ollama",
            base_url=endpoint,
            model="test-chat",
        ),
        embedding=EmbeddingConfig(
            api_key="ollama",
            base_url=endpoint,
            model="test-embedding",
        ),
        language="en",
    )


def test_exact_pinned_sag_sdk_version_is_installed() -> None:
    assert version("zleap-sag") == "0.15.0"


def test_sag_015_public_operation_and_search_contracts() -> None:
    data_source_id = "11111111-1111-4111-8111-111111111111"
    source_id = "22222222-2222-4222-8222-222222222222"
    source = TextSource(
        text="# Evidence\nA synthetic, source-backed evidence record.",
        descriptor=SourceDescriptor(
            data_source_id=data_source_id,
            source_id=source_id,
            source_type="pharmashield_evidence",
        ),
    )
    operation = ProcessSourceRequest(
        context=OperationContext(
            operation_id="pharmashield-sdk-contract-operation",
            idempotency_key="pharmashield-sdk-contract-idempotency",
            request_digest="a" * 64,
            fence_scope=data_source_id,
            fence_token=1,
            owner_id="pharmashield-local",
            isolation="input",
        ),
        source=source,
    )
    search = SearchRequest(
        query="synthetic evidence",
        scope=SearchScope(
            data_source_ids=(data_source_id,),
            source_ids=(source_id,),
        ),
        options=SearchOptions(
            strategy="full_expand",
            top_k=3,
            return_type="chunk",
        ),
    )

    assert operation.context.isolation == "input"
    assert operation.source.descriptor.source_id == source_id
    assert search.scope.data_source_ids == (data_source_id,)
    assert search.scope.source_ids == (source_id,)
    assert search.options.return_type == "chunk"


def test_sag_015_embedded_engine_starts_without_calling_models(tmp_path) -> None:
    config = _local_engine_config(str(tmp_path / "sag-engine"))

    async def start_and_close() -> None:
        async with DataEngine(
            config,
            data_source_id="33333333-3333-4333-8333-333333333333",
        ):
            pass

    asyncio.run(start_and_close())
