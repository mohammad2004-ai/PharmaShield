"""Composition root for local SAG retrieval with a read-only SQLite fallback."""

from __future__ import annotations

from typing import TYPE_CHECKING

from pharmashield.agents.ollama_adapter import OllamaSettings
from pharmashield.retrieval.fallback import FallbackEvidenceRetriever
from pharmashield.retrieval.sag_adapter import SAGEvidenceRetriever, SAGSettings
from pharmashield.retrieval.sqlite_adapter import SQLiteEvidenceRetriever

if TYPE_CHECKING:
    from pharmashield.storage.repositories import StorageContext


def build_evidence_retriever(
    storage: StorageContext,
    *,
    ollama_settings: OllamaSettings | None = None,
    sag_settings: SAGSettings | None = None,
) -> FallbackEvidenceRetriever:
    """Build the default local retrieval stack without requiring cloud services."""
    local_settings = ollama_settings or OllamaSettings.from_env()
    return FallbackEvidenceRetriever(
        primary=SAGEvidenceRetriever(
            storage=storage,
            ollama_settings=local_settings,
            settings=sag_settings or SAGSettings.from_env(),
        ),
        fallback=SQLiteEvidenceRetriever(storage),
    )
