"""Tests for safe SAG-to-SQLite retrieval fallback composition."""

from __future__ import annotations

import asyncio

import pytest

from pharmashield.exceptions import IntegrityViolationError
from pharmashield.retrieval.contracts import (
    IndexingResult,
    ParsedEvidenceDocument,
    RetrievalHealth,
    RetrievalQuery,
    RetrievedEvidence,
)
from pharmashield.retrieval.fallback import FallbackEvidenceRetriever
from pharmashield.retrieval.sag_adapter import SAGUnavailableError


def _document() -> ParsedEvidenceDocument:
    return ParsedEvidenceDocument(
        case_id="case-fallback",
        evidence_id="ev-fallback",
        document_id="doc-fallback",
        record_type="supplier_record",
        source_label="source.json",
        locator="Records!row:2",
        source_sha256="a" * 64,
        content="synthetic evidence",
    )


def _candidate(evidence_id: str, method: str, score: float) -> RetrievedEvidence:
    return RetrievedEvidence(
        case_id="case-fallback",
        evidence_id=evidence_id,
        document_id=f"doc-{evidence_id}",
        record_type="supplier_record",
        source_label="source.json",
        locator="Records!row:2",
        source_sha256="a" * 64,
        content="synthetic evidence",
        retrieval_method=method,
        score=score,
    )


class _StubRetriever:
    def __init__(
        self,
        *,
        index_error: Exception | None = None,
        retrieval_error: Exception | None = None,
        results: list[RetrievedEvidence] | None = None,
        health_status: str = "READY",
        backend: str = "sqlite",
    ) -> None:
        self.index_error = index_error
        self.retrieval_error = retrieval_error
        self.results = results or []
        self.health_status = health_status
        self.backend = backend
        self.index_calls = 0
        self.retrieval_calls = 0

    async def index_document(self, document: ParsedEvidenceDocument) -> IndexingResult:
        self.index_calls += 1
        if self.index_error is not None:
            raise self.index_error
        return IndexingResult(
            case_id=document.case_id,
            evidence_id=document.evidence_id,
            status="ALREADY_AVAILABLE",
            backend=self.backend,
        )

    async def retrieve(self, query: RetrievalQuery) -> list[RetrievedEvidence]:
        self.retrieval_calls += 1
        if self.retrieval_error is not None:
            raise self.retrieval_error
        return self.results

    async def delete_case_index(self, case_id: str) -> None:
        return None

    async def healthcheck(self) -> RetrievalHealth:
        return RetrievalHealth(
            backend=self.backend,
            status=self.health_status,
            message="stub",
        )


def test_sag_unavailable_indexing_falls_back_to_sqlite_validation() -> None:
    primary = _StubRetriever(
        index_error=SAGUnavailableError("local SAG not configured"),
        backend="sag",
    )
    fallback = _StubRetriever(backend="sqlite")
    retriever = FallbackEvidenceRetriever(primary=primary, fallback=fallback)

    result = asyncio.run(retriever.index_document(_document()))

    assert result.backend == "sqlite"
    assert primary.index_calls == 1
    assert fallback.index_calls == 1


def test_data_integrity_error_is_not_hidden_by_fallback() -> None:
    primary = _StubRetriever(
        index_error=IntegrityViolationError("source hash mismatch"),
        backend="sag",
    )
    fallback = _StubRetriever(backend="sqlite")
    retriever = FallbackEvidenceRetriever(primary=primary, fallback=fallback)

    with pytest.raises(IntegrityViolationError, match="source hash mismatch"):
        asyncio.run(retriever.index_document(_document()))
    assert fallback.index_calls == 0


def test_sag_results_keep_priority_and_sqlite_fills_missing_hits() -> None:
    primary = _StubRetriever(
        backend="sag",
        results=[_candidate("ev-sag", "sag", 0.95)],
    )
    fallback = _StubRetriever(
        backend="sqlite",
        results=[
            _candidate("ev-sqlite", "sqlite_lexical", 0.5),
            _candidate("ev-sag", "sqlite_lexical", 0.4),
        ],
    )
    retriever = FallbackEvidenceRetriever(primary=primary, fallback=fallback)

    results = asyncio.run(
        retriever.retrieve(
            RetrievalQuery(
                case_id="case-fallback",
                investigation_id="investigation-fallback",
                query="batch evidence",
            )
        )
    )

    assert [item.evidence_id for item in results] == ["ev-sag", "ev-sqlite"]
    assert results[0].retrieval_method == "sag"


def test_fallback_health_reports_degraded_mode_when_sag_is_unavailable() -> None:
    retriever = FallbackEvidenceRetriever(
        primary=_StubRetriever(backend="sag", health_status="UNAVAILABLE"),
        fallback=_StubRetriever(backend="sqlite", health_status="READY"),
    )

    health = asyncio.run(retriever.healthcheck())

    assert health.backend == "sqlite"
    assert health.status == "DEGRADED"


def test_sqlite_is_not_called_when_sag_already_satisfies_top_k() -> None:
    primary = _StubRetriever(
        backend="sag",
        results=[_candidate("ev-sag", "sag", 0.95)],
    )
    fallback = _StubRetriever(
        backend="sqlite",
        results=[_candidate("ev-sqlite", "sqlite_lexical", 0.5)],
    )
    retriever = FallbackEvidenceRetriever(primary=primary, fallback=fallback)

    results = asyncio.run(
        retriever.retrieve(
            RetrievalQuery(
                case_id="case-fallback",
                investigation_id="investigation-fallback",
                query="batch evidence",
                top_k=1,
            )
        )
    )

    assert [item.evidence_id for item in results] == ["ev-sag"]
    assert primary.retrieval_calls == 1
    assert fallback.retrieval_calls == 0
