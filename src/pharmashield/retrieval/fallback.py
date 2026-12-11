"""Fail-safe retrieval composition with deterministic SQLite fallback."""

from __future__ import annotations

from pharmashield.retrieval.contracts import (
    EvidenceRetriever,
    IndexingResult,
    ParsedEvidenceDocument,
    RetrievalHealth,
    RetrievalQuery,
    RetrievedEvidence,
)
from pharmashield.retrieval.sag_adapter import SAGUnavailableError


class FallbackEvidenceRetriever:
    """Prefer SAG but fall back to same-case, source-backed SQLite lexical retrieval."""

    def __init__(
        self,
        *,
        primary: EvidenceRetriever,
        fallback: EvidenceRetriever,
    ) -> None:
        self._primary = primary
        self._fallback = fallback
        self._last_backend = "sag"

    async def index_document(self, document: ParsedEvidenceDocument) -> IndexingResult:
        try:
            result = await self._primary.index_document(document)
            self._last_backend = "sag"
            return result
        except SAGUnavailableError:
            # The SQLite adapter validates that the record is already persisted;
            # it does not write or mutate operational evidence.
            result = await self._fallback.index_document(document)
            self._last_backend = "sqlite"
            return result

    async def retrieve(self, query: RetrievalQuery) -> list[RetrievedEvidence]:
        try:
            primary_results = await self._primary.retrieve(query)
        except SAGUnavailableError:
            primary_results = []

        merged: dict[str, RetrievedEvidence] = {}
        for item in primary_results:
            if item.case_id == query.case_id and item.evidence_id not in merged:
                merged[item.evidence_id] = item

        # A complete SAG result set is sufficient; do not open SQLite unnecessarily.
        if len(merged) >= query.top_k:
            self._last_backend = "sag"
            return list(merged.values())[: query.top_k]

        # SQLite fills only a short result set or handles SAG unavailability.
        fallback_results = await self._fallback.retrieve(query)
        for item in fallback_results:
            if item.case_id == query.case_id and item.evidence_id not in merged:
                merged[item.evidence_id] = item

        self._last_backend = "sag" if primary_results else "sqlite"
        return list(merged.values())[: query.top_k]

    async def delete_case_index(self, case_id: str) -> None:
        await self._primary.delete_case_index(case_id)
        await self._fallback.delete_case_index(case_id)

    async def healthcheck(self) -> RetrievalHealth:
        primary = await self._primary.healthcheck()
        fallback = await self._fallback.healthcheck()
        if primary.status == "READY" and fallback.status == "READY":
            return RetrievalHealth(
                backend="sag",
                status="READY",
                message="SAG and SQLite fallback are available.",
            )
        if fallback.status == "READY":
            return RetrievalHealth(
                backend="sqlite",
                status="DEGRADED",
                message="SAG is unavailable; deterministic SQLite retrieval is ready.",
            )
        return RetrievalHealth(
            backend="sqlite",
            status="UNAVAILABLE",
            message="Neither SAG nor SQLite retrieval is available.",
        )
