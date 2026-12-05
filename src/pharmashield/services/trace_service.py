"""Read-only adapter from persisted SQLite evidence into deterministic tracing."""

from __future__ import annotations

from typing import TYPE_CHECKING

from pharmashield.domain.trace import (
    TraceGraph,
    TraceNode,
    TraceResult,
    build_trace_graph,
    trace_batch as run_trace_batch,
)

if TYPE_CHECKING:
    from pharmashield.storage.repositories import StorageContext


class TraceService:
    """Build and query a case-scoped trace graph from the authoritative SQLite records.

    This service performs no writes. It loads persisted evidence and source-document
    metadata through repositories, then delegates to the deterministic domain engine.
    """

    def __init__(self, storage: StorageContext) -> None:
        self._storage = storage

    def build_graph(self, *, case_id: str) -> TraceGraph:
        """Load all evidence rows and source documents for exactly one case."""
        evidence = self._storage.evidence_records.list_by_case(case_id)
        documents = self._storage.source_documents.list_by_case(case_id)
        return build_trace_graph(evidence, documents, case_id=case_id)

    def trace_batch(
        self,
        *,
        case_id: str,
        batch_id: str,
        source_node: TraceNode,
        target_node: TraceNode,
        max_depth: int = 16,
        max_paths: int = 100,
    ) -> TraceResult:
        """Trace a batch between typed nodes using the case's persisted evidence."""
        graph = self.build_graph(case_id=case_id)
        return run_trace_batch(
            graph,
            batch_id=batch_id,
            source_node=source_node,
            target_node=target_node,
            max_depth=max_depth,
            max_paths=max_paths,
        )
