"""Read-only application service for case-scoped inventory reconciliation."""

from __future__ import annotations

from typing import TYPE_CHECKING

from pharmashield.domain.inventory import (
    InventoryReconciliationAssessment,
    reconcile_inventory_balances,
)

if TYPE_CHECKING:
    from pharmashield.storage.repositories import StorageContext


class InventoryReconciliationService:
    """Load authoritative case records and delegate to the deterministic domain engine."""

    def __init__(self, storage: StorageContext) -> None:
        self._storage = storage

    def assess_case(self, *, case_id: str) -> InventoryReconciliationAssessment:
        """Reconcile the latest inventory snapshots against the case's trace graph."""
        evidence = self._storage.evidence_records.list_by_case(case_id)
        documents = self._storage.source_documents.list_by_case(case_id)
        return reconcile_inventory_balances(
            case_id=case_id,
            evidence_records=evidence,
            source_documents=documents,
        )
