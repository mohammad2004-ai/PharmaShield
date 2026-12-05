"""Plan verifier tests for live inventory/trace recomputation and action alignment."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from pharmashield.config import StorageConfig
from pharmashield.domain import (
    CaseRecord,
    CaseStatus,
    InvestigationRecord,
    PlanImpactBinding,
    PlanRecord,
    SourceDocumentRecord,
    sha256_canonical_json,
    utc_now_iso,
)
from pharmashield.ingestion.inventory_csv import parse_inventory_balance_csv
from pharmashield.ingestion.trace_csv import parse_relationship_csv
from pharmashield.services import InventoryReconciliationService
from pharmashield.storage import initialize_database

TRACE_CONTENT = (
    b"relationship_id,relationship_type,batch_id,from_node_type,from_node_id,"
    b"to_node_type,to_node_id,status,quantity_text,unit\n"
    b"receipt-1,RECEIPT,LOT-1,SUPPLIER,SUP-1,FACILITY,FAC-1,CONFIRMED,500,boxes\n"
)
INVENTORY_CONTENT = (
    b"balance_id,batch_id,facility_id,observed_at,status,quantity_text,unit\n"
    b"balance-1,LOT-1,FAC-1,2026-12-04T10:00:00Z,CONFIRMED,12,boxes\n"
)


def _create_verifiable_case(
    tmp_path: Path,
    *,
    trace_content: bytes = TRACE_CONTENT,
    inventory_content: bytes = INVENTORY_CONTENT,
):
    storage = initialize_database(StorageConfig(db_path=tmp_path / "impact-verification.db"))
    now = utc_now_iso()
    case = storage.cases.create(
        CaseRecord(
            case_id="case-impact-verification",
            title="Synthetic plan impact verification",
            status=CaseStatus.INVESTIGATING,
            created_at=now,
            updated_at=now,
        )
    )
    trace_doc = storage.source_documents.create(
        SourceDocumentRecord(
            document_id="doc-trace",
            case_id=case.case_id,
            source_type="synthetic_csv",
            source_uri="data/scenarios/trace.csv",
            filename="trace.csv",
            sha256=hashlib.sha256(trace_content).hexdigest(),
            media_type="text/csv",
            imported_at=now,
        )
    )
    inventory_doc = storage.source_documents.create(
        SourceDocumentRecord(
            document_id="doc-inventory",
            case_id=case.case_id,
            source_type="synthetic_csv",
            source_uri="data/scenarios/inventory.csv",
            filename="inventory.csv",
            sha256=hashlib.sha256(inventory_content).hexdigest(),
            media_type="text/csv",
            imported_at=now,
        )
    )
    trace_rows = parse_relationship_csv(
        trace_content,
        document=trace_doc,
        case_id=case.case_id,
    )
    inventory_rows = parse_inventory_balance_csv(
        inventory_content,
        document=inventory_doc,
        case_id=case.case_id,
    )
    for record in [*trace_rows, *inventory_rows]:
        storage.evidence_records.create(record)

    investigation = storage.investigations.create(
        InvestigationRecord(
            investigation_id="investigation-impact-verification",
            case_id=case.case_id,
            status="INVESTIGATING",
            graph_thread_id="thread-impact-verification",
            state_version=1,
            state_json={"stage": "plan_verification"},
            created_at=now,
            updated_at=now,
        )
    )
    assessment = InventoryReconciliationService(storage).assess_case(case_id=case.case_id)
    assert assessment.impact_assessment is not None
    assert len(assessment.balances) == 1
    return storage, case, investigation, assessment, now


def _create_plan(
    storage: Any,
    *,
    investigation: InvestigationRecord,
    assessment: Any,
    now: str,
    quantity_text: str = "12",
    forged_impact_hash: bool = False,
) -> PlanRecord:
    impact = assessment.impact_assessment
    assert impact is not None
    binding = PlanImpactBinding.from_assessment(assessment)
    if forged_impact_hash:
        binding = binding.model_copy(update={"impact_assessment_sha256": "0" * 64})
    balance = assessment.balances[0]
    payload = {
        "schema_version": 2,
        "version": 1,
        "impact_binding": binding.model_dump(mode="json"),
        "actions": [
            {
                "action_key": "hold:LOT-1:FAC-1",
                "action_type": "HOLD_TASK",
                "target_batch_id": "LOT-1",
                "target_facility_id": "FAC-1",
                "quantity_text": quantity_text,
                "unit": "boxes",
                "rationale": "Synthetic recall containment proposal.",
                "evidence_refs": [
                    reference.model_dump(mode="json")
                    for reference in balance.evidence_refs
                ],
            }
        ],
    }
    evidence_sha = storage.source_documents.compute_case_evidence_snapshot_sha256(
        investigation.case_id
    )
    plan = PlanRecord(
        plan_id="plan-impact-verification",
        investigation_id=investigation.investigation_id,
        version=1,
        plan_json=payload,
        evidence_snapshot_sha256=evidence_sha,
        plan_sha256=sha256_canonical_json(payload),
        verification_status="PENDING",
        created_at=now,
    )
    return storage.plans.create(plan)


def _report_checks(record: Any) -> dict[str, bool]:
    report = json.loads(record.report_json)
    return {item["check"]: item["passed"] for item in report["checks"]}


def test_plan_verifier_recomputes_impact_and_passes_exact_confirmed_balance(
    tmp_path: Path,
) -> None:
    storage, _, investigation, assessment, now = _create_verifiable_case(tmp_path)
    plan = _create_plan(
        storage,
        investigation=investigation,
        assessment=assessment,
        now=now,
    )

    result = storage.verification.verify_plan(plan.plan_id)

    assert result.result == "PASSED"
    checks = _report_checks(result)
    assert checks["inventory_reconciliation"] is True
    assert checks["impact_binding"] is True
    assert checks["containment_impact_alignment"] is True
    persisted = storage.plans.get_by_id(plan.plan_id)
    assert persisted is not None
    assert persisted.verification_status == "PASSED"


def test_plan_verifier_rejects_quantity_that_differs_from_live_inventory(
    tmp_path: Path,
) -> None:
    storage, _, investigation, assessment, now = _create_verifiable_case(tmp_path)
    plan = _create_plan(
        storage,
        investigation=investigation,
        assessment=assessment,
        now=now,
        quantity_text="13",
    )

    result = storage.verification.verify_plan(plan.plan_id)

    assert result.result == "FAILED"
    assert _report_checks(result)["containment_impact_alignment"] is False


def test_plan_verifier_rejects_forged_impact_assessment_hash(
    tmp_path: Path,
) -> None:
    storage, _, investigation, assessment, now = _create_verifiable_case(tmp_path)
    plan = _create_plan(
        storage,
        investigation=investigation,
        assessment=assessment,
        now=now,
        forged_impact_hash=True,
    )

    result = storage.verification.verify_plan(plan.plan_id)

    assert result.result == "FAILED"
    checks = _report_checks(result)
    assert checks["impact_binding"] is False
    assert checks["containment_impact_alignment"] is False


def test_plan_verifier_never_accepts_potential_trace_as_confirmed_stock(
    tmp_path: Path,
) -> None:
    potential_trace = TRACE_CONTENT.replace(b",CONFIRMED,500,", b",POTENTIAL,500,")
    storage, _, investigation, assessment, now = _create_verifiable_case(
        tmp_path,
        trace_content=potential_trace,
    )
    plan = _create_plan(
        storage,
        investigation=investigation,
        assessment=assessment,
        now=now,
    )

    result = storage.verification.verify_plan(plan.plan_id)

    assert result.result == "FAILED"
    checks = _report_checks(result)
    assert checks["inventory_reconciliation"] is True
    assert checks["impact_binding"] is True
    assert checks["containment_impact_alignment"] is False



def test_plan_verifier_rejects_duplicate_containment_actions_for_same_balance(
    tmp_path: Path,
) -> None:
    storage, _, investigation, assessment, now = _create_verifiable_case(tmp_path)
    original = _create_plan(
        storage,
        investigation=investigation,
        assessment=assessment,
        now=now,
    )
    payload = json.loads(original.plan_json)
    duplicate = dict(payload["actions"][0])
    duplicate["action_key"] = "hold:duplicate-key"
    payload["actions"].append(duplicate)
    duplicate_plan = PlanRecord(
        plan_id="plan-impact-verification-duplicate",
        investigation_id=investigation.investigation_id,
        version=2,
        plan_json=payload,
        evidence_snapshot_sha256=original.evidence_snapshot_sha256,
        plan_sha256=sha256_canonical_json(payload),
        verification_status="PENDING",
        created_at=now,
    )
    storage.plans.create(duplicate_plan)

    result = storage.verification.verify_plan(duplicate_plan.plan_id)

    assert result.result == "FAILED"
    assert _report_checks(result)["containment_impact_alignment"] is False
