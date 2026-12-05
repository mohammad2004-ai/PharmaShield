"""Security tests for immutable deterministic plan verification attestations."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from pharmashield.config import StorageConfig
from pharmashield.domain import (
    CaseRecord,
    CaseStatus,
    EvidenceRecord,
    InvestigationRecord,
    PlanRecord,
    SourceDocumentRecord,
    sha256_canonical_json,
    sha256_text,
    utc_now_iso,
)
from pharmashield.exceptions import IntegrityViolationError
from pharmashield.storage import initialize_database


def _create_pending_plan(tmp_path: Path):
    ctx = initialize_database(StorageConfig(db_path=tmp_path / "verification-attestation.db"))
    now = utc_now_iso()
    case = ctx.cases.create(
        CaseRecord(
            case_id="case-verifier",
            title="Deterministic verification test",
            status=CaseStatus.AWAITING_APPROVAL,
            created_at=now,
            updated_at=now,
        )
    )
    document = ctx.source_documents.create(
        SourceDocumentRecord(
            document_id="doc-verifier",
            case_id=case.case_id,
            source_type="synthetic_csv",
            source_uri="data/scenarios/verification.csv",
            filename="verification.csv",
            sha256=sha256_text("verification-source-bytes"),
            media_type="text/csv",
            imported_at=now,
        )
    )
    evidence = ctx.evidence_records.create(
        EvidenceRecord(
            evidence_id="ev-verifier",
            case_id=case.case_id,
            document_id=document.document_id,
            record_type="inventory_balance",
            original_payload_json={"lot": "LOT-VERIFIED", "facility": "FAC-VERIFIED"},
            normalized_payload_json={
                "batch_id": "LOT-VERIFIED",
                "lot": "LOT-VERIFIED",
                "facility_id": "FAC-VERIFIED",
                "quantity_text": "7",
                "unit": "boxes",
            },
            provenance_json={
                "source_label": document.filename,
                "locator": "row:1",
            },
            created_at=now,
        )
    )
    investigation = ctx.investigations.create(
        InvestigationRecord(
            investigation_id="inv-verifier",
            case_id=case.case_id,
            status="AWAITING_APPROVAL",
            graph_thread_id="thread-verifier",
            state_version=1,
            state_json={"stage": "verification"},
            created_at=now,
            updated_at=now,
        )
    )
    payload = {
        "actions": [
            {
                "action_key": "hold:plan-verifier:LOT-VERIFIED:FAC-VERIFIED",
                "action_type": "HOLD_TASK",
                "target_batch_id": "LOT-VERIFIED",
                "target_facility_id": "FAC-VERIFIED",
                "quantity_text": "7",
                "unit": "boxes",
                "evidence_refs": [
                    {
                        "evidence_id": evidence.evidence_id,
                        "document_id": document.document_id,
                        "record_type": evidence.record_type,
                        "source_label": document.filename,
                        "locator": "row:1",
                        "content_sha256": document.sha256,
                    }
                ],
            }
        ]
    }
    plan = PlanRecord(
        plan_id="plan-verifier",
        investigation_id=investigation.investigation_id,
        version=1,
        plan_json=payload,
        evidence_snapshot_sha256=ctx.source_documents.compute_case_evidence_snapshot_sha256(
            case.case_id
        ),
        plan_sha256=sha256_canonical_json(payload),
        verification_status="PENDING",
        created_at=now,
    )
    return ctx, plan, now


def test_passed_cannot_be_forged_by_repository_or_raw_sql(tmp_path: Path) -> None:
    ctx, pending, _now = _create_pending_plan(tmp_path)

    # A caller-created PlanRecord cannot be persisted as PASSED.
    forged = pending.model_copy(update={"verification_status": "PASSED"})
    with pytest.raises(IntegrityViolationError, match="cannot be created as PASSED"):
        ctx.plans.create(forged)

    # The database insertion trigger independently rejects direct SQL insertion.
    with pytest.raises(sqlite3.IntegrityError, match="cannot be inserted as PASSED"):
        with ctx.db.transaction() as tx:
            tx.execute(
                """
                INSERT INTO plans (
                    plan_id, investigation_id, version, plan_json,
                    evidence_snapshot_sha256, plan_sha256, verification_status, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, 'PASSED', ?);
                """,
                (
                    "plan-sql-forged",
                    pending.investigation_id,
                    2,
                    pending.plan_json,
                    pending.evidence_snapshot_sha256,
                    pending.plan_sha256,
                    pending.created_at,
                ),
            )

    ctx.plans.create(pending)

    # Repository-level status mutators cannot write PASSED or FAILED either.
    with pytest.raises(IntegrityViolationError, match="controlled exclusively"):
        ctx.plans.update_verification_status(pending.plan_id, "PASSED")

    # Updating a PENDING plan directly to PASSED is also blocked by the database.
    with pytest.raises(sqlite3.IntegrityError, match="latest verification attestation"):
        with ctx.db.transaction() as tx:
            tx.execute(
                "UPDATE plans SET verification_status = 'PASSED' WHERE plan_id = ?;",
                (pending.plan_id,),
            )

    # Only the fixed deterministic verifier can produce a matching PASSED attestation.
    attestation = ctx.verification.verify_plan(pending.plan_id)
    verified = ctx.plans.get_by_id(pending.plan_id)
    assert attestation.result == "PASSED"
    assert attestation.verifier_version == ctx.verification.verifier_version
    assert attestation.plan_sha256 == pending.plan_sha256
    assert attestation.evidence_snapshot_sha256 == pending.evidence_snapshot_sha256
    assert verified is not None and verified.verification_status == "PASSED"
    assert ctx.plans.has_current_passed_verification(verified)


def test_new_failed_attestation_supersedes_old_pass_and_cannot_be_reverted(
    tmp_path: Path,
) -> None:
    ctx, pending, _now = _create_pending_plan(tmp_path)
    ctx.plans.create(pending)
    first = ctx.verification.verify_plan(pending.plan_id)
    assert first.result == "PASSED"

    # Change a source-backed normalized target after the successful verification.
    with ctx.db.transaction() as tx:
        tx.execute(
            "UPDATE evidence_records SET normalized_payload_json = ? "
            "WHERE evidence_id = ?;",
            (
                '{"batch_id":"LOT-CHANGED","facility_id":"FAC-VERIFIED",'
                '"lot":"LOT-CHANGED","quantity_text":"7","unit":"boxes"}',
                "ev-verifier",
            ),
        )

    second = ctx.verification.verify_plan(pending.plan_id)
    latest = ctx.plans.get_latest_verification_for_plan(pending.plan_id)
    updated_plan = ctx.plans.get_by_id(pending.plan_id)
    assert second.result == "FAILED"
    assert latest is not None and latest.sequence > first.sequence
    assert latest.result == "FAILED"
    assert updated_plan is not None and updated_plan.verification_status == "FAILED"
    assert not ctx.plans.has_current_passed_verification(updated_plan)

    # A prior PASS cannot be revived by writing the status directly.
    with pytest.raises(sqlite3.IntegrityError, match="latest verification attestation"):
        with ctx.db.transaction() as tx:
            tx.execute(
                "UPDATE plans SET verification_status = 'PASSED' WHERE plan_id = ?;",
                (pending.plan_id,),
            )
