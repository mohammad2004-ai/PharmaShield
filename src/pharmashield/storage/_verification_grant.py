"""Closure-sealed capability for recording deterministic plan verification results.

Only the fixed PlanVerificationService can ask this module to run a verification.
Callers cannot provide a status, report, callback, or arbitrary attestation payload.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import threading
import uuid
from typing import TYPE_CHECKING, Any

from pharmashield.domain.models import PlanVerificationRecord
from pharmashield.domain.utils import sha256_canonical_json, utc_now_iso
from pharmashield.exceptions import ApprovalAuthorizationError

if TYPE_CHECKING:
    from pharmashield.storage.verification import PlanVerificationService


class PlanVerificationGrant:
    """Single-use capability binding one evaluated report to its plan snapshot."""

    __slots__ = (
        "_verification_id",
        "_plan_id",
        "_plan_sha256",
        "_evidence_snapshot_sha256",
        "_result",
        "_report_sha256",
        "_verifier_version",
        "_sequence",
        "_nonce",
        "_signature",
        "_issued_at",
        "_seal",
    )

    def __init__(
        self,
        *,
        verification_id: str,
        plan_id: str,
        plan_sha256: str,
        evidence_snapshot_sha256: str,
        result: str,
        report_sha256: str,
        verifier_version: str,
        sequence: int,
        nonce: str,
        signature: str,
        issued_at: str,
        _seal: bytes,
    ) -> None:
        if not isinstance(_seal, bytes) or not _verify_constructor_seal(_seal):
            raise ApprovalAuthorizationError(
                "PlanVerificationGrant cannot be instantiated outside the deterministic "
                "PlanVerificationService execution path."
            )
        object.__setattr__(self, "_verification_id", verification_id)
        object.__setattr__(self, "_plan_id", plan_id)
        object.__setattr__(self, "_plan_sha256", plan_sha256)
        object.__setattr__(self, "_evidence_snapshot_sha256", evidence_snapshot_sha256)
        object.__setattr__(self, "_result", result)
        object.__setattr__(self, "_report_sha256", report_sha256)
        object.__setattr__(self, "_verifier_version", verifier_version)
        object.__setattr__(self, "_sequence", sequence)
        object.__setattr__(self, "_nonce", nonce)
        object.__setattr__(self, "_signature", signature)
        object.__setattr__(self, "_issued_at", issued_at)
        object.__setattr__(self, "_seal", _seal)


def _build_verification_vault() -> tuple[Any, Any, Any]:
    constructor_seal = secrets.token_bytes(32)
    signing_key = secrets.token_bytes(32)
    pending: dict[str, tuple[str, str, str]] = {}
    lock = threading.RLock()

    def verify_seal(candidate: bytes) -> bool:
        return isinstance(candidate, bytes) and hmac.compare_digest(
            candidate, constructor_seal
        )

    def _signed_payload(record: PlanVerificationRecord, nonce: str, issued_at: str) -> str:
        payload = {
            "nonce": nonce,
            "issued_at": issued_at,
            "verification_id": record.verification_id,
            "sequence": record.sequence,
            "plan_id": record.plan_id,
            "plan_sha256": record.plan_sha256,
            "evidence_snapshot_sha256": record.evidence_snapshot_sha256,
            "result": record.result,
            "report_sha256": record.report_sha256,
            "verifier_version": record.verifier_version,
        }
        return hmac.new(
            signing_key,
            sha256_canonical_json(payload).encode("ascii"),
            hashlib.sha256,
        ).hexdigest()

    def issue(record: PlanVerificationRecord) -> PlanVerificationGrant:
        nonce = secrets.token_hex(24)
        issued_at = utc_now_iso()
        signature = _signed_payload(record, nonce, issued_at)
        with lock:
            pending[nonce] = (signature, record.verification_id, issued_at)
        return PlanVerificationGrant(
            verification_id=record.verification_id,
            plan_id=record.plan_id,
            plan_sha256=record.plan_sha256,
            evidence_snapshot_sha256=record.evidence_snapshot_sha256,
            result=record.result,
            report_sha256=record.report_sha256,
            verifier_version=record.verifier_version,
            sequence=record.sequence,
            nonce=nonce,
            signature=signature,
            issued_at=issued_at,
            _seal=constructor_seal,
        )

    def consume(grant: object | None, record: PlanVerificationRecord) -> None:
        if not isinstance(grant, PlanVerificationGrant):
            raise ApprovalAuthorizationError(
                "Plan verification persistence requires a valid PlanVerificationService grant."
            )
        if not verify_seal(grant._seal):
            raise ApprovalAuthorizationError("Invalid plan verification grant seal.")

        with lock:
            issued = pending.pop(grant._nonce, None)
        if issued is None:
            raise ApprovalAuthorizationError(
                "Plan verification grant is unknown, expired, or already consumed."
            )

        expected_signature = _signed_payload(record, grant._nonce, grant._issued_at)
        expected_fields = (
            grant._verification_id == record.verification_id
            and grant._sequence == record.sequence
            and grant._plan_id == record.plan_id
            and grant._plan_sha256 == record.plan_sha256
            and grant._evidence_snapshot_sha256 == record.evidence_snapshot_sha256
            and grant._result == record.result
            and grant._report_sha256 == record.report_sha256
            and grant._verifier_version == record.verifier_version
            and issued == (grant._signature, record.verification_id, grant._issued_at)
        )
        if not expected_fields or not hmac.compare_digest(
            grant._signature, expected_signature
        ):
            raise ApprovalAuthorizationError(
                "Plan verification grant does not match the exact verification attestation."
            )

    def discard(grant: PlanVerificationGrant) -> None:
        with lock:
            pending.pop(grant._nonce, None)

    def execute(
        service: PlanVerificationService,
        plan_id: str,
        conn: Any | None = None,
    ) -> PlanVerificationRecord:
        from pharmashield.storage.verification import PlanVerificationService

        if type(service) is not PlanVerificationService:
            raise ApprovalAuthorizationError(
                "Deterministic verification is restricted to the trusted "
                "PlanVerificationService implementation."
            )
        with service.db.transaction(conn) as tx:
            plan, result, report_json, verified_at = service._evaluate(plan_id, tx)
            sequence_row = tx.execute(
                "SELECT COALESCE(MAX(sequence), 0) + 1 AS next_sequence "
                "FROM plan_verifications;"
            ).fetchone()
            sequence = int(sequence_row["next_sequence"])
            record = PlanVerificationRecord(
                sequence=sequence,
                verification_id=f"verify-{uuid.uuid4().hex}",
                plan_id=plan.plan_id,
                plan_sha256=plan.plan_sha256,
                evidence_snapshot_sha256=plan.evidence_snapshot_sha256,
                verifier_version=service.verifier_version,
                result=result,
                report_json=report_json,
                report_sha256=sha256_canonical_json(report_json),
                verified_at=verified_at,
            )
            grant = issue(record)
            try:
                persisted = service.plans.record_verification(
                    record,
                    verification_grant=grant,
                    conn=tx,
                )
            finally:
                discard(grant)
            return persisted

    return verify_seal, consume, execute


_verify_constructor_seal, consume_plan_verification_grant, execute_verified_plan_verification = (
    _build_verification_vault()
)
