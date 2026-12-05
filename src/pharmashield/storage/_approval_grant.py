"""Closure-sealed capability vault enforcing trusted ApprovalGateway execution.

Security boundary notes (single Python process):
- Zero standalone `issue_*` or `claim_*` functions exist anywhere in storage.
- Importing `pharmashield.storage._approval_grant` before or after `ApprovalGateway`
  has no side effects, mutates no global claim slot, and cannot disable `ApprovalGateway`.
- No caller can obtain a grant by passing `authorized=True`; grants are created strictly
  inside a single-use, transaction-scoped closure only after validating an actual
  `ApprovalGateway` instance, `HUMAN_SESSION` origin, matching `actor_id` and `session_id`,
  `gateway._authorizer.verify_approver(...) -> authorized=True`, and `PASSED` plan status
  for `APPROVE` decisions.
- Within one OS process, Python cannot provide OS/memory isolation against code holding
  full interpreter privileges (inspecting `__closure__`, monkeypatching classes/methods,
  passing a permissive custom authorizer at composition time, or executing raw SQL on
  `sqlite3.Connection`). Hard isolation in production deployments requires running the
  approval/storage boundary in a separate OS process/account with restricted DB access.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import sqlite3
import threading
from collections.abc import Callable
from typing import TYPE_CHECKING

from pharmashield.domain.enums import ApprovalDecision
from pharmashield.domain.models import (
    PLAN_VERIFICATION_PASSED_STATUS,
    ApprovalRecord,
    ApprovalRequest,
)
from pharmashield.domain.utils import utc_now_iso
from pharmashield.exceptions import ApprovalAuthorizationError, IntegrityViolationError

if TYPE_CHECKING:
    from pharmashield.services.approval_gateway import ApprovalGateway, ApprovalSubmissionContext
    from pharmashield.storage.repositories import StorageContext


class ApprovalAuthorizationGrant:
    """Immutable, single-use grant bound to a verified ApprovalRequest & ApprovalRecord."""

    __slots__ = (
        "_approval_id",
        "_approver_id",
        "_decision",
        "_evidence_snapshot_sha256",
        "_grant_id",
        "_issued_at",
        "_nonce",
        "_plan_id",
        "_plan_sha256",
        "_seal",
        "_signature",
    )

    def __init__(
        self,
        *,
        grant_id: str,
        nonce: str,
        signature: str,
        issued_at: str,
        record: ApprovalRecord,
        _seal: bytes,
    ) -> None:
        if not isinstance(_seal, bytes) or not _verify_constructor_seal(_seal):
            raise ApprovalAuthorizationError(
                "ApprovalAuthorizationGrant cannot be instantiated directly outside the "
                "trusted ApprovalGateway execution path."
            )
        object.__setattr__(self, "_grant_id", grant_id)
        object.__setattr__(self, "_nonce", nonce)
        object.__setattr__(self, "_signature", signature)
        object.__setattr__(self, "_issued_at", issued_at)
        object.__setattr__(self, "_approval_id", record.approval_id)
        object.__setattr__(self, "_plan_id", record.plan_id)
        object.__setattr__(self, "_plan_sha256", record.plan_sha256)
        object.__setattr__(self, "_evidence_snapshot_sha256", record.evidence_snapshot_sha256)
        object.__setattr__(self, "_approver_id", record.approver_id)
        object.__setattr__(self, "_decision", record.decision.value)
        object.__setattr__(self, "_seal", _seal)

    @property
    def grant_id(self) -> str:
        return self._grant_id

    @property
    def approval_id(self) -> str:
        return self._approval_id

    @property
    def plan_id(self) -> str:
        return self._plan_id

    @property
    def plan_sha256(self) -> str:
        return self._plan_sha256

    @property
    def evidence_snapshot_sha256(self) -> str:
        return self._evidence_snapshot_sha256

    @property
    def approver_id(self) -> str:
        return self._approver_id

    @property
    def decision(self) -> str:
        return self._decision

    @property
    def issued_at(self) -> str:
        return self._issued_at

    def __setattr__(self, name: str, value: object) -> None:
        raise AttributeError("ApprovalAuthorizationGrant is immutable.")

    def __delattr__(self, name: str) -> None:
        raise AttributeError("ApprovalAuthorizationGrant is immutable.")


def _build_grant_vault() -> tuple[
    Callable[[bytes], bool],
    Callable[[object, ApprovalRecord], str],
    Callable[..., ApprovalRecord],
]:
    runtime_hmac_key: bytes = secrets.token_bytes(32)
    constructor_seal: bytes = secrets.token_bytes(32)
    lock = threading.Lock()
    pending: dict[str, tuple[str, str]] = {}

    def verify_seal(candidate: bytes) -> bool:
        return hmac.compare_digest(candidate, constructor_seal)

    def sign_fields(
        *,
        grant_id: str,
        nonce: str,
        issued_at: str,
        approval_id: str,
        plan_id: str,
        plan_sha256: str,
        evidence_snapshot_sha256: str,
        approver_id: str,
        decision: str,
    ) -> str:
        payload = "|".join(
            (
                grant_id,
                nonce,
                issued_at,
                approval_id,
                plan_id,
                plan_sha256,
                evidence_snapshot_sha256,
                approver_id,
                decision,
            )
        ).encode("utf-8")
        return hmac.new(runtime_hmac_key, payload, hashlib.sha256).hexdigest()

    def consume_grant(grant: object, record: ApprovalRecord) -> str:
        if not isinstance(grant, ApprovalAuthorizationGrant):
            raise ApprovalAuthorizationError(
                "Direct ApprovalRepository.create() without a verified ApprovalGateway grant "
                "is forbidden; approvals must be submitted through ApprovalGateway."
            )

        with lock:
            entry = pending.pop(grant._nonce, None)

        if entry is None:
            raise ApprovalAuthorizationError(
                "Approval authorization grant is invalid, forged, or has already been consumed."
            )

        registered_sig, registered_issued_at = entry
        if not hmac.compare_digest(grant._seal, constructor_seal):
            raise ApprovalAuthorizationError(
                "Approval authorization grant carries an invalid runtime seal."
            )

        exposed_sig = sign_fields(
            grant_id=grant.grant_id,
            nonce=grant._nonce,
            issued_at=grant.issued_at,
            approval_id=grant.approval_id,
            plan_id=grant.plan_id,
            plan_sha256=grant.plan_sha256,
            evidence_snapshot_sha256=grant.evidence_snapshot_sha256,
            approver_id=grant.approver_id,
            decision=grant.decision,
        )
        record_sig = sign_fields(
            grant_id=grant.grant_id,
            nonce=grant._nonce,
            issued_at=registered_issued_at,
            approval_id=record.approval_id,
            plan_id=record.plan_id,
            plan_sha256=record.plan_sha256,
            evidence_snapshot_sha256=record.evidence_snapshot_sha256,
            approver_id=record.approver_id,
            decision=record.decision.value,
        )
        if not (
            hmac.compare_digest(grant._signature, registered_sig)
            and hmac.compare_digest(grant._signature, exposed_sig)
            and hmac.compare_digest(grant._signature, record_sig)
        ):
            raise ApprovalAuthorizationError(
                "Approval authorization grant does not match the submitted ApprovalRecord "
                "or was modified after issuance."
            )
        return registered_issued_at

    def execute_verified_gateway_approval(
        *,
        gateway: ApprovalGateway,
        storage: StorageContext,
        request: ApprovalRequest,
        context: ApprovalSubmissionContext | None,
        decided_utc: str,
        conn: sqlite3.Connection | None = None,
    ) -> ApprovalRecord:
        from pharmashield.services.approval_gateway import (
            ActorSource,
            ApprovalGateway,
            ApprovalSubmissionContext,
            AuthorizationCheckResult,
        )

        if not isinstance(gateway, ApprovalGateway):
            raise ApprovalAuthorizationError(
                "Approval persistence is restricted to verified ApprovalGateway instances."
            )
        if not isinstance(request, ApprovalRequest):
            raise ApprovalAuthorizationError(
                "Approval submission requires a validated ApprovalRequest instance."
            )
        if context is None or not isinstance(context, ApprovalSubmissionContext):
            raise ApprovalAuthorizationError(
                "Missing trusted ApprovalSubmissionContext; fail-closed rejection."
            )
        if context.actor_source != ActorSource.HUMAN_SESSION:
            raise ApprovalAuthorizationError(
                f"Untrusted actor_source {context.actor_source.value!r} cannot submit "
                "approvals; only an authenticated HUMAN_SESSION is permitted."
            )
        if not context.actor_id or not context.actor_id.strip():
            raise ApprovalAuthorizationError(
                "Authenticated context.actor_id is missing; cannot authorize approval."
            )
        if not context.session_id or not context.session_id.strip():
            raise ApprovalAuthorizationError(
                "Authenticated context.session_id is missing; cannot authorize approval."
            )
        if not hmac.compare_digest(context.actor_id.strip(), request.approver_id):
            raise ApprovalAuthorizationError(
                f"Authenticated session actor {context.actor_id!r} does not match "
                f"requested approver_id {request.approver_id!r}."
            )

        auth_result = gateway._authorizer.verify_approver(request=request, context=context)
        if (
            not isinstance(auth_result, AuthorizationCheckResult)
            or auth_result.authorized is not True
        ):
            reason = (
                auth_result.reason
                if isinstance(auth_result, AuthorizationCheckResult)
                else "Invalid authorizer response."
            )
            raise ApprovalAuthorizationError(
                f"Approver {request.approver_id!r} is not authorized: {reason}"
            )

        record = ApprovalRecord(
            approval_id=request.approval_id,
            plan_id=request.plan_id,
            plan_sha256=request.plan_sha256,
            evidence_snapshot_sha256=request.evidence_snapshot_sha256,
            approver_id=request.approver_id,
            decision=request.decision,
            reason=request.reason,
            decided_at=decided_utc,
            invalidated_at=None,
        )

        with storage.db.transaction(conn) as tx:
            plan = storage.plans.get_by_id(request.plan_id, conn=tx)
            if plan is None:
                raise IntegrityViolationError(
                    f"Cannot record approval {request.approval_id!r}: "
                    f"referenced plan {request.plan_id!r} does not exist."
                )

            if request.decision == ApprovalDecision.APPROVE:
                if (
                    request.plan_sha256 != plan.plan_sha256
                    or request.evidence_snapshot_sha256 != plan.evidence_snapshot_sha256
                ):
                    raise IntegrityViolationError(
                        f"Approval request hashes do not match current plan {plan.plan_id!r}."
                    )
                if not storage.plans.has_current_passed_verification(plan, conn=tx):
                    raise IntegrityViolationError(
                        f"Cannot APPROVE plan {plan.plan_id!r}: verification_status="
                        f"{plan.verification_status!r}; a matching latest PASSED verification "
                        "attestation is required for the current plan/evidence hashes."
                    )

            grant_id = f"grant-{secrets.token_hex(12)}"
            nonce = secrets.token_hex(16)
            issued_at = utc_now_iso()
            signature = sign_fields(
                grant_id=grant_id,
                nonce=nonce,
                issued_at=issued_at,
                approval_id=record.approval_id,
                plan_id=record.plan_id,
                plan_sha256=record.plan_sha256,
                evidence_snapshot_sha256=record.evidence_snapshot_sha256,
                approver_id=record.approver_id,
                decision=record.decision.value,
            )
            with lock:
                pending[nonce] = (signature, issued_at)

            grant = ApprovalAuthorizationGrant(
                grant_id=grant_id,
                nonce=nonce,
                signature=signature,
                issued_at=issued_at,
                record=record,
                _seal=constructor_seal,
            )
            try:
                return storage.approvals.create(
                    record,
                    authorization_grant=grant,
                    conn=tx,
                )
            finally:
                with lock:
                    pending.pop(nonce, None)

    return verify_seal, consume_grant, execute_verified_gateway_approval


(
    _verify_constructor_seal,
    consume_gateway_approval_grant,
    execute_verified_gateway_approval,
) = _build_grant_vault()
