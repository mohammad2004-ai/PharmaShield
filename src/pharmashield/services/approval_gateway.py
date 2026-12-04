"""Human Approval Gateway enforcing fail-closed approver & execution authorization.

Trust-boundary separation:
1. Human Approval UI collects user intent and session metadata; it is presentation only.
2. ApprovalGateway verifies human session origin (blocking LLM/automated paths), delegates
   identity and permission verification to an application-level `ApproverAuthorizer`
   (fail-closed by default), validates plan verification status, and exercises the
   sole claimed single-use capability to persist via `ApprovalRepository`.
3. ApprovalRepository re-verifies plan integrity, verification status ('PASSED' for APPROVE),
   version freshness, and hash matching inside an atomic SQLite transaction, and requires
   a mandatory live `verify_approver` re-verification before creating containment tasks.
4. Operational SQLite (`approvals`, `containment_tasks`) and future Phase E JSONL audit logs
   persist decisions and outcomes.
"""

from __future__ import annotations

import hmac
import sqlite3
from collections.abc import Callable
from enum import StrEnum
from typing import Protocol

from pydantic import BaseModel, ConfigDict

from pharmashield.domain.enums import ApprovalDecision
from pharmashield.domain.models import (
    PLAN_VERIFICATION_PASSED_STATUS,
    ApprovalRecord,
    ApprovalRequest,
)
from pharmashield.domain.utils import normalize_utc_iso8601, utc_now_iso
from pharmashield.exceptions import ApprovalAuthorizationError, IntegrityViolationError
from pharmashield.storage._approval_grant import revoke_gateway_approval_grant
from pharmashield.storage.repositories import StorageContext


class ActorSource(StrEnum):
    """Origin classification of an actor submitting an approval decision."""

    HUMAN_SESSION = "HUMAN_SESSION"
    LLM_AGENT = "LLM_AGENT"
    AUTOMATED_SYSTEM = "AUTOMATED_SYSTEM"
    UNTRUSTED_INPUT = "UNTRUSTED_INPUT"


class ApprovalSubmissionContext(BaseModel):
    """Application-supplied session context for a human approval submission.

    Defaults to fail-closed (`actor_source=UNTRUSTED_INPUT`, `actor_id=None`).
    Must be constructed by trusted application/UI session handling, never from LLM output.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    actor_id: str | None = None
    actor_source: ActorSource = ActorSource.UNTRUSTED_INPUT
    session_id: str | None = None
    credentials_token: str | None = None


class AuthorizationCheckResult(BaseModel):
    """Explicit result returned by an ApproverAuthorizer policy check."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    authorized: bool
    reason: str


class ApproverAuthorizer(Protocol):
    """Trusted application interface verifying approver identity and permission at approval.

    Phase 1 includes `FailClosedApproverAuthorizer` by default so approvals cannot be
    authorized without wiring an authenticated application session/role provider in
    the upper application layer.
    """

    def verify_approver(
        self,
        *,
        request: ApprovalRequest,
        context: ApprovalSubmissionContext,
    ) -> AuthorizationCheckResult:
        """Return `authorized=True` only when actor identity and permission are verified."""
        ...


class ExecutionApproverVerifier(Protocol):
    """Trusted runtime verifier confirming an approver still holds active permission."""

    def is_approver_currently_authorized(self, approval: ApprovalRecord) -> bool:
        """Return exact boolean `True` only if `approval.approver_id` still holds permission."""
        ...


class FailClosedApproverAuthorizer:
    """Default fail-closed authorizer used when no application auth provider is configured."""

    def verify_approver(
        self,
        *,
        request: ApprovalRequest,
        context: ApprovalSubmissionContext,
    ) -> AuthorizationCheckResult:
        return AuthorizationCheckResult(
            authorized=False,
            reason=(
                "Fail-closed: no trusted application approver identity and permission "
                "provider is configured in Phase 1 storage foundation. Wire an authenticated "
                "application-layer ApproverAuthorizer before enabling live human approvals."
            ),
        )


class FailClosedExecutionApproverVerifier:
    """Default fail-closed verifier denying execution unless live permission is wired."""

    def is_approver_currently_authorized(self, approval: ApprovalRecord) -> bool:
        return False


def _build_gateway_persister() -> Callable[..., ApprovalRecord]:
    from pharmashield.storage._approval_grant import claim_gateway_grant_issuer

    claimed_mint = claim_gateway_grant_issuer()

    def persist_verified_approval(
        storage: StorageContext,
        record: ApprovalRecord,
        *,
        context: ApprovalSubmissionContext,
        authorized: bool,
        tx: sqlite3.Connection,
    ) -> ApprovalRecord:
        grant = claimed_mint(
            record=record,
            actor_source_value=context.actor_source.value,
            actor_id=context.actor_id,
            session_id=context.session_id,
            authorized=authorized,
        )
        try:
            return storage.approvals.create(
                record,
                authorization_grant=grant,
                conn=tx,
            )
        finally:
            revoke_gateway_approval_grant(grant)

    return persist_verified_approval


_PERSIST_VERIFIED_APPROVAL = _build_gateway_persister()


class ApprovalGateway:
    """Trusted gateway controlling creation of persisted human approval decisions."""

    def __init__(
        self,
        storage: StorageContext,
        *,
        authorizer: ApproverAuthorizer | None = None,
    ) -> None:
        self._storage = storage
        self._authorizer: ApproverAuthorizer = (
            authorizer if authorizer is not None else FailClosedApproverAuthorizer()
        )

    def submit_decision(
        self,
        request: ApprovalRequest,
        *,
        context: ApprovalSubmissionContext | None = None,
        decided_at: str | None = None,
        conn: sqlite3.Connection | None = None,
    ) -> ApprovalRecord:
        """Validate actor origin, approver permission, plan verification, and persist decision."""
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

        auth_result = self._authorizer.verify_approver(request=request, context=context)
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

        decided_utc = (
            normalize_utc_iso8601(decided_at) if decided_at is not None else utc_now_iso()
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

        with self._storage.db.transaction(conn) as tx:
            plan = self._storage.plans.get_by_id(request.plan_id, conn=tx)
            if plan is None:
                raise IntegrityViolationError(
                    f"Cannot record approval {request.approval_id!r}: "
                    f"referenced plan {request.plan_id!r} does not exist."
                )

            if (
                request.decision == ApprovalDecision.APPROVE
                and plan.verification_status != PLAN_VERIFICATION_PASSED_STATUS
            ):
                raise IntegrityViolationError(
                    f"Cannot APPROVE plan {plan.plan_id!r}: deterministic "
                    f"verification_status is {plan.verification_status!r}, "
                    f"expected {PLAN_VERIFICATION_PASSED_STATUS!r}."
                )

            return _PERSIST_VERIFIED_APPROVAL(
                self._storage,
                record,
                context=context,
                authorized=auth_result.authorized,
                tx=tx,
            )
