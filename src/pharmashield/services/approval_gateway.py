"""Human Approval Gateway enforcing fail-closed approver & execution authorization.

Trust-boundary separation:
1. Human Approval UI collects user intent and session metadata; it is presentation only.
2. ApprovalGateway delegates identity/permission verification to an application-level
   `ApproverAuthorizer` (default `FailClosedApproverAuthorizer`), enforces human session
   origin (`HUMAN_SESSION`), and runs `execute_verified_gateway_approval` without any
   import-order dependency or claimable issuer slot.
3. ApprovalRepository re-verifies plan integrity, verification status ('PASSED' for APPROVE),
   version freshness, and hash matching inside an atomic SQLite transaction, and requires
   a mandatory live `verify_approver` re-verification before creating containment tasks.
4. Operational SQLite (`approvals`, `containment_tasks`) and future Phase E JSONL audit logs
   persist decisions and outcomes.
"""

from __future__ import annotations

import sqlite3
from enum import StrEnum
from typing import Protocol

from pydantic import BaseModel, ConfigDict

from pharmashield.domain.models import ApprovalRecord, ApprovalRequest
from pharmashield.domain.utils import normalize_utc_iso8601, utc_now_iso
from pharmashield.exceptions import ApprovalAuthorizationError
from pharmashield.storage._approval_grant import execute_verified_gateway_approval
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

        decided_utc = (
            normalize_utc_iso8601(decided_at) if decided_at is not None else utc_now_iso()
        )
        return execute_verified_gateway_approval(
            gateway=self,
            storage=self._storage,
            request=request,
            context=context,
            decided_utc=decided_utc,
            conn=conn,
        )
