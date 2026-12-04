"""Closure-sealed capability broker for single-use ApprovalGateway grants.

Security boundary notes (single Python process):
- No standalone `issue_*` function or static HMAC key / sentinel exists at module scope.
- Ephemeral HMAC keys and constructor seals (`secrets.token_bytes(32)`) live inside a
  runtime closure, and the issuer capability may be claimed exactly once (intended solely
  for `ApprovalGateway` upon module initialization).
- Within the same OS process, Python cannot provide hardware/OS memory isolation against
  determined code inspecting closure cells (`__closure__`), monkeypatching objects, or
  writing SQLite directly. This mechanism enforces the application architecture boundary
  against accidental bypasses, unauthenticated callers, forged tokens, mutated grants,
  and replay attacks.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import threading
from collections.abc import Callable

from pharmashield.domain.models import ApprovalRecord
from pharmashield.domain.utils import utc_now_iso
from pharmashield.exceptions import ApprovalAuthorizationError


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
                "trusted ApprovalGateway capability channel."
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
    Callable[[object], None],
    Callable[[], Callable[..., ApprovalAuthorizationGrant]],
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

    def mint_verified_grant(
        *,
        record: ApprovalRecord,
        actor_source_value: str,
        actor_id: str | None,
        session_id: str | None,
        authorized: bool,
    ) -> ApprovalAuthorizationGrant:
        if actor_source_value != "HUMAN_SESSION":
            raise ApprovalAuthorizationError(
                "Grant issuance blocked: actor_source must be HUMAN_SESSION."
            )
        if not actor_id or not actor_id.strip():
            raise ApprovalAuthorizationError(
                "Grant issuance blocked: authenticated actor_id is required."
            )
        if not session_id or not session_id.strip():
            raise ApprovalAuthorizationError(
                "Grant issuance blocked: authenticated session_id is required."
            )
        if not hmac.compare_digest(actor_id.strip(), record.approver_id):
            raise ApprovalAuthorizationError(
                "Grant issuance blocked: actor_id does not match approver_id."
            )
        if authorized is not True:
            raise ApprovalAuthorizationError(
                "Grant issuance blocked: approver authorization did not pass."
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

        return ApprovalAuthorizationGrant(
            grant_id=grant_id,
            nonce=nonce,
            signature=signature,
            issued_at=issued_at,
            record=record,
            _seal=constructor_seal,
        )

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

    def revoke_grant(grant: object) -> None:
        if isinstance(grant, ApprovalAuthorizationGrant):
            with lock:
                pending.pop(grant._nonce, None)

    unclaimed_issuer: list[Callable[..., ApprovalAuthorizationGrant]] = [mint_verified_grant]

    def claim_issuer_once() -> Callable[..., ApprovalAuthorizationGrant]:
        with lock:
            if not unclaimed_issuer:
                raise ApprovalAuthorizationError(
                    "ApprovalGateway grant issuer capability has already been claimed "
                    "and cannot be acquired by other modules."
                )
            return unclaimed_issuer.pop()

    return verify_seal, consume_grant, revoke_grant, claim_issuer_once


(
    _verify_constructor_seal,
    consume_gateway_approval_grant,
    revoke_gateway_approval_grant,
    claim_gateway_grant_issuer,
) = _build_grant_vault()
