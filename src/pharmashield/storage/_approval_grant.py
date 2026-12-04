"""Internal single-use capability grant binding ApprovalGateway to ApprovalRepository."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import threading

from pharmashield.domain.models import ApprovalRecord
from pharmashield.exceptions import ApprovalAuthorizationError

_PROCESS_HMAC_KEY: bytes = secrets.token_bytes(32)
_GRANT_ISSUER_SENTINEL: object = object()
_GRANT_LOCK = threading.Lock()
_PENDING_GRANTS: dict[str, str] = {}


def _compute_grant_signature(nonce: str, record: ApprovalRecord) -> str:
    payload = "|".join(
        (
            nonce,
            record.approval_id,
            record.plan_id,
            record.plan_sha256,
            record.evidence_snapshot_sha256,
            record.approver_id,
            record.decision.value,
        )
    ).encode("utf-8")
    return hmac.new(_PROCESS_HMAC_KEY, payload, hashlib.sha256).hexdigest()


class ApprovalAuthorizationGrant:
    """Opaque, single-use, process-bound proof issued solely by ApprovalGateway."""

    __slots__ = ("_nonce", "_signature")

    def __init__(self, *, nonce: str, signature: str, _issuer: object) -> None:
        if _issuer is not _GRANT_ISSUER_SENTINEL:
            raise ApprovalAuthorizationError(
                "ApprovalAuthorizationGrant cannot be instantiated outside ApprovalGateway."
            )
        object.__setattr__(self, "_nonce", nonce)
        object.__setattr__(self, "_signature", signature)

    def __setattr__(self, name: str, value: object) -> None:
        raise AttributeError("ApprovalAuthorizationGrant is immutable.")


def issue_gateway_approval_grant(record: ApprovalRecord) -> ApprovalAuthorizationGrant:
    """Mint a single-use authorization grant bound to the exact ApprovalRecord."""
    nonce = secrets.token_hex(16)
    signature = _compute_grant_signature(nonce, record)
    with _GRANT_LOCK:
        _PENDING_GRANTS[nonce] = signature
    return ApprovalAuthorizationGrant(
        nonce=nonce,
        signature=signature,
        _issuer=_GRANT_ISSUER_SENTINEL,
    )


def revoke_gateway_approval_grant(grant: ApprovalAuthorizationGrant) -> None:
    """Remove an unused grant if an operation aborts prior to consumption."""
    if isinstance(grant, ApprovalAuthorizationGrant):
        with _GRANT_LOCK:
            _PENDING_GRANTS.pop(grant._nonce, None)


def consume_gateway_approval_grant(grant: object, record: ApprovalRecord) -> None:
    """Verify and consume a gateway grant matching the exact ApprovalRecord."""
    if not isinstance(grant, ApprovalAuthorizationGrant):
        raise ApprovalAuthorizationError(
            "Direct ApprovalRepository.create() without a verified ApprovalGateway grant "
            "is forbidden; approvals must be submitted through ApprovalGateway."
        )

    with _GRANT_LOCK:
        expected_registered_sig = _PENDING_GRANTS.pop(grant._nonce, None)

    if expected_registered_sig is None:
        raise ApprovalAuthorizationError(
            "Approval authorization grant is invalid, expired, or has already been consumed."
        )

    expected_record_sig = _compute_grant_signature(grant._nonce, record)
    if not (
        hmac.compare_digest(grant._signature, expected_registered_sig)
        and hmac.compare_digest(grant._signature, expected_record_sig)
    ):
        raise ApprovalAuthorizationError(
            "Approval authorization grant does not match the submitted ApprovalRecord."
        )
