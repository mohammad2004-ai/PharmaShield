"""Hash-chained JSONL lifecycle audit log complementing the SQLite containment ledger."""

from __future__ import annotations

import json
import os
import threading
import uuid
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from pharmashield.domain.utils import (
    canonical_json_dumps,
    normalize_utc_iso8601,
    sha256_canonical_json,
    utc_now_iso,
    validate_sha256_hex,
)
from pharmashield.exceptions import AuditIntegrityError, AuditPersistenceError

GENESIS_HASH = "0" * 64
_SENSITIVE_KEY_FRAGMENTS = ("secret", "password", "token", "credential")


def _sanitize_details(details: dict[str, Any]) -> dict[str, Any]:
    sanitized: dict[str, Any] = {}
    for key, value in details.items():
        lowered = str(key).lower()
        if any(fragment in lowered for fragment in _SENSITIVE_KEY_FRAGMENTS):
            sanitized[key] = "[REDACTED]"
        elif isinstance(value, dict):
            sanitized[key] = _sanitize_details(value)
        else:
            sanitized[key] = value
    canonical_json_dumps(sanitized)
    return sanitized


class LifecycleAuditEvent(BaseModel):
    """One immutable hash-chained application lifecycle event."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    sequence: int = Field(ge=1)
    event_id: str
    timestamp_utc: str
    actor_id: str
    event_type: str
    case_id: str | None = None
    investigation_id: str | None = None
    plan_id: str | None = None
    evidence_snapshot_sha256: str | None = None
    details: dict[str, Any] = Field(default_factory=dict)
    previous_hash: str
    event_hash: str

    @field_validator("event_id", "actor_id", "event_type")
    @classmethod
    def _non_empty(cls, value: str) -> str:
        if not isinstance(value, str) or not value.strip():
            raise ValueError("Lifecycle audit fields must be non-empty.")
        return value.strip()

    @field_validator("timestamp_utc", mode="before")
    @classmethod
    def _validate_ts(cls, value: object) -> str:
        return normalize_utc_iso8601(value)  # type: ignore[arg-type]

    @field_validator("previous_hash", "event_hash")
    @classmethod
    def _validate_hash(cls, value: str) -> str:
        return validate_sha256_hex(value, field_name="lifecycle_audit_sha256")

    def hash_payload(self) -> dict[str, Any]:
        return {
            "sequence": self.sequence,
            "event_id": self.event_id,
            "timestamp_utc": self.timestamp_utc,
            "actor_id": self.actor_id,
            "event_type": self.event_type,
            "case_id": self.case_id,
            "investigation_id": self.investigation_id,
            "plan_id": self.plan_id,
            "evidence_snapshot_sha256": self.evidence_snapshot_sha256,
            "details": self.details,
            "previous_hash": self.previous_hash,
        }


class LifecycleAuditLog:
    """Append-only, hash-chained JSONL lifecycle audit log (bounded local tamper-evidence)."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self._lock = threading.Lock()

    def _read_and_validate(self) -> list[LifecycleAuditEvent]:
        if not self.path.exists():
            return []
        try:
            raw = self.path.read_bytes()
        except OSError as exc:
            raise AuditPersistenceError(f"Cannot read lifecycle audit log: {exc}") from exc
        if not raw:
            return []
        if not raw.endswith(b"\n"):
            raise AuditIntegrityError("Lifecycle audit log has an incomplete trailing line.")
        events: list[LifecycleAuditEvent] = []
        expected_previous = GENESIS_HASH
        expected_sequence = 1
        for line_no, line in enumerate(raw.decode("utf-8").splitlines(), start=1):
            try:
                payload = json.loads(line)
                event = LifecycleAuditEvent.model_validate(payload)
            except (ValueError, ValidationError) as exc:
                raise AuditIntegrityError(
                    f"Lifecycle audit log corrupted at line {line_no}: {exc}"
                ) from exc
            if event.sequence != expected_sequence:
                raise AuditIntegrityError(
                    f"Lifecycle audit sequence gap at line {line_no}: "
                    f"expected {expected_sequence}, got {event.sequence}."
                )
            if event.previous_hash != expected_previous:
                raise AuditIntegrityError(
                    f"Lifecycle audit hash-chain mismatch at sequence {event.sequence}."
                )
            computed = sha256_canonical_json(event.hash_payload())
            if computed != event.event_hash:
                raise AuditIntegrityError(
                    f"Lifecycle audit event hash mismatch at sequence {event.sequence}."
                )
            expected_previous = event.event_hash
            expected_sequence += 1
            events.append(event)
        return events

    def record(
        self,
        *,
        event_type: str,
        actor_id: str = "system",
        case_id: str | None = None,
        investigation_id: str | None = None,
        plan_id: str | None = None,
        evidence_snapshot_sha256: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> LifecycleAuditEvent:
        clean_details = _sanitize_details(details or {})
        with self._lock:
            existing = self._read_and_validate()
            sequence = len(existing) + 1
            previous_hash = existing[-1].event_hash if existing else GENESIS_HASH
            base = {
                "sequence": sequence,
                "event_id": str(uuid.uuid4()),
                "timestamp_utc": utc_now_iso(),
                "actor_id": actor_id,
                "event_type": event_type,
                "case_id": case_id,
                "investigation_id": investigation_id,
                "plan_id": plan_id,
                "evidence_snapshot_sha256": evidence_snapshot_sha256,
                "details": clean_details,
                "previous_hash": previous_hash,
            }
            event = LifecycleAuditEvent(**base, event_hash=sha256_canonical_json(base))
            try:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                line = (canonical_json_dumps(event.model_dump(mode="json")) + "\n").encode("utf-8")
                fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
                try:
                    os.write(fd, line)
                    os.fsync(fd)
                finally:
                    os.close(fd)
            except OSError as exc:
                raise AuditPersistenceError(
                    f"Failed to append lifecycle audit event: {exc}"
                ) from exc
            return event

    def list_events(self, *, case_id: str | None = None) -> list[LifecycleAuditEvent]:
        with self._lock:
            events = self._read_and_validate()
        if case_id is None:
            return events
        return [event for event in events if event.case_id == case_id]
