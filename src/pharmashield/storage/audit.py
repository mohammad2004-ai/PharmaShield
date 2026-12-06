"""Append-only SQLite audit ledger and verified JSONL projection."""

from __future__ import annotations

import json
import os
import tempfile
import uuid
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from pharmashield.domain.utils import (
    canonical_json_dumps,
    normalize_utc_iso8601,
    parse_json_object_or_array,
    sha256_canonical_json,
    validate_sha256_hex,
)
from pharmashield.exceptions import (
    AuditIntegrityError,
    AuditPersistenceError,
    DataValidationError,
)
from pharmashield.storage.connection import DatabaseManager

GENESIS_HASH = "0" * 64
EVENT_VERSION = 1


class AuditEventRecord(BaseModel):
    """Immutable event row with a canonical SHA-256 chain link."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    sequence: int = Field(ge=1)
    event_id: str
    timestamp_utc: str
    actor_id: str
    action: str
    case_id: str
    investigation_id: str
    plan_id: str
    plan_version: int = Field(ge=1)
    evidence_snapshot_sha256: str
    target_refs: dict[str, Any]
    result: str = "SUCCESS"
    error_code: str | None = None
    previous_hash: str
    event_hash: str

    @field_validator(
        "event_id", "actor_id", "action", "case_id", "investigation_id", "plan_id"
    )
    @classmethod
    def _non_empty(cls, value: str) -> str:
        if not isinstance(value, str) or not value.strip():
            raise DataValidationError("Audit event identifiers and labels must be non-empty.")
        return value.strip()

    @field_validator("timestamp_utc", mode="before")
    @classmethod
    def _timestamp(cls, value: object) -> str:
        return normalize_utc_iso8601(value)  # type: ignore[arg-type]

    @field_validator("evidence_snapshot_sha256", "previous_hash", "event_hash")
    @classmethod
    def _hash(cls, value: str) -> str:
        return validate_sha256_hex(value, field_name="audit SHA-256")

    @field_validator("target_refs")
    @classmethod
    def _target_refs_are_json(cls, value: dict[str, Any]) -> dict[str, Any]:
        # canonical_json_dumps performs strict JSON type validation.
        canonical_json_dumps(value)
        return value

    @field_validator("result")
    @classmethod
    def _success_only(cls, value: str) -> str:
        if value != "SUCCESS":
            raise DataValidationError(
                "This audit event type only records successful task creation."
            )
        return value

    @field_validator("error_code")
    @classmethod
    def _error_code_non_empty(cls, value: str | None) -> str | None:
        if value is not None and not value.strip():
            raise DataValidationError("error_code must be null or a non-empty string.")
        return value

    def hash_payload(self) -> dict[str, Any]:
        """Return the exact canonical content covered by event_hash."""
        return {
            "event_version": EVENT_VERSION,
            "sequence": self.sequence,
            "event_id": self.event_id,
            "timestamp_utc": self.timestamp_utc,
            "actor_id": self.actor_id,
            "action": self.action,
            "case_id": self.case_id,
            "investigation_id": self.investigation_id,
            "plan_id": self.plan_id,
            "plan_version": self.plan_version,
            "evidence_snapshot_sha256": self.evidence_snapshot_sha256,
            "target_refs": self.target_refs,
            "result": self.result,
            "error_code": self.error_code,
            "previous_hash": self.previous_hash,
        }

    def json_payload(self) -> dict[str, Any]:
        """Return the event payload plus its event hash for JSONL serialization."""
        return {**self.hash_payload(), "event_hash": self.event_hash}


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON object key {key!r}")
        result[key] = value
    return result


class AuditLogRepository:
    """SQLite source-of-truth ledger with a verifiable JSONL projection."""

    def __init__(self, db: DatabaseManager, audit_path: Path) -> None:
        self._db = db
        self.audit_path = Path(audit_path)

    @staticmethod
    def _from_row(row: Any) -> AuditEventRecord:
        target_refs = parse_json_object_or_array(
            row["target_refs_json"], field_name="audit_events.target_refs_json"
        )
        if not isinstance(target_refs, dict):
            raise AuditIntegrityError("Audit target_refs_json must decode to an object.")
        return AuditEventRecord(
            sequence=int(row["sequence"]),
            event_id=row["event_id"],
            timestamp_utc=row["timestamp_utc"],
            actor_id=row["actor_id"],
            action=row["action"],
            case_id=row["case_id"],
            investigation_id=row["investigation_id"],
            plan_id=row["plan_id"],
            plan_version=int(row["plan_version"]),
            evidence_snapshot_sha256=row["evidence_snapshot_sha256"],
            target_refs=target_refs,
            result=row["result"],
            error_code=row["error_code"],
            previous_hash=row["previous_hash"],
            event_hash=row["event_hash"],
        )

    def _select_events(self, conn: Any) -> list[AuditEventRecord]:
        rows = conn.execute(
            """
            SELECT sequence, event_id, timestamp_utc, actor_id, action, case_id,
                   investigation_id, plan_id, plan_version, evidence_snapshot_sha256,
                   target_refs_json, result, error_code, previous_hash, event_hash
            FROM audit_events
            ORDER BY sequence ASC;
            """
        ).fetchall()
        try:
            return [self._from_row(row) for row in rows]
        except (DataValidationError, ValidationError, ValueError, TypeError, KeyError) as exc:
            raise AuditIntegrityError(f"Persisted audit event cannot be validated: {exc}") from exc

    @staticmethod
    def _validate_chain(events: list[AuditEventRecord]) -> None:
        expected_previous = GENESIS_HASH
        expected_sequence = 1
        for event in events:
            if event.sequence != expected_sequence:
                raise AuditIntegrityError(
                    f"Audit sequence gap: expected {expected_sequence}, got {event.sequence}."
                )
            if event.previous_hash != expected_previous:
                raise AuditIntegrityError(
                    f"Audit hash-chain predecessor mismatch at sequence {event.sequence}."
                )
            computed = sha256_canonical_json(event.hash_payload())
            if computed != event.event_hash:
                raise AuditIntegrityError(
                    f"Audit event hash mismatch at sequence {event.sequence}."
                )
            expected_previous = event.event_hash
            expected_sequence += 1

    def list_events(self) -> list[AuditEventRecord]:
        with self._db.connection() as conn:
            events = self._select_events(conn)
        self._validate_chain(events)
        return events

    def append_containment_created(
        self,
        *,
        conn: Any,
        task: Any,
        case_id: str,
        investigation_id: str,
        plan_version: int,
        evidence_snapshot_sha256: str,
    ) -> AuditEventRecord:
        """Append and read back the audit event inside the task's SQLite transaction."""
        latest = conn.execute(
            "SELECT sequence, event_hash FROM audit_events ORDER BY sequence DESC LIMIT 1;"
        ).fetchone()
        sequence = int(latest["sequence"]) + 1 if latest is not None else 1
        previous_hash = str(latest["event_hash"]) if latest is not None else GENESIS_HASH
        event_base: dict[str, Any] = {
            "event_version": EVENT_VERSION,
            "sequence": sequence,
            "event_id": str(uuid.uuid4()),
            "timestamp_utc": task.created_at,
            "actor_id": task.created_by,
            "action": "CONTAINMENT_TASK_CREATED",
            "case_id": case_id,
            "investigation_id": investigation_id,
            "plan_id": task.plan_id,
            "plan_version": plan_version,
            "evidence_snapshot_sha256": evidence_snapshot_sha256,
            "target_refs": {
                "task_id": task.task_id,
                "action_key": task.action_key,
                "target_batch_id": task.target_batch_id,
                "target_facility_id": task.target_facility_id,
                "quantity_text": task.quantity_text,
                "unit": task.unit,
            },
            "result": "SUCCESS",
            "error_code": None,
            "previous_hash": previous_hash,
        }
        event = AuditEventRecord(
            **{key: value for key, value in event_base.items() if key != "event_version"},
            event_hash=sha256_canonical_json(event_base),
        )
        conn.execute(
            """
            INSERT INTO audit_events (
                sequence, event_id, timestamp_utc, actor_id, action, case_id,
                investigation_id, plan_id, plan_version, evidence_snapshot_sha256,
                target_refs_json, result, error_code, previous_hash, event_hash
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
            """,
            (
                event.sequence, event.event_id, event.timestamp_utc, event.actor_id,
                event.action, event.case_id, event.investigation_id, event.plan_id,
                event.plan_version, event.evidence_snapshot_sha256,
                canonical_json_dumps(event.target_refs), event.result, event.error_code,
                event.previous_hash, event.event_hash,
            ),
        )
        row = conn.execute(
            """
            SELECT sequence, event_id, timestamp_utc, actor_id, action, case_id,
                   investigation_id, plan_id, plan_version, evidence_snapshot_sha256,
                   target_refs_json, result, error_code, previous_hash, event_hash
            FROM audit_events WHERE sequence = ?;
            """,
            (event.sequence,),
        ).fetchone()
        if row is None:
            raise AuditPersistenceError("Audit event INSERT was not visible on read-back.")
        persisted = self._from_row(row)
        if persisted != event:
            raise AuditPersistenceError("Audit event read-back did not match the inserted event.")
        self._validate_chain(self._select_events(conn))
        return persisted

    def sync_jsonl(self) -> int:
        """Verify/reconcile the JSONL projection and read it back against SQLite.

        Concurrent task commits can advance the ledger while another process is
        projecting it. A bounded retry prevents an older snapshot from overwriting
        a newer projection or treating a legitimate newer prefix as tampering.
        """
        for _attempt in range(5):
            events = self.list_events()
            expected_lines = "".join(
                canonical_json_dumps(event.json_payload()) + "\n" for event in events
            )
            expected_bytes = expected_lines.encode("utf-8")

            try:
                self.audit_path.parent.mkdir(parents=True, exist_ok=True)
                existing = self.audit_path.read_bytes() if self.audit_path.exists() else b""
            except OSError as exc:
                raise AuditPersistenceError(
                    f"Cannot read/create audit path {self.audit_path}: {exc}"
                ) from exc

            if existing:
                if not existing.endswith(b"\n"):
                    raise AuditIntegrityError(
                        "Existing JSONL audit projection has an incomplete trailing line."
                    )
                try:
                    existing_lines = existing.decode("utf-8").splitlines()
                    existing_events: list[dict[str, Any]] = []
                    for index, line in enumerate(existing_lines, start=1):
                        parsed = json.loads(
                            line,
                            object_pairs_hook=_reject_duplicate_json_keys,
                        )
                        if not isinstance(parsed, dict):
                            raise ValueError(f"line {index} is not a JSON object")
                        existing_events.append(parsed)
                except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
                    raise AuditIntegrityError(
                        f"Existing JSONL audit projection is malformed: {exc}"
                    ) from exc

                if len(existing_events) > len(events):
                    # Another writer may have committed a later event after our first read.
                    latest_events = self.list_events()
                    if len(latest_events) > len(events):
                        continue
                    raise AuditIntegrityError(
                        "JSONL audit projection contains events absent from SQLite."
                    )
                for index, existing_event in enumerate(existing_events):
                    if existing_event != events[index].json_payload():
                        raise AuditIntegrityError(
                            f"JSONL audit projection diverges from SQLite at event {index + 1}."
                        )

            if existing != expected_bytes:
                temp_name: str | None = None
                try:
                    with tempfile.NamedTemporaryFile(
                        mode="wb",
                        prefix=f".{self.audit_path.name}.",
                        suffix=".tmp",
                        dir=self.audit_path.parent,
                        delete=False,
                    ) as handle:
                        temp_name = handle.name
                        handle.write(expected_bytes)
                        handle.flush()
                        os.fsync(handle.fileno())
                    os.replace(temp_name, self.audit_path)
                    temp_name = None
                    read_back = self.audit_path.read_bytes()
                    if read_back != expected_bytes:
                        raise AuditPersistenceError(
                            "JSONL audit projection read-back did not match "
                            "canonical SQLite ledger."
                        )
                except OSError as exc:
                    raise AuditPersistenceError(
                        f"Failed to persist/read back JSONL audit projection: {exc}"
                    ) from exc
                finally:
                    if temp_name is not None:
                        try:
                            os.unlink(temp_name)
                        except OSError:
                            pass

            try:
                final_bytes = self.audit_path.read_bytes() if self.audit_path.exists() else b""
            except OSError as exc:
                raise AuditPersistenceError(
                    f"Final JSONL audit read-back failed: {exc}"
                ) from exc
            if final_bytes != expected_bytes:
                raise AuditPersistenceError("Final JSONL audit projection verification failed.")

            # If the DB advanced during projection, immediately reconcile to its latest state.
            if self.list_events() != events:
                continue
            return len(events)

        raise AuditPersistenceError(
            "Audit ledger kept changing during JSONL projection; retry the synchronization."
        )

    def verify_jsonl_projection(self) -> int:
        """Verify SQLite hash chain and JSONL projection without modifying any files.

        Never creates directories, never writes or repairs `events.jsonl`, and fails
        explicitly on missing, truncated, malformed, extra, or divergent JSONL content.
        """
        events = self.list_events()
        expected_lines = "".join(
            canonical_json_dumps(event.json_payload()) + "\n" for event in events
        )
        expected_bytes = expected_lines.encode("utf-8")

        if not self.audit_path.exists():
            if len(events) == 0:
                return 0
            raise AuditIntegrityError(
                f"JSONL audit projection {self.audit_path} is missing while SQLite ledger "
                f"contains {len(events)} committed event(s)."
            )

        try:
            existing = self.audit_path.read_bytes()
        except OSError as exc:
            raise AuditPersistenceError(
                f"Cannot read JSONL audit projection {self.audit_path}: {exc}"
            ) from exc

        if not existing:
            if len(events) == 0:
                return 0
            raise AuditIntegrityError(
                f"JSONL audit projection {self.audit_path} is empty while SQLite ledger "
                f"contains {len(events)} committed event(s)."
            )

        if not existing.endswith(b"\n"):
            raise AuditIntegrityError(
                "Existing JSONL audit projection has an incomplete trailing line."
            )

        try:
            existing_lines = existing.decode("utf-8").splitlines()
            existing_events: list[dict[str, Any]] = []
            for index, line in enumerate(existing_lines, start=1):
                parsed = json.loads(
                    line,
                    object_pairs_hook=_reject_duplicate_json_keys,
                )
                if not isinstance(parsed, dict):
                    raise ValueError(f"line {index} is not a JSON object")
                existing_events.append(parsed)
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            raise AuditIntegrityError(
                f"Existing JSONL audit projection is malformed: {exc}"
            ) from exc

        if len(existing_events) > len(events):
            raise AuditIntegrityError(
                "JSONL audit projection contains events absent from SQLite."
            )
        if len(existing_events) < len(events):
            raise AuditIntegrityError(
                "JSONL audit projection is missing committed SQLite events "
                f"({len(existing_events)} vs {len(events)}); run storage recovery explicitly."
            )
        for index, existing_event in enumerate(existing_events):
            if existing_event != events[index].json_payload():
                raise AuditIntegrityError(
                    f"JSONL audit projection diverges from SQLite at event {index + 1}."
                )
        if existing != expected_bytes:
            raise AuditIntegrityError(
                "JSONL audit projection bytes do not match canonical SQLite ledger."
            )
        return len(events)
