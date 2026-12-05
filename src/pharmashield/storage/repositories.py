"""SQLite repository layer isolating operational persistence from services/UI/agents."""

from __future__ import annotations

import hmac
import sqlite3
from collections.abc import Callable
from typing import Protocol, TypeVar

from pharmashield.config import StorageConfig
from pharmashield.domain.enums import ApprovalDecision, CaseStatus, TaskStatus, ToolStatus
from pharmashield.domain.models import (
    PLAN_VERIFICATION_PASSED_STATUS,
    ApprovalRecord,
    CaseRecord,
    ContainmentTaskRecord,
    EvidenceRecord,
    InvestigationRecord,
    PlanRecord,
    PlanVerificationRecord,
    SourceDocumentRecord,
    ToolInvocationRecord,
    compute_evidence_snapshot_sha256,
    verify_containment_action_evidence,
    verify_containment_task_matches_plan,
)
from pharmashield.domain.utils import (
    normalize_utc_iso8601,
    sha256_text,
    utc_now_iso,
    validate_sha256_hex,
)
from pharmashield.exceptions import (
    ApprovalAuthorizationError,
    AuditPersistenceError,
    DataValidationError,
    DuplicateRecordError,
    IntegrityViolationError,
    RecordNotFoundError,
    StorageError,
)
from pharmashield.storage._approval_grant import consume_gateway_approval_grant
from pharmashield.storage._verification_grant import consume_plan_verification_grant
from pharmashield.storage.audit import AuditLogRepository
from pharmashield.storage.connection import DatabaseManager
from pharmashield.storage.migrations import MigrationRunner

ModelT = TypeVar("ModelT")


class _ExecutionApproverVerifier(Protocol):
    def is_approver_currently_authorized(self, approval: ApprovalRecord) -> bool: ...


LiveApproverVerifier = Callable[[ApprovalRecord], bool] | _ExecutionApproverVerifier


def _resolve_live_approver_checker(verify_approver: object) -> Callable[[ApprovalRecord], bool]:
    """Validate that a non-None live approver verification provider was supplied."""
    if verify_approver is None:
        raise ApprovalAuthorizationError(
            "Fail-closed: live approver re-verification (verify_approver) is mandatory "
            "before creating containment tasks and cannot be None."
        )
    method = getattr(verify_approver, "is_approver_currently_authorized", None)
    if callable(method):
        return method
    if callable(verify_approver):
        return verify_approver
    raise ApprovalAuthorizationError(
        "Invalid verify_approver provider: expected a callable or ExecutionApproverVerifier."
    )


def _evaluate_live_approver(
    checker: Callable[[ApprovalRecord], bool],
    approval: ApprovalRecord,
) -> None:
    """Invoke the live approver verifier inside the transaction and fail closed."""
    try:
        authorized = checker(approval)
    except ApprovalAuthorizationError:
        raise
    except Exception as exc:
        raise ApprovalAuthorizationError(
            f"Live approver re-verification failed with error for "
            f"{approval.approver_id!r}: {exc}"
        ) from exc
    if authorized is not True:
        raise ApprovalAuthorizationError(
            f"Cannot create containment task: approver {approval.approver_id!r} "
            f"failed live execution-time authorization check."
        )


def _translate_sqlite_error(exc: sqlite3.Error, *, context: str) -> StorageError:
    message = str(exc)
    lowered = message.lower()
    if isinstance(exc, sqlite3.IntegrityError):
        if "unique constraint failed" in lowered or "primary key" in lowered:
            return DuplicateRecordError(f"{context}: {message}")
        return IntegrityViolationError(f"{context}: {message}")
    return StorageError(f"{context}: {message}")


def _invalidate_case_approvals(
    tx: sqlite3.Connection,
    case_id: str,
    invalidated_at: str,
) -> None:
    """Invalidate active approvals for all plans under a case when evidence changes."""
    tx.execute(
        """
        UPDATE approvals
        SET invalidated_at = ?
        WHERE invalidated_at IS NULL
          AND plan_id IN (
              SELECT p.plan_id
              FROM plans AS p
              INNER JOIN investigations AS i ON i.investigation_id = p.investigation_id
              WHERE i.case_id = ?
          );
        """,
        (invalidated_at, case_id),
    )


def _rebuild_case_evidence_snapshot_sha256(tx: sqlite3.Connection, case_id: str) -> str:
    """Reconstruct and hash the live canonical evidence snapshot from SQLite rows."""
    case_row = tx.execute(
        "SELECT case_id FROM cases WHERE case_id = ?;",
        (case_id,),
    ).fetchone()
    if case_row is None:
        raise IntegrityViolationError(
            f"Cannot rebuild evidence snapshot: case {case_id!r} does not exist."
        )

    doc_rows = tx.execute(
        """
        SELECT document_id, case_id, source_type, source_uri, filename,
               sha256, media_type, imported_at, metadata_json
        FROM source_documents
        WHERE case_id = ?
        ORDER BY document_id ASC;
        """,
        (case_id,),
    ).fetchall()
    ev_rows = tx.execute(
        """
        SELECT evidence_id, case_id, document_id, record_type,
               original_payload_json, normalized_payload_json, provenance_json, created_at
        FROM evidence_records
        WHERE case_id = ?
        ORDER BY evidence_id ASC;
        """,
        (case_id,),
    ).fetchall()

    try:
        docs = [SourceDocumentRepository._from_row(row) for row in doc_rows]
        evs = [EvidenceRecordRepository._from_row(row) for row in ev_rows]
        return compute_evidence_snapshot_sha256(
            case_id=case_id,
            source_documents=docs,
            evidence_records=evs,
        )
    except DataValidationError as exc:
        raise IntegrityViolationError(
            f"Failed to rebuild authoritative evidence snapshot for case {case_id!r}: {exc}"
        ) from exc


class BaseRepository:
    """Shared SQLite execution and error-translation helpers for repositories."""

    def __init__(self, db_manager: DatabaseManager) -> None:
        self._db = db_manager

    def _fetch_one(
        self,
        sql: str,
        params: tuple[object, ...],
        mapper: Callable[[sqlite3.Row], ModelT],
        *,
        conn: sqlite3.Connection | None = None,
    ) -> ModelT | None:
        if conn is not None:
            row = conn.execute(sql, params).fetchone()
            return mapper(row) if row is not None else None
        with self._db.connection() as owned_conn:
            row = owned_conn.execute(sql, params).fetchone()
            return mapper(row) if row is not None else None

    def _fetch_all(
        self,
        sql: str,
        params: tuple[object, ...],
        mapper: Callable[[sqlite3.Row], ModelT],
        *,
        conn: sqlite3.Connection | None = None,
    ) -> list[ModelT]:
        if conn is not None:
            rows = conn.execute(sql, params).fetchall()
            return [mapper(row) for row in rows]
        with self._db.connection() as owned_conn:
            rows = owned_conn.execute(sql, params).fetchall()
            return [mapper(row) for row in rows]

    def _execute_write(
        self,
        sql: str,
        params: tuple[object, ...],
        *,
        context: str,
        conn: sqlite3.Connection | None = None,
    ) -> int:
        try:
            with self._db.transaction(conn) as tx:
                cursor = tx.execute(sql, params)
                return cursor.rowcount
        except sqlite3.Error as exc:
            raise _translate_sqlite_error(exc, context=context) from exc


class CaseRepository(BaseRepository):
    """Persistence operations for `cases`."""

    @staticmethod
    def _from_row(row: sqlite3.Row) -> CaseRecord:
        return CaseRecord(
            case_id=row["case_id"],
            title=row["title"],
            recall_source_id=row["recall_source_id"],
            status=CaseStatus(row["status"]),
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

    def create(
        self,
        record: CaseRecord,
        *,
        conn: sqlite3.Connection | None = None,
    ) -> CaseRecord:
        """Insert a new case record."""
        self._execute_write(
            """
            INSERT INTO cases (case_id, title, recall_source_id, status, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?);
            """,
            (
                record.case_id,
                record.title,
                record.recall_source_id,
                record.status.value,
                record.created_at,
                record.updated_at,
            ),
            context=f"create case {record.case_id!r}",
            conn=conn,
        )
        return record

    def get_by_id(
        self,
        case_id: str,
        *,
        conn: sqlite3.Connection | None = None,
    ) -> CaseRecord | None:
        """Fetch a case by primary key."""
        return self._fetch_one(
            """
            SELECT case_id, title, recall_source_id, status, created_at, updated_at
            FROM cases
            WHERE case_id = ?;
            """,
            (case_id,),
            self._from_row,
            conn=conn,
        )

    def list_all(self, *, conn: sqlite3.Connection | None = None) -> list[CaseRecord]:
        """Return all cases ordered by creation time."""
        return self._fetch_all(
            """
            SELECT case_id, title, recall_source_id, status, created_at, updated_at
            FROM cases
            ORDER BY created_at ASC, case_id ASC;
            """,
            (),
            self._from_row,
            conn=conn,
        )

    def update_status(
        self,
        case_id: str,
        status: CaseStatus,
        *,
        updated_at: str | None = None,
        conn: sqlite3.Connection | None = None,
    ) -> CaseRecord:
        """Update case lifecycle status and updated_at timestamp."""
        validated_status = CaseStatus(status)
        ts = normalize_utc_iso8601(updated_at) if updated_at is not None else utc_now_iso()
        with self._db.transaction(conn) as tx:
            rowcount = self._execute_write(
                """
                UPDATE cases
                SET status = ?, updated_at = ?
                WHERE case_id = ?;
                """,
                (validated_status.value, ts, case_id),
                context=f"update case status {case_id!r}",
                conn=tx,
            )
            if rowcount == 0:
                raise RecordNotFoundError(f"Case {case_id!r} was not found.")
            updated = self.get_by_id(case_id, conn=tx)
            assert updated is not None
            return updated

    def update_recall_source(
        self,
        case_id: str,
        recall_source_id: str | None,
        *,
        updated_at: str | None = None,
        conn: sqlite3.Connection | None = None,
    ) -> CaseRecord:
        """Bind or update a case's recall_source_id."""
        if recall_source_id is not None and not recall_source_id.strip():
            raise DataValidationError("recall_source_id must not be blank.")
        cleaned = recall_source_id.strip() if recall_source_id is not None else None
        ts = normalize_utc_iso8601(updated_at) if updated_at is not None else utc_now_iso()
        with self._db.transaction(conn) as tx:
            rowcount = self._execute_write(
                """
                UPDATE cases
                SET recall_source_id = ?, updated_at = ?
                WHERE case_id = ?;
                """,
                (cleaned, ts, case_id),
                context=f"update case recall_source_id {case_id!r}",
                conn=tx,
            )
            if rowcount == 0:
                raise RecordNotFoundError(f"Case {case_id!r} was not found.")
            updated = self.get_by_id(case_id, conn=tx)
            assert updated is not None
            return updated


class SourceDocumentRepository(BaseRepository):
    """Persistence operations for `source_documents`."""

    @staticmethod
    def _from_row(row: sqlite3.Row) -> SourceDocumentRecord:
        return SourceDocumentRecord(
            document_id=row["document_id"],
            case_id=row["case_id"],
            source_type=row["source_type"],
            source_uri=row["source_uri"],
            filename=row["filename"],
            sha256=row["sha256"],
            media_type=row["media_type"],
            imported_at=row["imported_at"],
            metadata_json=row["metadata_json"],
        )

    def create(
        self,
        record: SourceDocumentRecord,
        *,
        conn: sqlite3.Connection | None = None,
    ) -> SourceDocumentRecord:
        """Persist source document metadata and invalidate active case approvals."""
        with self._db.transaction(conn) as tx:
            self._execute_write(
                """
                INSERT INTO source_documents (
                    document_id, case_id, source_type, source_uri, filename,
                    sha256, media_type, imported_at, metadata_json
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    record.document_id,
                    record.case_id,
                    record.source_type,
                    record.source_uri,
                    record.filename,
                    record.sha256,
                    record.media_type,
                    record.imported_at,
                    record.metadata_json,
                ),
                context=f"create source_document {record.document_id!r}",
                conn=tx,
            )
            _invalidate_case_approvals(tx, record.case_id, utc_now_iso())
        return record

    def get_by_id(
        self,
        document_id: str,
        *,
        conn: sqlite3.Connection | None = None,
    ) -> SourceDocumentRecord | None:
        """Fetch a source document by primary key."""
        return self._fetch_one(
            """
            SELECT document_id, case_id, source_type, source_uri, filename,
                   sha256, media_type, imported_at, metadata_json
            FROM source_documents
            WHERE document_id = ?;
            """,
            (document_id,),
            self._from_row,
            conn=conn,
        )

    def compute_case_evidence_snapshot_sha256(
        self,
        case_id: str,
        *,
        conn: sqlite3.Connection | None = None,
    ) -> str:
        """Compute canonical SHA-256 of all persisted source documents and evidence for a case."""
        if conn is not None:
            return _rebuild_case_evidence_snapshot_sha256(conn, case_id)
        with self._db.connection() as owned_conn:
            return _rebuild_case_evidence_snapshot_sha256(owned_conn, case_id)

    def get_by_case_and_sha256(
        self,
        case_id: str,
        sha256: str,
        *,
        conn: sqlite3.Connection | None = None,
    ) -> SourceDocumentRecord | None:
        """Find a source document in a case by its SHA-256 digest."""
        normalized_sha = validate_sha256_hex(sha256, field_name="sha256")
        return self._fetch_one(
            """
            SELECT document_id, case_id, source_type, source_uri, filename,
                   sha256, media_type, imported_at, metadata_json
            FROM source_documents
            WHERE case_id = ? AND sha256 = ?
            ORDER BY imported_at ASC, document_id ASC
            LIMIT 1;
            """,
            (case_id, normalized_sha),
            self._from_row,
            conn=conn,
        )

    def list_by_case(
        self,
        case_id: str,
        *,
        conn: sqlite3.Connection | None = None,
    ) -> list[SourceDocumentRecord]:
        """List all source documents linked to a case."""
        return self._fetch_all(
            """
            SELECT document_id, case_id, source_type, source_uri, filename,
                   sha256, media_type, imported_at, metadata_json
            FROM source_documents
            WHERE case_id = ?
            ORDER BY imported_at ASC, document_id ASC;
            """,
            (case_id,),
            self._from_row,
            conn=conn,
        )


class EvidenceRecordRepository(BaseRepository):
    """Persistence operations for `evidence_records`."""

    @staticmethod
    def _from_row(row: sqlite3.Row) -> EvidenceRecord:
        return EvidenceRecord(
            evidence_id=row["evidence_id"],
            case_id=row["case_id"],
            document_id=row["document_id"],
            record_type=row["record_type"],
            original_payload_json=row["original_payload_json"],
            normalized_payload_json=row["normalized_payload_json"],
            provenance_json=row["provenance_json"],
            created_at=row["created_at"],
        )

    def create(
        self,
        record: EvidenceRecord,
        *,
        conn: sqlite3.Connection | None = None,
    ) -> EvidenceRecord:
        """Insert an evidence record and invalidate any active approvals on the case."""
        with self._db.transaction(conn) as tx:
            self._execute_write(
                """
                INSERT INTO evidence_records (
                    evidence_id, case_id, document_id, record_type,
                    original_payload_json, normalized_payload_json, provenance_json, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    record.evidence_id,
                    record.case_id,
                    record.document_id,
                    record.record_type,
                    record.original_payload_json,
                    record.normalized_payload_json,
                    record.provenance_json,
                    record.created_at,
                ),
                context=f"create evidence_record {record.evidence_id!r}",
                conn=tx,
            )
            _invalidate_case_approvals(tx, record.case_id, utc_now_iso())
        return record

    def get_by_id(
        self,
        evidence_id: str,
        *,
        conn: sqlite3.Connection | None = None,
    ) -> EvidenceRecord | None:
        """Fetch an evidence record by primary key."""
        return self._fetch_one(
            """
            SELECT evidence_id, case_id, document_id, record_type,
                   original_payload_json, normalized_payload_json, provenance_json, created_at
            FROM evidence_records
            WHERE evidence_id = ?;
            """,
            (evidence_id,),
            self._from_row,
            conn=conn,
        )

    def list_by_case(
        self,
        case_id: str,
        *,
        record_type: str | None = None,
        conn: sqlite3.Connection | None = None,
    ) -> list[EvidenceRecord]:
        """List evidence records for a case, optionally filtered by record_type."""
        if record_type is not None:
            return self._fetch_all(
                """
                SELECT evidence_id, case_id, document_id, record_type,
                       original_payload_json, normalized_payload_json, provenance_json, created_at
                FROM evidence_records
                WHERE case_id = ? AND record_type = ?
                ORDER BY created_at ASC, evidence_id ASC;
                """,
                (case_id, record_type),
                self._from_row,
                conn=conn,
            )
        return self._fetch_all(
            """
            SELECT evidence_id, case_id, document_id, record_type,
                   original_payload_json, normalized_payload_json, provenance_json, created_at
            FROM evidence_records
            WHERE case_id = ?
            ORDER BY created_at ASC, evidence_id ASC;
            """,
            (case_id,),
            self._from_row,
            conn=conn,
        )

    def list_by_document(
        self,
        document_id: str,
        *,
        conn: sqlite3.Connection | None = None,
    ) -> list[EvidenceRecord]:
        """List evidence records extracted from a specific source document."""
        return self._fetch_all(
            """
            SELECT evidence_id, case_id, document_id, record_type,
                   original_payload_json, normalized_payload_json, provenance_json, created_at
            FROM evidence_records
            WHERE document_id = ?
            ORDER BY created_at ASC, evidence_id ASC;
            """,
            (document_id,),
            self._from_row,
            conn=conn,
        )

    def compute_case_evidence_snapshot_sha256(
        self,
        case_id: str,
        *,
        conn: sqlite3.Connection | None = None,
    ) -> str:
        """Compute canonical SHA-256 of all persisted source documents and evidence for a case."""
        if conn is not None:
            return _rebuild_case_evidence_snapshot_sha256(conn, case_id)
        with self._db.connection() as owned_conn:
            return _rebuild_case_evidence_snapshot_sha256(owned_conn, case_id)


class InvestigationRepository(BaseRepository):
    """Persistence operations for `investigations`."""

    @staticmethod
    def _from_row(row: sqlite3.Row) -> InvestigationRecord:
        return InvestigationRecord(
            investigation_id=row["investigation_id"],
            case_id=row["case_id"],
            status=row["status"],
            graph_thread_id=row["graph_thread_id"],
            state_version=int(row["state_version"]),
            state_json=row["state_json"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

    def create(
        self,
        record: InvestigationRecord,
        *,
        conn: sqlite3.Connection | None = None,
    ) -> InvestigationRecord:
        """Create a new investigation row."""
        self._execute_write(
            """
            INSERT INTO investigations (
                investigation_id, case_id, status, graph_thread_id,
                state_version, state_json, created_at, updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?);
            """,
            (
                record.investigation_id,
                record.case_id,
                record.status,
                record.graph_thread_id,
                record.state_version,
                record.state_json,
                record.created_at,
                record.updated_at,
            ),
            context=f"create investigation {record.investigation_id!r}",
            conn=conn,
        )
        return record

    def get_by_id(
        self,
        investigation_id: str,
        *,
        conn: sqlite3.Connection | None = None,
    ) -> InvestigationRecord | None:
        """Fetch an investigation by primary key."""
        return self._fetch_one(
            """
            SELECT investigation_id, case_id, status, graph_thread_id,
                   state_version, state_json, created_at, updated_at
            FROM investigations
            WHERE investigation_id = ?;
            """,
            (investigation_id,),
            self._from_row,
            conn=conn,
        )

    def get_by_thread_id(
        self,
        graph_thread_id: str,
        *,
        conn: sqlite3.Connection | None = None,
    ) -> InvestigationRecord | None:
        """Fetch an investigation by its unique LangGraph thread ID."""
        return self._fetch_one(
            """
            SELECT investigation_id, case_id, status, graph_thread_id,
                   state_version, state_json, created_at, updated_at
            FROM investigations
            WHERE graph_thread_id = ?;
            """,
            (graph_thread_id,),
            self._from_row,
            conn=conn,
        )

    def list_by_case(
        self,
        case_id: str,
        *,
        conn: sqlite3.Connection | None = None,
    ) -> list[InvestigationRecord]:
        """List all investigations belonging to a case."""
        return self._fetch_all(
            """
            SELECT investigation_id, case_id, status, graph_thread_id,
                   state_version, state_json, created_at, updated_at
            FROM investigations
            WHERE case_id = ?
            ORDER BY created_at ASC, investigation_id ASC;
            """,
            (case_id,),
            self._from_row,
            conn=conn,
        )

    def update_state(
        self,
        investigation_id: str,
        *,
        status: str,
        state_version: int,
        state_json: str,
        expected_version: int | None = None,
        updated_at: str | None = None,
        conn: sqlite3.Connection | None = None,
    ) -> InvestigationRecord:
        """Update investigation status, version, and serialized state atomically."""
        if not status.strip():
            raise DataValidationError("status must be a non-empty string.")
        if state_version < 0:
            raise DataValidationError("state_version must be >= 0.")
        ts = normalize_utc_iso8601(updated_at) if updated_at is not None else utc_now_iso()

        # Validate state_json via InvestigationRecord model rules before writing.
        with self._db.transaction(conn) as tx:
            existing = self.get_by_id(investigation_id, conn=tx)
            if existing is None:
                raise RecordNotFoundError(f"Investigation {investigation_id!r} was not found.")
            if expected_version is not None and existing.state_version != expected_version:
                raise IntegrityViolationError(
                    f"Optimistic version mismatch for investigation {investigation_id!r}: "
                    f"expected {expected_version}, found {existing.state_version}."
                )
            validated = InvestigationRecord(
                investigation_id=existing.investigation_id,
                case_id=existing.case_id,
                status=status,
                graph_thread_id=existing.graph_thread_id,
                state_version=state_version,
                state_json=state_json,
                created_at=existing.created_at,
                updated_at=ts,
            )
            self._execute_write(
                """
                UPDATE investigations
                SET status = ?, state_version = ?, state_json = ?, updated_at = ?
                WHERE investigation_id = ?;
                """,
                (
                    validated.status,
                    validated.state_version,
                    validated.state_json,
                    validated.updated_at,
                    investigation_id,
                ),
                context=f"update investigation {investigation_id!r}",
                conn=tx,
            )
            return validated


class PlanRepository(BaseRepository):
    """Persistence operations for `plans`."""

    @staticmethod
    def _from_row(row: sqlite3.Row) -> PlanRecord:
        return PlanRecord(
            plan_id=row["plan_id"],
            investigation_id=row["investigation_id"],
            version=int(row["version"]),
            plan_json=row["plan_json"],
            evidence_snapshot_sha256=row["evidence_snapshot_sha256"],
            plan_sha256=row["plan_sha256"],
            verification_status=row["verification_status"],
            created_at=row["created_at"],
        )

    def create(
        self,
        record: PlanRecord,
        *,
        conn: sqlite3.Connection | None = None,
    ) -> PlanRecord:
        """Persist a response plan; initial verification status may never be PASSED."""
        if record.verification_status == PLAN_VERIFICATION_PASSED_STATUS:
            raise IntegrityViolationError(
                "A plan cannot be created as PASSED. Persist it as PENDING, then call "
                "StorageContext.verification.verify_plan() to run deterministic checks."
            )
        with self._db.transaction(conn) as tx:
            self._execute_write(
                """
                INSERT INTO plans (
                    plan_id, investigation_id, version, plan_json,
                    evidence_snapshot_sha256, plan_sha256, verification_status, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    record.plan_id,
                    record.investigation_id,
                    record.version,
                    record.plan_json,
                    record.evidence_snapshot_sha256,
                    record.plan_sha256,
                    record.verification_status,
                    record.created_at,
                ),
                context=f"create plan {record.plan_id!r}",
                conn=tx,
            )
            tx.execute(
                """
                UPDATE approvals
                SET invalidated_at = ?
                WHERE invalidated_at IS NULL
                  AND plan_id IN (
                      SELECT plan_id
                      FROM plans
                      WHERE investigation_id = ? AND version < ?
                  );
                """,
                (utc_now_iso(), record.investigation_id, record.version),
            )
        return record

    @staticmethod
    def _verification_from_row(row: sqlite3.Row) -> PlanVerificationRecord:
        return PlanVerificationRecord(
            sequence=int(row["sequence"]),
            verification_id=row["verification_id"],
            plan_id=row["plan_id"],
            plan_sha256=row["plan_sha256"],
            evidence_snapshot_sha256=row["evidence_snapshot_sha256"],
            verifier_version=row["verifier_version"],
            result=row["result"],
            report_json=row["report_json"],
            report_sha256=row["report_sha256"],
            verified_at=row["verified_at"],
        )

    def get_latest_verification_for_plan(
        self,
        plan_id: str,
        *,
        conn: sqlite3.Connection | None = None,
    ) -> PlanVerificationRecord | None:
        """Return the latest immutable deterministic verification attestation."""
        return self._fetch_one(
            """
            SELECT sequence, verification_id, plan_id, plan_sha256,
                   evidence_snapshot_sha256, verifier_version, result,
                   report_json, report_sha256, verified_at
            FROM plan_verifications
            WHERE plan_id = ?
            ORDER BY sequence DESC
            LIMIT 1;
            """,
            (plan_id,),
            self._verification_from_row,
            conn=conn,
        )

    def has_current_passed_verification(
        self,
        plan: PlanRecord,
        *,
        conn: sqlite3.Connection | None = None,
    ) -> bool:
        """Require latest PASS attestation to bind the exact current plan/evidence hashes."""
        latest = self.get_latest_verification_for_plan(plan.plan_id, conn=conn)
        return bool(
            plan.verification_status == PLAN_VERIFICATION_PASSED_STATUS
            and latest is not None
            and latest.result == PLAN_VERIFICATION_PASSED_STATUS
            and latest.plan_sha256 == plan.plan_sha256
            and latest.evidence_snapshot_sha256 == plan.evidence_snapshot_sha256
        )

    def record_verification(
        self,
        record: PlanVerificationRecord,
        *,
        verification_grant: object | None = None,
        conn: sqlite3.Connection | None = None,
    ) -> PlanVerificationRecord:
        """Persist an immutable verification result using the sealed verifier capability."""
        consume_plan_verification_grant(verification_grant, record)
        with self._db.transaction(conn) as tx:
            plan = self.get_by_id(record.plan_id, conn=tx)
            if plan is None:
                raise IntegrityViolationError(
                    f"Cannot record verification: plan {record.plan_id!r} does not exist."
                )
            if (
                plan.plan_sha256 != record.plan_sha256
                or plan.evidence_snapshot_sha256 != record.evidence_snapshot_sha256
            ):
                raise IntegrityViolationError(
                    "Verification attestation hashes do not match the current persisted plan."
                )
            latest_row = tx.execute(
                "SELECT COALESCE(MAX(sequence), 0) AS max_sequence FROM plan_verifications;"
            ).fetchone()
            expected_sequence = int(latest_row["max_sequence"]) + 1
            if record.sequence != expected_sequence:
                raise IntegrityViolationError(
                    f"Verification sequence mismatch: expected {expected_sequence}, "
                    f"got {record.sequence}."
                )

            self._execute_write(
                """
                INSERT INTO plan_verifications (
                    sequence, verification_id, plan_id, plan_sha256,
                    evidence_snapshot_sha256, verifier_version, result,
                    report_json, report_sha256, verified_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    record.sequence,
                    record.verification_id,
                    record.plan_id,
                    record.plan_sha256,
                    record.evidence_snapshot_sha256,
                    record.verifier_version,
                    record.result,
                    record.report_json,
                    record.report_sha256,
                    record.verified_at,
                ),
                context=f"record plan verification {record.verification_id!r}",
                conn=tx,
            )

            self._execute_write(
                "UPDATE plans SET verification_status = ? WHERE plan_id = ?;",
                (record.result, record.plan_id),
                context=f"apply verification result to plan {record.plan_id!r}",
                conn=tx,
            )
            if record.result != PLAN_VERIFICATION_PASSED_STATUS:
                tx.execute(
                    """
                    UPDATE approvals
                    SET invalidated_at = ?
                    WHERE plan_id = ? AND invalidated_at IS NULL;
                    """,
                    (record.verified_at, record.plan_id),
                )

            row = tx.execute(
                """
                SELECT sequence, verification_id, plan_id, plan_sha256,
                       evidence_snapshot_sha256, verifier_version, result,
                       report_json, report_sha256, verified_at
                FROM plan_verifications
                WHERE verification_id = ?;
                """,
                (record.verification_id,),
            ).fetchone()
            if row is None:
                raise IntegrityViolationError(
                    "Plan verification record was not visible after transactional INSERT."
                )
            persisted = self._verification_from_row(row)
            if persisted != record:
                raise IntegrityViolationError(
                    "Plan verification record read-back did not match inserted values."
                )
            return persisted

    def get_by_id(
        self,
        plan_id: str,
        *,
        conn: sqlite3.Connection | None = None,
    ) -> PlanRecord | None:
        """Fetch a plan by primary key."""
        return self._fetch_one(
            """
            SELECT plan_id, investigation_id, version, plan_json,
                   evidence_snapshot_sha256, plan_sha256, verification_status, created_at
            FROM plans
            WHERE plan_id = ?;
            """,
            (plan_id,),
            self._from_row,
            conn=conn,
        )

    def get_by_investigation_and_version(
        self,
        investigation_id: str,
        version: int,
        *,
        conn: sqlite3.Connection | None = None,
    ) -> PlanRecord | None:
        """Fetch a plan by (investigation_id, version)."""
        return self._fetch_one(
            """
            SELECT plan_id, investigation_id, version, plan_json,
                   evidence_snapshot_sha256, plan_sha256, verification_status, created_at
            FROM plans
            WHERE investigation_id = ? AND version = ?;
            """,
            (investigation_id, version),
            self._from_row,
            conn=conn,
        )

    def get_latest_for_investigation(
        self,
        investigation_id: str,
        *,
        conn: sqlite3.Connection | None = None,
    ) -> PlanRecord | None:
        """Fetch the highest-version plan for an investigation."""
        return self._fetch_one(
            """
            SELECT plan_id, investigation_id, version, plan_json,
                   evidence_snapshot_sha256, plan_sha256, verification_status, created_at
            FROM plans
            WHERE investigation_id = ?
            ORDER BY version DESC
            LIMIT 1;
            """,
            (investigation_id,),
            self._from_row,
            conn=conn,
        )

    def list_by_investigation(
        self,
        investigation_id: str,
        *,
        conn: sqlite3.Connection | None = None,
    ) -> list[PlanRecord]:
        """List all plan versions for an investigation."""
        return self._fetch_all(
            """
            SELECT plan_id, investigation_id, version, plan_json,
                   evidence_snapshot_sha256, plan_sha256, verification_status, created_at
            FROM plans
            WHERE investigation_id = ?
            ORDER BY version ASC;
            """,
            (investigation_id,),
            self._from_row,
            conn=conn,
        )

    def update_verification_status(
        self,
        plan_id: str,
        verification_status: str,
        *,
        conn: sqlite3.Connection | None = None,
    ) -> PlanRecord:
        """Update deterministic verification_status on an existing plan."""
        if not verification_status.strip():
            raise DataValidationError("verification_status must be non-empty.")
        cleaned = verification_status.strip()
        if cleaned == PLAN_VERIFICATION_PASSED_STATUS:
            raise IntegrityViolationError(
                "PASSED cannot be assigned directly. Use the trusted deterministic "
                "PlanVerificationService to create a matching verification attestation."
            )
        with self._db.transaction(conn) as tx:
            rowcount = self._execute_write(
                """
                UPDATE plans
                SET verification_status = ?
                WHERE plan_id = ?;
                """,
                (cleaned, plan_id),
                context=f"update plan verification_status {plan_id!r}",
                conn=tx,
            )
            if rowcount == 0:
                raise RecordNotFoundError(f"Plan {plan_id!r} was not found.")
            if cleaned != PLAN_VERIFICATION_PASSED_STATUS:
                tx.execute(
                    """
                    UPDATE approvals
                    SET invalidated_at = ?
                    WHERE plan_id = ? AND invalidated_at IS NULL;
                    """,
                    (utc_now_iso(), plan_id),
                )
            updated = self.get_by_id(plan_id, conn=tx)
            assert updated is not None
            return updated


class ApprovalRepository(BaseRepository):
    """Persistence operations for `approvals`."""

    @staticmethod
    def _from_row(row: sqlite3.Row) -> ApprovalRecord:
        return ApprovalRecord(
            approval_id=row["approval_id"],
            plan_id=row["plan_id"],
            plan_sha256=row["plan_sha256"],
            evidence_snapshot_sha256=row["evidence_snapshot_sha256"],
            approver_id=row["approver_id"],
            decision=ApprovalDecision(row["decision"]),
            reason=row["reason"],
            decided_at=row["decided_at"],
            invalidated_at=row["invalidated_at"],
        )

    def create(
        self,
        record: ApprovalRecord,
        *,
        authorization_grant: object | None = None,
        conn: sqlite3.Connection | None = None,
    ) -> ApprovalRecord:
        """Persist a human approval decision only with a verified ApprovalGateway grant.

        Direct calls bypassing ApprovalGateway fail closed. APPROVE decisions also
        require the referenced plan's deterministic verification_status to be 'PASSED'.
        """
        grant_issued_at = consume_gateway_approval_grant(authorization_grant, record)
        with self._db.transaction(conn) as tx:
            plan_row = tx.execute(
                """
                SELECT plan_id, investigation_id, version, plan_json,
                       evidence_snapshot_sha256, plan_sha256, verification_status, created_at
                FROM plans
                WHERE plan_id = ?;
                """,
                (record.plan_id,),
            ).fetchone()
            if plan_row is None:
                raise IntegrityViolationError(
                    f"Cannot record approval {record.approval_id!r}: "
                    f"referenced plan {record.plan_id!r} does not exist."
                )
            try:
                plan = PlanRepository._from_row(plan_row)
            except DataValidationError as exc:
                raise IntegrityViolationError(
                    f"Referenced plan {record.plan_id!r} failed integrity verification: {exc}"
                ) from exc

            max_row = tx.execute(
                """
                SELECT MAX(version) AS max_version
                FROM plans
                WHERE investigation_id = ?;
                """,
                (plan.investigation_id,),
            ).fetchone()
            if max_row is not None and max_row["max_version"] is not None:
                if plan.version < int(max_row["max_version"]):
                    raise IntegrityViolationError(
                        f"Cannot approve superseded plan {plan.plan_id!r} "
                        f"(version {plan.version} < latest {int(max_row['max_version'])})."
                    )

            if record.decision == ApprovalDecision.APPROVE:
                if not PlanRepository(self._db).has_current_passed_verification(plan, conn=tx):
                    raise IntegrityViolationError(
                        f"Cannot record APPROVE for plan {plan.plan_id!r}: the latest "
                        "deterministic verification attestation is missing, failed, or "
                        "does not match the current plan/evidence hashes."
                    )

            if (
                not hmac.compare_digest(plan.plan_sha256, record.plan_sha256)
                or not hmac.compare_digest(
                    plan.evidence_snapshot_sha256, record.evidence_snapshot_sha256
                )
            ):
                raise IntegrityViolationError(
                    f"Approval {record.approval_id!r} hashes do not match plan {record.plan_id!r}."
                )

            inv_row = tx.execute(
                """
                SELECT case_id
                FROM investigations
                WHERE investigation_id = ?;
                """,
                (plan.investigation_id,),
            ).fetchone()
            if inv_row is None:
                raise IntegrityViolationError(
                    f"Investigation {plan.investigation_id!r} for plan {record.plan_id!r} "
                    "not found."
                )

            case_id = str(inv_row["case_id"])
            if record.decision == ApprovalDecision.APPROVE:
                rebuilt_evidence_sha = _rebuild_case_evidence_snapshot_sha256(tx, case_id)
                if not hmac.compare_digest(
                    rebuilt_evidence_sha, plan.evidence_snapshot_sha256
                ) or not hmac.compare_digest(
                    rebuilt_evidence_sha, record.evidence_snapshot_sha256
                ):
                    raise IntegrityViolationError(
                        f"Cannot record APPROVE for plan {record.plan_id!r}: live rebuilt "
                        f"evidence snapshot hash ({rebuilt_evidence_sha}) does not match "
                        "plan/approval evidence_snapshot_sha256."
                    )

            stale_ev = tx.execute(
                """
                SELECT evidence_id
                FROM evidence_records
                WHERE case_id = ? AND (created_at > ? OR created_at > ?)
                LIMIT 1;
                """,
                (case_id, record.decided_at, grant_issued_at),
            ).fetchone()
            if stale_ev is not None:
                raise IntegrityViolationError(
                    f"Cannot record approval {record.approval_id!r}: case evidence "
                    f"{stale_ev['evidence_id']!r} changed after approval grant issuance."
                )
            stale_doc = tx.execute(
                """
                SELECT document_id
                FROM source_documents
                WHERE case_id = ? AND (imported_at > ? OR imported_at > ?)
                LIMIT 1;
                """,
                (case_id, record.decided_at, grant_issued_at),
            ).fetchone()
            if stale_doc is not None:
                raise IntegrityViolationError(
                    f"Cannot record approval {record.approval_id!r}: source document "
                    f"{stale_doc['document_id']!r} changed after approval grant issuance."
                )

            tx.execute(
                """
                UPDATE approvals
                SET invalidated_at = ?
                WHERE plan_id = ? AND invalidated_at IS NULL;
                """,
                (record.decided_at, record.plan_id),
            )

            self._execute_write(
                """
                INSERT INTO approvals (
                    approval_id, plan_id, plan_sha256, evidence_snapshot_sha256,
                    approver_id, decision, reason, decided_at, invalidated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    record.approval_id,
                    record.plan_id,
                    record.plan_sha256,
                    record.evidence_snapshot_sha256,
                    record.approver_id,
                    record.decision.value,
                    record.reason,
                    record.decided_at,
                    record.invalidated_at,
                ),
                context=f"create approval {record.approval_id!r}",
                conn=tx,
            )
        return record

    def get_by_id(
        self,
        approval_id: str,
        *,
        conn: sqlite3.Connection | None = None,
    ) -> ApprovalRecord | None:
        """Fetch an approval by primary key."""
        return self._fetch_one(
            """
            SELECT approval_id, plan_id, plan_sha256, evidence_snapshot_sha256,
                   approver_id, decision, reason, decided_at, invalidated_at
            FROM approvals
            WHERE approval_id = ?;
            """,
            (approval_id,),
            self._from_row,
            conn=conn,
        )

    def list_by_plan(
        self,
        plan_id: str,
        *,
        conn: sqlite3.Connection | None = None,
    ) -> list[ApprovalRecord]:
        """List all approvals recorded for a plan ordered by decision timestamp."""
        return self._fetch_all(
            """
            SELECT approval_id, plan_id, plan_sha256, evidence_snapshot_sha256,
                   approver_id, decision, reason, decided_at, invalidated_at
            FROM approvals
            WHERE plan_id = ?
            ORDER BY decided_at ASC, approval_id ASC;
            """,
            (plan_id,),
            self._from_row,
            conn=conn,
        )

    def get_active_for_plan(
        self,
        plan_id: str,
        *,
        conn: sqlite3.Connection | None = None,
    ) -> ApprovalRecord | None:
        """Fetch the latest non-invalidated approval record for a plan, if present.

        WARNING: A non-None return value is NOT authorization to execute actions.
        Its decision may be REJECT or REQUEST_MORE_EVIDENCE, and plan/evidence
        freshness must still be verified via `verify_execution_approval`.
        """
        return self._fetch_one(
            """
            SELECT approval_id, plan_id, plan_sha256, evidence_snapshot_sha256,
                   approver_id, decision, reason, decided_at, invalidated_at
            FROM approvals
            WHERE plan_id = ? AND invalidated_at IS NULL
            ORDER BY decided_at DESC, rowid DESC
            LIMIT 1;
            """,
            (plan_id,),
            self._from_row,
            conn=conn,
        )

    def verify_execution_approval(
        self,
        plan_id: str,
        *,
        verify_approver: LiveApproverVerifier | None = None,
        task: ContainmentTaskRecord | None = None,
        conn: sqlite3.Connection | None = None,
    ) -> ApprovalRecord:
        """Verify `plan_id` checks, active APPROVE, rebuilt evidence hash, and action match.

        Fails closed when `verify_approver` is None or does not return exact `True`.
        Rebuilds the canonical evidence snapshot from live DB rows and matches any
        supplied `ContainmentTaskRecord` against an approved action in `plan_json` inside
        one atomic SQLite transaction.
        """
        checker = _resolve_live_approver_checker(verify_approver)
        with self._db.transaction(conn) as tx:
            plan_row = tx.execute(
                """
                SELECT plan_id, investigation_id, version, plan_json,
                       evidence_snapshot_sha256, plan_sha256, verification_status, created_at
                FROM plans
                WHERE plan_id = ?;
                """,
                (plan_id,),
            ).fetchone()
            if plan_row is None:
                raise IntegrityViolationError(
                    f"Cannot create containment task: plan {plan_id!r} does not exist."
                )

            try:
                plan = PlanRepository._from_row(plan_row)
            except DataValidationError as exc:
                raise IntegrityViolationError(
                    f"Cannot create containment task: plan {plan_id!r} failed integrity check: "
                    f"{exc}"
                ) from exc

            if not PlanRepository(self._db).has_current_passed_verification(plan, conn=tx):
                raise IntegrityViolationError(
                    f"Cannot create containment task: plan {plan_id!r} verification_status="
                    f"{plan.verification_status!r}; 'PASSED' is required and must be backed "
                    "by the latest matching verification attestation."
                )

            computed_plan_sha = sha256_text(plan.plan_json)
            if not hmac.compare_digest(plan.plan_sha256, computed_plan_sha):
                raise IntegrityViolationError(
                    f"Cannot create containment task: plan {plan_id!r} hash mismatch."
                )

            max_ver_row = tx.execute(
                """
                SELECT MAX(version) AS max_version
                FROM plans
                WHERE investigation_id = ?;
                """,
                (plan.investigation_id,),
            ).fetchone()
            if max_ver_row is not None and max_ver_row["max_version"] is not None:
                max_version = int(max_ver_row["max_version"])
                if plan.version < max_version:
                    raise IntegrityViolationError(
                        f"Cannot create containment task: plan {plan_id!r} (version "
                        f"{plan.version}) is superseded by plan version {max_version}."
                    )

            approval = self.get_active_for_plan(plan.plan_id, conn=tx)
            if approval is None:
                invalidated_row = tx.execute(
                    """
                    SELECT approval_id
                    FROM approvals
                    WHERE plan_id = ? AND invalidated_at IS NOT NULL
                    ORDER BY decided_at DESC, rowid DESC
                    LIMIT 1;
                    """,
                    (plan.plan_id,),
                ).fetchone()
                if invalidated_row is not None:
                    raise IntegrityViolationError(
                        f"Cannot create containment task: approval for plan {plan_id!r} "
                        f"({invalidated_row['approval_id']!r}) has been invalidated."
                    )
                raise IntegrityViolationError(
                    f"Cannot create containment task: no active approval exists for "
                    f"plan {plan_id!r}."
                )

            if approval.decision != ApprovalDecision.APPROVE:
                raise IntegrityViolationError(
                    f"Cannot create containment task: approval {approval.approval_id!r} for "
                    f"plan {plan_id!r} has decision {approval.decision.value!r}; explicit "
                    "'APPROVE' is required."
                )

            if approval.invalidated_at is not None:
                raise IntegrityViolationError(
                    f"Cannot create containment task: approval {approval.approval_id!r} "
                    "is invalidated."
                )

            if not hmac.compare_digest(approval.plan_id, plan.plan_id):
                raise IntegrityViolationError(
                    f"Approval {approval.approval_id!r} is bound to another plan."
                )

            if not hmac.compare_digest(approval.plan_sha256, plan.plan_sha256):
                raise IntegrityViolationError(
                    f"Cannot create containment task: approval {approval.approval_id!r} "
                    f"plan_sha256 does not match plan {plan_id!r}."
                )

            if not hmac.compare_digest(
                approval.evidence_snapshot_sha256, plan.evidence_snapshot_sha256
            ):
                raise IntegrityViolationError(
                    f"Cannot create containment task: approval {approval.approval_id!r} "
                    f"evidence_snapshot_sha256 does not match plan {plan_id!r}."
                )

            inv_row = tx.execute(
                """
                SELECT case_id
                FROM investigations
                WHERE investigation_id = ?;
                """,
                (plan.investigation_id,),
            ).fetchone()
            if inv_row is None:
                raise IntegrityViolationError(
                    f"Investigation {plan.investigation_id!r} for plan {plan_id!r} not found."
                )

            case_id = str(inv_row["case_id"])
            newer_evidence = tx.execute(
                """
                SELECT evidence_id
                FROM evidence_records
                WHERE case_id = ? AND created_at > ?
                LIMIT 1;
                """,
                (case_id, approval.decided_at),
            ).fetchone()
            if newer_evidence is not None:
                raise IntegrityViolationError(
                    f"Cannot create containment task: evidence {newer_evidence['evidence_id']!r} "
                    f"was added after approval {approval.approval_id!r}; re-approval is required."
                )

            newer_doc = tx.execute(
                """
                SELECT document_id
                FROM source_documents
                WHERE case_id = ? AND imported_at > ?
                LIMIT 1;
                """,
                (case_id, approval.decided_at),
            ).fetchone()
            if newer_doc is not None:
                raise IntegrityViolationError(
                    f"Cannot create containment task: source document "
                    f"{newer_doc['document_id']!r} was imported after approval "
                    f"{approval.approval_id!r}; re-approval is required."
                )

            rebuilt_evidence_sha = _rebuild_case_evidence_snapshot_sha256(tx, case_id)
            if not hmac.compare_digest(
                rebuilt_evidence_sha, plan.evidence_snapshot_sha256
            ) or not hmac.compare_digest(
                rebuilt_evidence_sha, approval.evidence_snapshot_sha256
            ):
                raise IntegrityViolationError(
                    f"Cannot create containment task: rebuilt case evidence snapshot hash "
                    f"({rebuilt_evidence_sha}) does not match approved plan/approval snapshot."
                )

            if task is not None:
                try:
                    matched_action = verify_containment_task_matches_plan(plan, task)
                    evidence_rows = tx.execute(
                        """
                        SELECT evidence_id, case_id, document_id, record_type,
                               original_payload_json, normalized_payload_json,
                               provenance_json, created_at
                        FROM evidence_records
                        WHERE case_id = ?
                        ORDER BY evidence_id ASC;
                        """,
                        (case_id,),
                    ).fetchall()
                    document_rows = tx.execute(
                        """
                        SELECT document_id, case_id, source_type, source_uri, filename,
                               sha256, media_type, imported_at, metadata_json
                        FROM source_documents
                        WHERE case_id = ?
                        ORDER BY document_id ASC;
                        """,
                        (case_id,),
                    ).fetchall()
                    verify_containment_action_evidence(
                        matched_action,
                        case_id=case_id,
                        evidence_records=[
                            EvidenceRecordRepository._from_row(row) for row in evidence_rows
                        ],
                        source_documents=[
                            SourceDocumentRepository._from_row(row) for row in document_rows
                        ],
                    )
                except DataValidationError as exc:
                    raise IntegrityViolationError(
                        "Cannot create containment task: provenance/action validation "
                        f"failed: {exc}"
                    ) from exc

            _evaluate_live_approver(checker, approval)

            return approval

    def invalidate(
        self,
        approval_id: str,
        *,
        invalidated_at: str | None = None,
        conn: sqlite3.Connection | None = None,
    ) -> ApprovalRecord:
        """Mark an existing approval as invalidated at the given UTC timestamp."""
        ts = normalize_utc_iso8601(invalidated_at) if invalidated_at is not None else utc_now_iso()
        with self._db.transaction(conn) as tx:
            rowcount = self._execute_write(
                """
                UPDATE approvals
                SET invalidated_at = ?
                WHERE approval_id = ?;
                """,
                (ts, approval_id),
                context=f"invalidate approval {approval_id!r}",
                conn=tx,
            )
            if rowcount == 0:
                raise RecordNotFoundError(f"Approval {approval_id!r} was not found.")
            updated = self.get_by_id(approval_id, conn=tx)
            assert updated is not None
            return updated


class ContainmentTaskRepository(BaseRepository):
    """Persistence operations for `containment_tasks`."""

    def __init__(
        self,
        db_manager: DatabaseManager,
        audit_logs: AuditLogRepository,
    ) -> None:
        super().__init__(db_manager)
        self._audit_logs = audit_logs

    @staticmethod
    def _from_row(row: sqlite3.Row) -> ContainmentTaskRecord:
        return ContainmentTaskRecord(
            task_id=row["task_id"],
            plan_id=row["plan_id"],
            action_key=row["action_key"],
            target_batch_id=row["target_batch_id"],
            target_facility_id=row["target_facility_id"],
            quantity_text=row["quantity_text"],
            unit=row["unit"],
            status=TaskStatus(row["status"]),
            created_at=row["created_at"],
            created_by=row["created_by"],
        )

    def create(
        self,
        record: ContainmentTaskRecord,
        *,
        verify_approver: LiveApproverVerifier | None = None,
        conn: sqlite3.Connection | None = None,
    ) -> ContainmentTaskRecord:
        """Persist task + immutable audit event atomically, then verify the JSONL projection.

        When a caller supplies an outer transaction, JSONL synchronization is deferred
        until the caller commits; task and audit row participate in that outer transaction.
        """
        checker = _resolve_live_approver_checker(verify_approver)
        approvals = ApprovalRepository(self._db)
        owns_transaction = conn is None
        if owns_transaction:
            # Repair a recoverable projection before accepting another execution attempt.
            self._audit_logs.sync_jsonl()
        persisted_task: ContainmentTaskRecord | None = None

        with self._db.transaction(conn) as tx:
            approvals.verify_execution_approval(
                record.plan_id,
                verify_approver=checker,
                task=record,
                conn=tx,
            )
            self._execute_write(
                """
                INSERT INTO containment_tasks (
                    task_id, plan_id, action_key, target_batch_id, target_facility_id,
                    quantity_text, unit, status, created_at, created_by
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    record.task_id,
                    record.plan_id,
                    record.action_key,
                    record.target_batch_id,
                    record.target_facility_id,
                    record.quantity_text,
                    record.unit,
                    record.status.value,
                    record.created_at,
                    record.created_by,
                ),
                context=f"create containment_task {record.task_id!r}",
                conn=tx,
            )

            persisted_task = self.get_by_id(record.task_id, conn=tx)
            if persisted_task is None or persisted_task != record:
                raise AuditPersistenceError(
                    "Containment task INSERT was not verified by transactional read-back."
                )

            context_row = tx.execute(
                """
                SELECT p.version, p.evidence_snapshot_sha256,
                       i.case_id, i.investigation_id
                FROM plans AS p
                INNER JOIN investigations AS i
                    ON i.investigation_id = p.investigation_id
                WHERE p.plan_id = ?;
                """,
                (record.plan_id,),
            ).fetchone()
            if context_row is None:
                raise IntegrityViolationError(
                    f"Cannot audit containment task {record.task_id!r}: plan context is missing."
                )

            self._audit_logs.append_containment_created(
                conn=tx,
                task=persisted_task,
                case_id=str(context_row["case_id"]),
                investigation_id=str(context_row["investigation_id"]),
                plan_version=int(context_row["version"]),
                evidence_snapshot_sha256=str(context_row["evidence_snapshot_sha256"]),
            )

        assert persisted_task is not None
        if owns_transaction:
            # Failure here does not undo the already-committed task + SQLite audit row.
            # It raises to the caller, and the projection can be rebuilt from the ledger.
            self._audit_logs.sync_jsonl()
            events = self._audit_logs.list_events()
            if not any(
                event.target_refs.get("task_id") == persisted_task.task_id
                for event in events
            ):
                raise AuditPersistenceError(
                    "The corresponding audit event was absent during final verification."
                )
        return persisted_task

    def get_by_id(
        self,
        task_id: str,
        *,
        conn: sqlite3.Connection | None = None,
    ) -> ContainmentTaskRecord | None:
        """Fetch a containment task by primary key."""
        return self._fetch_one(
            """
            SELECT task_id, plan_id, action_key, target_batch_id, target_facility_id,
                   quantity_text, unit, status, created_at, created_by
            FROM containment_tasks
            WHERE task_id = ?;
            """,
            (task_id,),
            self._from_row,
            conn=conn,
        )

    def get_by_action_key(
        self,
        action_key: str,
        *,
        conn: sqlite3.Connection | None = None,
    ) -> ContainmentTaskRecord | None:
        """Fetch a containment task by its idempotency action_key."""
        return self._fetch_one(
            """
            SELECT task_id, plan_id, action_key, target_batch_id, target_facility_id,
                   quantity_text, unit, status, created_at, created_by
            FROM containment_tasks
            WHERE action_key = ?;
            """,
            (action_key,),
            self._from_row,
            conn=conn,
        )

    def list_by_plan(
        self,
        plan_id: str,
        *,
        conn: sqlite3.Connection | None = None,
    ) -> list[ContainmentTaskRecord]:
        """List all containment tasks linked to a plan."""
        return self._fetch_all(
            """
            SELECT task_id, plan_id, action_key, target_batch_id, target_facility_id,
                   quantity_text, unit, status, created_at, created_by
            FROM containment_tasks
            WHERE plan_id = ?
            ORDER BY created_at ASC, task_id ASC;
            """,
            (plan_id,),
            self._from_row,
            conn=conn,
        )

    def update_status(
        self,
        task_id: str,
        status: TaskStatus,
        *,
        conn: sqlite3.Connection | None = None,
    ) -> ContainmentTaskRecord:
        """Update containment task execution status."""
        validated_status = TaskStatus(status)
        with self._db.transaction(conn) as tx:
            rowcount = self._execute_write(
                """
                UPDATE containment_tasks
                SET status = ?
                WHERE task_id = ?;
                """,
                (validated_status.value, task_id),
                context=f"update containment_task status {task_id!r}",
                conn=tx,
            )
            if rowcount == 0:
                raise RecordNotFoundError(f"ContainmentTask {task_id!r} was not found.")
            updated = self.get_by_id(task_id, conn=tx)
            assert updated is not None
            return updated


class ToolInvocationRepository(BaseRepository):
    """Persistence operations for `tool_invocations`."""

    @staticmethod
    def _from_row(row: sqlite3.Row) -> ToolInvocationRecord:
        return ToolInvocationRecord(
            invocation_id=row["invocation_id"],
            investigation_id=row["investigation_id"],
            tool_name=row["tool_name"],
            input_sha256=row["input_sha256"],
            output_sha256=row["output_sha256"],
            status=ToolStatus(row["status"]),
            started_at=row["started_at"],
            finished_at=row["finished_at"],
            error_code=row["error_code"],
        )

    def create(
        self,
        record: ToolInvocationRecord,
        *,
        conn: sqlite3.Connection | None = None,
    ) -> ToolInvocationRecord:
        """Record the start or full record of a tool invocation."""
        self._execute_write(
            """
            INSERT INTO tool_invocations (
                invocation_id, investigation_id, tool_name, input_sha256,
                output_sha256, status, started_at, finished_at, error_code
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);
            """,
            (
                record.invocation_id,
                record.investigation_id,
                record.tool_name,
                record.input_sha256,
                record.output_sha256,
                record.status.value,
                record.started_at,
                record.finished_at,
                record.error_code,
            ),
            context=f"create tool_invocation {record.invocation_id!r}",
            conn=conn,
        )
        return record

    def get_by_id(
        self,
        invocation_id: str,
        *,
        conn: sqlite3.Connection | None = None,
    ) -> ToolInvocationRecord | None:
        """Fetch a tool invocation by primary key."""
        return self._fetch_one(
            """
            SELECT invocation_id, investigation_id, tool_name, input_sha256,
                   output_sha256, status, started_at, finished_at, error_code
            FROM tool_invocations
            WHERE invocation_id = ?;
            """,
            (invocation_id,),
            self._from_row,
            conn=conn,
        )

    def list_by_investigation(
        self,
        investigation_id: str,
        *,
        conn: sqlite3.Connection | None = None,
    ) -> list[ToolInvocationRecord]:
        """List all tool invocations for an investigation ordered by start time."""
        return self._fetch_all(
            """
            SELECT invocation_id, investigation_id, tool_name, input_sha256,
                   output_sha256, status, started_at, finished_at, error_code
            FROM tool_invocations
            WHERE investigation_id = ?
            ORDER BY started_at ASC, invocation_id ASC;
            """,
            (investigation_id,),
            self._from_row,
            conn=conn,
        )

    def update_completion(
        self,
        invocation_id: str,
        *,
        status: ToolStatus,
        output_sha256: str | None = None,
        finished_at: str | None = None,
        error_code: str | None = None,
        conn: sqlite3.Connection | None = None,
    ) -> ToolInvocationRecord:
        """Record completion, output hash, and optional error code of a tool invocation."""
        validated_status = ToolStatus(status)
        normalized_out = (
            validate_sha256_hex(output_sha256, field_name="output_sha256")
            if output_sha256 is not None
            else None
        )
        ts = normalize_utc_iso8601(finished_at) if finished_at is not None else utc_now_iso()
        cleaned_err = error_code.strip() if error_code is not None and error_code.strip() else None
        if error_code is not None and cleaned_err is None:
            raise DataValidationError("error_code must not be blank when provided.")

        with self._db.transaction(conn) as tx:
            rowcount = self._execute_write(
                """
                UPDATE tool_invocations
                SET status = ?, output_sha256 = ?, finished_at = ?, error_code = ?
                WHERE invocation_id = ?;
                """,
                (validated_status.value, normalized_out, ts, cleaned_err, invocation_id),
                context=f"complete tool_invocation {invocation_id!r}",
                conn=tx,
            )
            if rowcount == 0:
                raise RecordNotFoundError(f"ToolInvocation {invocation_id!r} was not found.")
            updated = self.get_by_id(invocation_id, conn=tx)
            assert updated is not None
            return updated


class StorageContext:
    """Facade grouping DatabaseManager, MigrationRunner, and all repositories."""

    def __init__(self, db_manager: DatabaseManager) -> None:
        self.db = db_manager
        self.migrations = MigrationRunner(db_manager)
        self.audit_logs = AuditLogRepository(
            db_manager, db_manager.config.resolved_audit_path()
        )
        self.cases = CaseRepository(db_manager)
        self.source_documents = SourceDocumentRepository(db_manager)
        self.evidence_records = EvidenceRecordRepository(db_manager)
        self.investigations = InvestigationRepository(db_manager)
        self.plans = PlanRepository(db_manager)
        self.approvals = ApprovalRepository(db_manager)
        from pharmashield.storage.verification import PlanVerificationService

        self.verification = PlanVerificationService(db_manager, self.plans)
        self.containment_tasks = ContainmentTaskRepository(db_manager, self.audit_logs)
        self.tool_invocations = ToolInvocationRepository(db_manager)

    def initialize(self) -> None:
        """Apply all pending migrations to ensure the operational DB is ready."""
        self.migrations.migrate()
        self.audit_logs.sync_jsonl()


def initialize_database(config: StorageConfig | None = None) -> StorageContext:
    """Create/open the operational SQLite database, run migrations, and return StorageContext."""
    manager = DatabaseManager(config)
    context = StorageContext(manager)
    context.initialize()
    return context
