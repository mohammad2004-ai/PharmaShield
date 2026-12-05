"""Integration tests for SQLite connection, PRAGMAs, WAL mode, schema, and migrations."""

from __future__ import annotations

import json
import platform
import sqlite3
from pathlib import Path

import pytest

from pharmashield.config import AppSettings, StorageConfig
from pharmashield.exceptions import DatabaseConfigurationError, MigrationError
from pharmashield.storage import (
    DEFAULT_MIGRATIONS_DIR,
    DatabaseManager,
    MigrationRunner,
)
from pharmashield.storage.__main__ import main as storage_cli_main

EXPECTED_TABLES = {
    "cases",
    "source_documents",
    "evidence_records",
    "investigations",
    "plans",
    "approvals",
    "containment_tasks",
    "tool_invocations",
    "schema_migrations",
    "audit_events",
    "plan_verifications",
}

EXPECTED_TABLE_COLUMNS: dict[str, list[str]] = {
    "cases": ["case_id", "title", "recall_source_id", "status", "created_at", "updated_at"],
    "source_documents": [
        "document_id",
        "case_id",
        "source_type",
        "source_uri",
        "filename",
        "sha256",
        "media_type",
        "imported_at",
        "metadata_json",
    ],
    "evidence_records": [
        "evidence_id",
        "case_id",
        "document_id",
        "record_type",
        "original_payload_json",
        "normalized_payload_json",
        "provenance_json",
        "created_at",
    ],
    "investigations": [
        "investigation_id",
        "case_id",
        "status",
        "graph_thread_id",
        "state_version",
        "state_json",
        "created_at",
        "updated_at",
    ],
    "plans": [
        "plan_id",
        "investigation_id",
        "version",
        "plan_json",
        "evidence_snapshot_sha256",
        "plan_sha256",
        "verification_status",
        "created_at",
    ],
    "approvals": [
        "approval_id",
        "plan_id",
        "plan_sha256",
        "evidence_snapshot_sha256",
        "approver_id",
        "decision",
        "reason",
        "decided_at",
        "invalidated_at",
    ],
    "containment_tasks": [
        "task_id",
        "plan_id",
        "action_key",
        "target_batch_id",
        "target_facility_id",
        "quantity_text",
        "unit",
        "status",
        "created_at",
        "created_by",
    ],
    "tool_invocations": [
        "invocation_id",
        "investigation_id",
        "tool_name",
        "input_sha256",
        "output_sha256",
        "status",
        "started_at",
        "finished_at",
        "error_code",
    ],
    "schema_migrations": ["version", "applied_at", "description"],
    "audit_events": [
        "sequence", "event_id", "timestamp_utc", "actor_id", "action", "case_id",
        "investigation_id", "plan_id", "plan_version", "evidence_snapshot_sha256",
        "target_refs_json", "result", "error_code", "previous_hash", "event_hash",
    ],
    "plan_verifications": [
        "sequence", "verification_id", "plan_id", "plan_sha256",
        "evidence_snapshot_sha256", "verifier_version", "result",
        "report_json", "report_sha256", "verified_at",
    ],
}

EXPECTED_INDEXES = {
    "idx_evidence_records_case_record_type",
    "idx_plans_investigation_version",
    "idx_approvals_plan_decided",
    "idx_containment_tasks_plan",
    "idx_tool_invocations_investigation_started",
    "idx_audit_events_plan_sequence",
    "idx_plan_verifications_plan_sequence",
}


def test_create_database_from_scratch_with_wal_and_foreign_keys(tmp_path: Path) -> None:
    db_file = tmp_path / "runtime" / "pharmashield.db"
    assert not db_file.exists()

    manager = DatabaseManager(StorageConfig(db_path=db_file, busy_timeout_ms=6000))
    runner = MigrationRunner(manager)
    report = runner.migrate()

    assert db_file.exists()
    assert report.applied_versions == [1, 2, 3]
    assert report.skipped_versions == []
    assert report.current_version == 3

    health = manager.verify_connection()
    assert health.foreign_keys_enabled is True
    assert health.busy_timeout_ms == 6000
    assert health.journal_mode == "wal"
    assert health.wal_verified is True
    assert health.platform_system == platform.system()

    # Every opened connection must independently enforce foreign_keys=ON
    with manager.connection() as conn1, manager.connection() as conn2:
        assert conn1.execute("PRAGMA foreign_keys;").fetchone()[0] == 1
        assert conn2.execute("PRAGMA foreign_keys;").fetchone()[0] == 1
        assert str(conn1.execute("PRAGMA journal_mode;").fetchone()[0]).lower() == "wal"


def test_all_tables_columns_indexes_and_unique_constraints_exist(tmp_path: Path) -> None:
    db_file = tmp_path / "schema_check.db"
    manager = DatabaseManager(StorageConfig(db_path=db_file))
    runner = MigrationRunner(manager)
    runner.migrate()

    with manager.connection() as conn:
        tables = {
            row["name"]
            for row in conn.execute(
                "SELECT name FROM sqlite_master "
                "WHERE type = 'table' AND name NOT LIKE 'sqlite_%';"
            ).fetchall()
        }
        assert tables == EXPECTED_TABLES

        for table_name, expected_cols in EXPECTED_TABLE_COLUMNS.items():
            actual_cols = [
                row["name"]
                for row in conn.execute(f"PRAGMA table_info({table_name});").fetchall()
            ]
            assert actual_cols == expected_cols, f"Column mismatch on {table_name}"

        indexes = {
            row["name"]
            for row in conn.execute(
                "SELECT name FROM sqlite_master "
                "WHERE type = 'index' AND name NOT LIKE 'sqlite_autoindex_%';"
            ).fetchall()
        }
        assert EXPECTED_INDEXES.issubset(indexes)

        # Verify SQLite foreign_key_list metadata on dependent tables
        assert len(conn.execute("PRAGMA foreign_key_list(source_documents);").fetchall()) == 1
        assert len(conn.execute("PRAGMA foreign_key_list(evidence_records);").fetchall()) == 2
        assert len(conn.execute("PRAGMA foreign_key_list(investigations);").fetchall()) == 1
        assert len(conn.execute("PRAGMA foreign_key_list(plans);").fetchall()) == 1
        assert len(conn.execute("PRAGMA foreign_key_list(approvals);").fetchall()) == 1
        assert len(conn.execute("PRAGMA foreign_key_list(containment_tasks);").fetchall()) == 1
        assert len(conn.execute("PRAGMA foreign_key_list(tool_invocations);").fetchall()) == 1
        assert len(conn.execute("PRAGMA foreign_key_list(audit_events);").fetchall()) == 3
        assert len(conn.execute("PRAGMA foreign_key_list(plan_verifications);").fetchall()) == 1


def test_migrations_are_idempotent_and_record_metadata(tmp_path: Path) -> None:
    db_file = tmp_path / "migrations.db"
    manager = DatabaseManager(StorageConfig(db_path=db_file))
    runner = MigrationRunner(manager)

    first = runner.migrate()
    assert first.applied_versions == [1, 2, 3]
    assert first.skipped_versions == []

    applied_before = runner.get_applied_migrations()
    assert len(applied_before) == 3
    assert applied_before[0].version == 1
    assert applied_before[0].description == "initial schema"
    assert applied_before[1].version == 2
    assert applied_before[1].description == "audit events"
    assert applied_before[2].version == 3
    assert applied_before[2].description == "plan verifications"
    assert applied_before[0].applied_at.endswith("Z")

    # Running migrate again must skip version 1 and never reapply it
    second = runner.migrate()
    assert second.applied_versions == []
    assert second.skipped_versions == [1, 2, 3]
    assert second.current_version == 3

    applied_after = runner.get_applied_migrations()
    assert applied_after == applied_before


def test_incremental_migration_and_rollback_on_failure(tmp_path: Path) -> None:
    migrations_dir = tmp_path / "sql"
    migrations_dir.mkdir()
    initial_sql = (DEFAULT_MIGRATIONS_DIR / "0001_initial_schema.sql").read_text(encoding="utf-8")
    (migrations_dir / "0001_initial_schema.sql").write_text(initial_sql, encoding="utf-8")

    # Broken migration 2: first DDL statement is valid, second statement fails intentionally.
    broken_sql = """
    CREATE TABLE temp_should_rollback (
        id TEXT PRIMARY KEY
    );
    INSERT INTO non_existent_table_boom (id) VALUES ('x');
    """
    (migrations_dir / "0002_broken_step.sql").write_text(broken_sql, encoding="utf-8")

    db_file = tmp_path / "rollback_mig.db"
    manager = DatabaseManager(StorageConfig(db_path=db_file))
    runner = MigrationRunner(manager, migrations_dir=migrations_dir)

    # First apply only version 1 cleanly
    rep1 = runner.migrate(target_version=1)
    assert rep1.applied_versions == [1]

    # Now attempt version 2; it must fail and roll back temp_should_rollback + schema_migrations
    with pytest.raises(MigrationError):
        runner.migrate()

    with manager.connection() as conn:
        table_row = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'temp_should_rollback';"
        ).fetchone()
        assert table_row is None

    applied = runner.get_applied_migrations()
    assert [m.version for m in applied] == [1]

    # Replace migration 2 with valid index addition and verify it applies cleanly
    fixed_sql = """
    CREATE INDEX idx_cases_status_created
        ON cases(status, created_at);
    """
    (migrations_dir / "0002_add_cases_status_index.sql").write_text(fixed_sql, encoding="utf-8")
    (migrations_dir / "0002_broken_step.sql").unlink()

    rep2 = runner.migrate()
    assert rep2.applied_versions == [2]
    assert rep2.skipped_versions == [1]
    assert rep2.current_version == 2


def test_sqlite_check_constraints_reject_invalid_quantities_and_statuses(tmp_path: Path) -> None:
    db_file = tmp_path / "checks.db"
    manager = DatabaseManager(StorageConfig(db_path=db_file))
    MigrationRunner(manager).migrate()

    with manager.transaction() as conn:
        conn.execute(
            "INSERT INTO cases (case_id, title, recall_source_id, status, created_at, updated_at) "
            "VALUES ('c1', 'Synthetic Case', 'SYNTH-01', 'NEW', "
            "'2026-12-04T10:00:00Z', '2026-12-04T10:00:00Z');"
        )
        conn.execute(
            "INSERT INTO investigations (investigation_id, case_id, status, graph_thread_id, "
            "state_version, state_json, created_at, updated_at) "
            "VALUES ('inv1', 'c1', 'RUNNING', 'thread-1', 0, '{}', "
            "'2026-12-04T10:00:00Z', '2026-12-04T10:00:00Z');"
        )
        conn.execute(
            "INSERT INTO plans (plan_id, investigation_id, version, plan_json, "
            "evidence_snapshot_sha256, plan_sha256, verification_status, created_at) "
            "VALUES ('p1', 'inv1', 1, '{}', ?, ?, 'PENDING', '2026-12-04T10:00:00Z');",
            ("a" * 64, "b" * 64),
        )

    # Direct SQLite CHECK must reject quantity_text without unit and unit without quantity_text
    with manager.connection() as conn:
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                "INSERT INTO containment_tasks (task_id, plan_id, action_key, target_batch_id, "
                "target_facility_id, quantity_text, unit, status, created_at, created_by) "
                "VALUES ('t_bad1', 'p1', 'ak1', 'B1', 'F1', '10', NULL, 'PENDING', "
                "'2026-12-04T10:00:00Z', 'op1');"
            )
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                "INSERT INTO containment_tasks (task_id, plan_id, action_key, target_batch_id, "
                "target_facility_id, quantity_text, unit, status, created_at, created_by) "
                "VALUES ('t_bad2', 'p1', 'ak2', 'B1', 'F1', NULL, 'boxes', 'PENDING', "
                "'2026-12-04T10:00:00Z', 'op1');"
            )
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                "INSERT INTO cases (case_id, title, recall_source_id, status, "
                "created_at, updated_at) "
                "VALUES ('c_bad', 'Invalid', NULL, 'NOT_A_REAL_STATUS', "
                "'2026-12-04T10:00:00Z', '2026-12-04T10:00:00Z');"
            )



def test_in_memory_database_is_rejected_until_shared_connection_support_exists() -> None:
    with pytest.raises(DatabaseConfigurationError, match=":memory:.*unsupported"):
        StorageConfig(db_path=Path(":memory:"))


def test_app_settings_derive_audit_path_for_custom_database() -> None:
    database_path = Path("tmp/runtime/custom.db")
    settings = AppSettings.from_env(
        {
            "PHARMASHIELD_DB_PATH": str(database_path),
            "PHARMASHIELD_BUSY_TIMEOUT_MS": "4321",
        }
    )

    expected_audit_path = database_path.with_name(f"{database_path.name}.audit.jsonl")
    assert settings.storage.db_path == database_path
    assert settings.storage.audit_path is None
    assert settings.storage.resolved_audit_path() == expected_audit_path
    assert settings.audit_path == expected_audit_path


def test_storage_cli_uses_environment_database_and_audit_paths(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    database_path = tmp_path / "configured" / "pharmashield.db"
    audit_path = tmp_path / "configured" / "audit" / "events.jsonl"
    monkeypatch.setenv("PHARMASHIELD_DB_PATH", str(database_path))
    monkeypatch.setenv("PHARMASHIELD_AUDIT_PATH", str(audit_path))
    monkeypatch.setenv("PHARMASHIELD_BUSY_TIMEOUT_MS", "4321")

    storage_cli_main()

    payload = json.loads(capsys.readouterr().out)
    assert payload["db_target"] == str(database_path)
    assert payload["audit_path"] == str(audit_path)
    assert payload["busy_timeout_ms"] == 4321
    assert payload["applied_migrations"] == [1, 2, 3]
    assert database_path.exists()
    assert audit_path.parent.is_dir()
