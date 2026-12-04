"""Numbered transactional SQLite schema migration runner."""

from __future__ import annotations

import re
import sqlite3
from pathlib import Path

from pydantic import BaseModel, ConfigDict

from pharmashield.domain.models import SchemaMigrationRecord
from pharmashield.domain.utils import utc_now_iso
from pharmashield.exceptions import MigrationError
from pharmashield.storage.connection import DatabaseManager

DEFAULT_MIGRATIONS_DIR = Path(__file__).resolve().parent / "sql"
_MIGRATION_FILENAME_RE = re.compile(r"^(\d+)_([a-zA-Z0-9_]+)\.sql$")
_DISALLOWED_TX_RE = re.compile(r"^\s*(BEGIN|COMMIT|END|ROLLBACK)\b", re.IGNORECASE)


class MigrationFile(BaseModel):
    """Discovered numbered SQL migration file."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    version: int
    description: str
    path: Path


class MigrationReport(BaseModel):
    """Result summary of running pending schema migrations."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    applied_versions: list[int]
    skipped_versions: list[int]
    current_version: int | None


def split_sql_statements(sql_text: str) -> list[str]:
    """Split a SQL script into individual complete SQLite statements.

    Uses sqlite3.complete_statement so multi-statement blocks such as
    CREATE TRIGGER ... BEGIN ...; END; remain intact and execute inside
    a single controlled transaction without calling executescript().
    """
    statements: list[str] = []
    buffer_lines: list[str] = []

    for line in sql_text.splitlines(keepends=True):
        stripped = line.strip()
        if not buffer_lines and (not stripped or stripped.startswith("--")):
            continue
        buffer_lines.append(line)
        candidate = "".join(buffer_lines)
        if sqlite3.complete_statement(candidate):
            stmt = candidate.strip()
            if stmt and not _is_comment_only(stmt):
                if _DISALLOWED_TX_RE.match(stmt):
                    raise MigrationError(
                        "Migration SQL must not contain explicit BEGIN/COMMIT/ROLLBACK statements."
                    )
                statements.append(stmt)
            buffer_lines = []

    trailing = "".join(buffer_lines).strip()
    if trailing and not _is_comment_only(trailing):
        raise MigrationError(f"Incomplete SQL statement in migration script: {trailing!r}")

    return statements


def _is_comment_only(sql_chunk: str) -> bool:
    for line in sql_chunk.splitlines():
        stripped = line.strip()
        if stripped and not stripped.startswith("--"):
            return False
    return True


def discover_migrations(migrations_dir: Path | None = None) -> list[MigrationFile]:
    """Discover and validate numbered *.sql migrations sorted by version."""
    directory = migrations_dir if migrations_dir is not None else DEFAULT_MIGRATIONS_DIR
    if not directory.exists() or not directory.is_dir():
        raise MigrationError(f"Migrations directory does not exist: {directory}")

    found: dict[int, MigrationFile] = {}
    for file_path in sorted(directory.iterdir()):
        if not file_path.is_file() or file_path.suffix.lower() != ".sql":
            continue
        match = _MIGRATION_FILENAME_RE.match(file_path.name)
        if match is None:
            raise MigrationError(
                f"Invalid migration filename {file_path.name!r}; expected NNNN_description.sql"
            )
        version = int(match.group(1))
        if version < 1:
            raise MigrationError(f"Migration version must be >= 1, got {version}.")
        if version in found:
            raise MigrationError(f"Duplicate migration version {version} in {directory}")
        description = match.group(2).replace("_", " ").strip()
        found[version] = MigrationFile(version=version, description=description, path=file_path)

    return [found[v] for v in sorted(found)]


class MigrationRunner:
    """Applies, tracks, and verifies numbered SQLite schema migrations."""

    def __init__(
        self,
        db_manager: DatabaseManager,
        migrations_dir: Path | None = None,
    ) -> None:
        self._db = db_manager
        self._migrations_dir = (
            migrations_dir if migrations_dir is not None else DEFAULT_MIGRATIONS_DIR
        )

    def ensure_migrations_table(self, conn: sqlite3.Connection | None = None) -> None:
        """Create the schema_migrations tracking table if it does not already exist."""
        ddl = """
        CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY CHECK (version >= 1),
            applied_at TEXT NOT NULL CHECK (length(trim(applied_at)) > 0),
            description TEXT NOT NULL CHECK (length(trim(description)) > 0)
        );
        """
        with self._db.transaction(conn) as tx:
            tx.execute(ddl)

    def get_applied_migrations(
        self,
        conn: sqlite3.Connection | None = None,
    ) -> list[SchemaMigrationRecord]:
        """Return all applied migrations ordered by ascending version."""
        def _query(active_conn: sqlite3.Connection) -> list[SchemaMigrationRecord]:
            table_exists = active_conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'schema_migrations';"
            ).fetchone()
            if table_exists is None:
                return []
            rows = active_conn.execute(
                "SELECT version, applied_at, description "
                "FROM schema_migrations ORDER BY version ASC;"
            ).fetchall()
            return [
                SchemaMigrationRecord(
                    version=int(row["version"]),
                    applied_at=str(row["applied_at"]),
                    description=str(row["description"]),
                )
                for row in rows
            ]

        if conn is not None:
            return _query(conn)
        with self._db.connection() as new_conn:
            return _query(new_conn)

    def migrate(self, *, target_version: int | None = None) -> MigrationReport:
        """Apply all pending migrations atomically, skipping already-applied versions."""
        migrations = discover_migrations(self._migrations_dir)
        if target_version is not None and target_version < 1:
            raise MigrationError(f"target_version must be >= 1, got {target_version}")

        applied_versions: list[int] = []
        skipped_versions: list[int] = []

        with self._db.connection() as conn:
            self.ensure_migrations_table(conn)
            applied_records = self.get_applied_migrations(conn)
            applied_map = {rec.version: rec for rec in applied_records}

            for migration in migrations:
                if target_version is not None and migration.version > target_version:
                    continue
                if migration.version in applied_map:
                    skipped_versions.append(migration.version)
                    continue

                self._apply_single_migration(conn, migration)
                applied_versions.append(migration.version)

            final_records = self.get_applied_migrations(conn)
            current_version = final_records[-1].version if final_records else None

        return MigrationReport(
            applied_versions=applied_versions,
            skipped_versions=skipped_versions,
            current_version=current_version,
        )

    def _apply_single_migration(
        self,
        conn: sqlite3.Connection,
        migration: MigrationFile,
    ) -> None:
        sql_text = migration.path.read_text(encoding="utf-8")
        statements = split_sql_statements(sql_text)
        if not statements:
            raise MigrationError(
                f"Migration {migration.version} ({migration.path.name}) contains no SQL statements."
            )

        try:
            with self._db.transaction(conn) as tx:
                for stmt in statements:
                    tx.execute(stmt)
                tx.execute(
                    """
                    INSERT INTO schema_migrations (version, applied_at, description)
                    VALUES (?, ?, ?);
                    """,
                    (migration.version, utc_now_iso(), migration.description),
                )
        except MigrationError:
            raise
        except sqlite3.Error as exc:
            raise MigrationError(
                f"Migration {migration.version} ({migration.path.name}) failed and was "
                f"rolled back: {exc}"
            ) from exc
