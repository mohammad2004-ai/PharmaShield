"""SQLite connection, PRAGMA enforcement, WAL verification, and transaction management."""

from __future__ import annotations

import itertools
import platform
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager

from pydantic import BaseModel, ConfigDict

from pharmashield.config import StorageConfig, get_storage_config
from pharmashield.exceptions import DatabaseConfigurationError, DatabaseConnectionError

_SAVEPOINT_COUNTER = itertools.count(1)


class ConnectionHealth(BaseModel):
    """Diagnostic snapshot of SQLite connection settings and WAL verification."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    db_target: str
    is_in_memory: bool
    sqlite_version: str
    platform_system: str
    foreign_keys_enabled: bool
    busy_timeout_ms: int
    journal_mode: str
    synchronous_mode: int
    wal_verified: bool


class DatabaseManager:
    """Manages SQLite connections, PRAGMAs, WAL verification, and transactions."""

    def __init__(
        self,
        config: StorageConfig | None = None,
        *,
        read_only: bool = False,
    ) -> None:
        self.config = config if config is not None else get_storage_config()
        self.read_only = read_only

    def open_connection(self) -> sqlite3.Connection:
        """Open a new configured SQLite connection with foreign keys and WAL checks.

        When `read_only=True` on a file-backed database, never creates directories or
        database files, connects with SQLite URI `mode=ro`, enforces `PRAGMA query_only=ON`,
        and reads `PRAGMA journal_mode` without executing a write PRAGMA.
        """
        timeout_seconds = self.config.busy_timeout_ms / 1000.0
        if self.read_only and not self.config.is_in_memory:
            if not self.config.db_path.exists():
                raise DatabaseConnectionError(
                    f"Operational SQLite database not found at {self.config.db_path}. "
                    "Run `python -m pharmashield.storage` to initialize storage first."
                )
            ro_uri = f"{self.config.db_path.resolve().as_uri()}?mode=ro"
            try:
                conn = sqlite3.connect(
                    ro_uri,
                    uri=True,
                    timeout=timeout_seconds,
                    isolation_level=None,
                )
            except sqlite3.Error as exc:
                raise DatabaseConnectionError(
                    f"Failed to open SQLite database in read-only mode "
                    f"{self.config.db_path}: {exc}"
                ) from exc
        else:
            if not self.config.is_in_memory and self.config.create_parent_dirs:
                try:
                    self.config.db_path.parent.mkdir(parents=True, exist_ok=True)
                except OSError as exc:
                    raise DatabaseConnectionError(
                        f"Failed to create database directory {self.config.db_path.parent}: {exc}"
                    ) from exc

            try:
                conn = sqlite3.connect(
                    self.config.resolved_db_target(),
                    timeout=timeout_seconds,
                    isolation_level=None,
                )
            except sqlite3.Error as exc:
                raise DatabaseConnectionError(
                    f"Failed to connect to SQLite database "
                    f"{self.config.resolved_db_target()!r}: {exc}"
                ) from exc

        try:
            conn.row_factory = sqlite3.Row
            self._configure_connection(conn)
        except Exception:
            conn.close()
            raise

        return conn

    def _configure_connection(self, conn: sqlite3.Connection) -> None:
        """Apply and verify mandatory PRAGMAs on an open SQLite connection."""
        try:
            if self.read_only:
                conn.execute("PRAGMA query_only = ON;")

            conn.execute("PRAGMA foreign_keys = ON;")
            fk_row = conn.execute("PRAGMA foreign_keys;").fetchone()
            if fk_row is None or int(fk_row[0]) != 1:
                raise DatabaseConfigurationError(
                    "Failed to enable PRAGMA foreign_keys=ON on SQLite connection."
                )

            conn.execute(f"PRAGMA busy_timeout = {self.config.busy_timeout_ms};")
            timeout_row = conn.execute("PRAGMA busy_timeout;").fetchone()
            if timeout_row is None or int(timeout_row[0]) != self.config.busy_timeout_ms:
                raise DatabaseConfigurationError(
                    f"Failed to configure PRAGMA busy_timeout={self.config.busy_timeout_ms}."
                )

            if not self.config.is_in_memory:
                if self.read_only:
                    mode_row = conn.execute("PRAGMA journal_mode;").fetchone()
                else:
                    mode_row = conn.execute(
                        f"PRAGMA journal_mode = {self.config.journal_mode};"
                    ).fetchone()
                actual_mode = str(mode_row[0]).lower() if mode_row is not None else ""
                if self.config.require_wal and actual_mode != "wal":
                    raise DatabaseConfigurationError(
                        f"Expected SQLite WAL journal_mode on {self.config.db_path}, "
                        f"got {actual_mode!r}."
                    )
                if not self.read_only:
                    conn.execute(f"PRAGMA synchronous = {self.config.synchronous};")
        except sqlite3.Error as exc:
            raise DatabaseConfigurationError(f"SQLite PRAGMA configuration failed: {exc}") from exc

    @contextmanager
    def connection(self) -> Iterator[sqlite3.Connection]:
        """Yield a configured SQLite connection and close it deterministically."""
        conn = self.open_connection()
        try:
            yield conn
        finally:
            conn.close()

    @contextmanager
    def transaction(
        self,
        conn: sqlite3.Connection | None = None,
        *,
        immediate: bool = True,
    ) -> Iterator[sqlite3.Connection]:
        """Execute operations inside an atomic SQLite transaction or SAVEPOINT.

        Commits on normal exit and rolls back on any exception.
        """
        if conn is None:
            with self.connection() as owned_conn:
                with self._transaction_on_connection(owned_conn, immediate=immediate):
                    yield owned_conn
            return

        with self._transaction_on_connection(conn, immediate=immediate):
            yield conn

    @contextmanager
    def _transaction_on_connection(
        self,
        conn: sqlite3.Connection,
        *,
        immediate: bool,
    ) -> Iterator[sqlite3.Connection]:
        if conn.in_transaction:
            savepoint_name = f"sp_pharmashield_{next(_SAVEPOINT_COUNTER)}"
            conn.execute(f"SAVEPOINT {savepoint_name};")
            try:
                yield conn
            except BaseException:
                conn.execute(f"ROLLBACK TO SAVEPOINT {savepoint_name};")
                conn.execute(f"RELEASE SAVEPOINT {savepoint_name};")
                raise
            else:
                conn.execute(f"RELEASE SAVEPOINT {savepoint_name};")
            return

        begin_sql = "BEGIN IMMEDIATE;" if immediate else "BEGIN;"
        conn.execute(begin_sql)
        try:
            yield conn
        except BaseException:
            if conn.in_transaction:
                conn.execute("ROLLBACK;")
            raise
        else:
            if conn.in_transaction:
                conn.execute("COMMIT;")

    def verify_connection(self) -> ConnectionHealth:
        """Open a connection, inspect active PRAGMAs, and verify WAL health."""
        with self.connection() as conn:
            fk_row = conn.execute("PRAGMA foreign_keys;").fetchone()
            timeout_row = conn.execute("PRAGMA busy_timeout;").fetchone()
            journal_row = conn.execute("PRAGMA journal_mode;").fetchone()
            sync_row = conn.execute("PRAGMA synchronous;").fetchone()

            fk_enabled = fk_row is not None and int(fk_row[0]) == 1
            busy_ms = int(timeout_row[0]) if timeout_row is not None else -1
            journal_mode = str(journal_row[0]).lower() if journal_row is not None else ""
            sync_mode = int(sync_row[0]) if sync_row is not None else -1
            wal_verified = (
                journal_mode == "wal" if not self.config.is_in_memory else False
            )

            return ConnectionHealth(
                db_target=self.config.resolved_db_target(),
                is_in_memory=self.config.is_in_memory,
                sqlite_version=sqlite3.sqlite_version,
                platform_system=platform.system(),
                foreign_keys_enabled=fk_enabled,
                busy_timeout_ms=busy_ms,
                journal_mode=journal_mode,
                synchronous_mode=sync_mode,
                wal_verified=wal_verified,
            )

    def checkpoint_wal(self, mode: str = "PASSIVE") -> tuple[int, int, int] | None:
        """Run PRAGMA wal_checkpoint when using a file-backed WAL database."""
        if self.config.is_in_memory:
            return None
        normalized = mode.strip().upper()
        if normalized not in {"PASSIVE", "FULL", "RESTART", "TRUNCATE"}:
            raise DatabaseConfigurationError(f"Unsupported WAL checkpoint mode: {mode!r}")
        with self.connection() as conn:
            row = conn.execute(f"PRAGMA wal_checkpoint({normalized});").fetchone()
            if row is None:
                return None
            return (int(row[0]), int(row[1]), int(row[2]))
