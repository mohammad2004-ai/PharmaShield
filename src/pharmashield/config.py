"""Application and storage configuration for PharmaShield AI."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from pharmashield.exceptions import DatabaseConfigurationError

DEFAULT_DB_PATH = Path("data/runtime/pharmashield.db")
DEFAULT_AUDIT_PATH = Path("data/runtime/audit/events.jsonl")
DEFAULT_BUSY_TIMEOUT_MS = 5000


class StorageConfig(BaseModel):
    """SQLite operational storage configuration.

    Enforces foreign keys on every connection and validates WAL mode on
    file-backed databases.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    db_path: Path = Field(default=DEFAULT_DB_PATH)
    audit_path: Path | None = None
    busy_timeout_ms: int = Field(default=DEFAULT_BUSY_TIMEOUT_MS, gt=0, le=300_000)
    journal_mode: Literal["WAL", "DELETE", "TRUNCATE", "PERSIST", "MEMORY", "OFF"] = "WAL"
    synchronous: Literal["OFF", "NORMAL", "FULL", "EXTRA"] = "NORMAL"
    foreign_keys: Literal[True] = True
    require_wal: bool = True
    create_parent_dirs: bool = True

    @field_validator("db_path", mode="before")
    @classmethod
    def _coerce_db_path(cls, value: object) -> Path:
        if isinstance(value, Path):
            path = value
        elif isinstance(value, str) and value.strip():
            path = Path(value.strip())
        else:
            raise DatabaseConfigurationError("db_path must be a non-empty file-backed path.")

        if str(path) == ":memory:":
            raise DatabaseConfigurationError(
                "SQLite ':memory:' is unsupported because PharmaShield opens independent "
                "connections. Use a temporary file-backed database for tests."
            )
        return path

    @field_validator("audit_path", mode="before")
    @classmethod
    def _coerce_audit_path(cls, value: object) -> Path | None:
        if value is None:
            return None
        if isinstance(value, Path):
            return value
        if isinstance(value, str) and value.strip():
            return Path(value.strip())
        raise DatabaseConfigurationError("audit_path must be a non-empty path when provided.")

    @field_validator("journal_mode", "synchronous", mode="before")
    @classmethod
    def _normalize_upper(cls, value: object) -> object:
        if isinstance(value, str):
            return value.strip().upper()
        return value

    @property
    def is_in_memory(self) -> bool:
        """Return True when configured for an in-memory SQLite database."""
        return str(self.db_path) == ":memory:"

    def resolved_db_target(self) -> str:
        """Return the string target passed to sqlite3.connect."""
        if self.is_in_memory:
            return ":memory:"
        return str(self.db_path)

    def resolved_audit_path(self) -> Path:
        """Resolve JSONL audit path without sharing ledgers across custom test/runtime DBs."""
        if self.audit_path is not None:
            return self.audit_path
        if self.db_path == DEFAULT_DB_PATH:
            return DEFAULT_AUDIT_PATH
        return self.db_path.with_name(f"{self.db_path.name}.audit.jsonl")


class AppSettings(BaseModel):
    """Top-level application settings aligned with .env.example."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    env: str = "development"
    storage: StorageConfig = Field(default_factory=StorageConfig)
    audit_path: Path = Field(default=DEFAULT_AUDIT_PATH)

    @classmethod
    def from_env(cls, env_map: dict[str, str] | None = None) -> AppSettings:
        """Build settings from environment variables without mutating global state."""
        source = env_map if env_map is not None else os.environ
        db_raw = source.get("PHARMASHIELD_DB_PATH", str(DEFAULT_DB_PATH))
        timeout_raw = source.get("PHARMASHIELD_BUSY_TIMEOUT_MS", str(DEFAULT_BUSY_TIMEOUT_MS))
        try:
            busy_timeout_ms = int(timeout_raw)
        except ValueError as exc:
            raise DatabaseConfigurationError(
                f"Invalid PHARMASHIELD_BUSY_TIMEOUT_MS value: {timeout_raw!r}"
            ) from exc

        require_wal_raw = source.get("PHARMASHIELD_REQUIRE_WAL", "true").strip().lower()
        require_wal = require_wal_raw in {"1", "true", "yes", "on"}

        audit_raw = source.get("PHARMASHIELD_AUDIT_PATH")
        if audit_raw is not None and not audit_raw.strip():
            raise DatabaseConfigurationError(
                "PHARMASHIELD_AUDIT_PATH must be a non-empty path when provided."
            )
        explicit_audit_path = Path(audit_raw) if audit_raw is not None else None
        storage = StorageConfig(
            db_path=Path(db_raw),
            busy_timeout_ms=busy_timeout_ms,
            require_wal=require_wal,
            audit_path=explicit_audit_path,
        )

        return cls(
            env=source.get("PHARMASHIELD_ENV", "development"),
            storage=storage,
            audit_path=storage.resolved_audit_path(),
        )


def get_storage_config(
    db_path: Path | str | None = None,
    *,
    busy_timeout_ms: int = DEFAULT_BUSY_TIMEOUT_MS,
    require_wal: bool = True,
    create_parent_dirs: bool = True,
    audit_path: Path | str | None = None,
) -> StorageConfig:
    """Create a validated StorageConfig with defaults matching the project contract."""
    resolved_path = Path(db_path) if db_path is not None else DEFAULT_DB_PATH
    return StorageConfig(
        db_path=resolved_path,
        busy_timeout_ms=busy_timeout_ms,
        require_wal=require_wal,
        create_parent_dirs=create_parent_dirs,
        audit_path=Path(audit_path) if audit_path is not None else None,
    )
