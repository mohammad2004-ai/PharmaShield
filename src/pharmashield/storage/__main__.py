"""CLI entrypoint to initialize PharmaShield operational SQLite database."""

from __future__ import annotations

import json

from pharmashield.config import AppSettings
from pharmashield.storage.repositories import initialize_database


def main() -> None:
    """Initialize storage using environment settings and print a health summary."""
    settings = AppSettings.from_env()
    context = initialize_database(settings.storage)
    health = context.db.verify_connection()
    migrations = context.migrations.get_applied_migrations()
    payload = {
        "db_target": health.db_target,
        "audit_path": str(settings.storage.resolved_audit_path()),
        "journal_mode": health.journal_mode,
        "wal_verified": health.wal_verified,
        "foreign_keys_enabled": health.foreign_keys_enabled,
        "busy_timeout_ms": health.busy_timeout_ms,
        "sqlite_version": health.sqlite_version,
        "applied_migrations": [m.version for m in migrations],
    }
    print(json.dumps(payload, indent=2))


if __name__ == "__main__":
    main()
