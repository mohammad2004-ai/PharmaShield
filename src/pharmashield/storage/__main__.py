"""CLI entrypoint to initialize PharmaShield operational SQLite database."""

from __future__ import annotations

import json

from pharmashield.storage.repositories import initialize_database


def main() -> None:
    """Initialize the operational database, apply migrations, and print health JSON."""
    context = initialize_database()
    health = context.db.verify_connection()
    migrations = context.migrations.get_applied_migrations()
    payload = {
        "db_target": health.db_target,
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
