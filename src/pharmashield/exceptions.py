"""Domain and storage exception hierarchy for PharmaShield AI."""

from __future__ import annotations


class PharmaShieldError(Exception):
    """Base exception for all PharmaShield application errors."""


class DataValidationError(PharmaShieldError):
    """Raised when input or domain data violates integrity or schema rules."""


class IncompatibleUnitsError(DataValidationError):
    """Raised when attempting to aggregate or compare incompatible measurement units."""


class StorageError(PharmaShieldError):
    """Base exception for operational SQLite storage errors."""


class DatabaseConfigurationError(StorageError):
    """Raised when SQLite configuration or PRAGMA validation (e.g. WAL, FK) fails."""


class DatabaseConnectionError(StorageError):
    """Raised when opening or managing a SQLite connection fails."""


class MigrationError(StorageError):
    """Raised when schema migration discovery, validation, or execution fails."""


class RecordNotFoundError(StorageError):
    """Raised when a requested record does not exist."""


class DuplicateRecordError(StorageError):
    """Raised when a uniqueness or primary key constraint is violated."""


class IntegrityViolationError(StorageError):
    """Raised when foreign key, check, or relational integrity constraints fail."""


class ApprovalAuthorizationError(IntegrityViolationError):
    """Raised when an approval or execution lacks trusted authorization or gateway proof."""


class AuditPersistenceError(StorageError):
    """Raised when an audit event or its JSONL projection cannot be persisted/read back."""


class AuditIntegrityError(IntegrityViolationError):
    """Raised when the persisted audit ledger or JSONL projection is malformed or tampered."""
