"""Authoritative domain enumerations from docs/DATA_MODEL.md."""

from __future__ import annotations

from enum import StrEnum


class EvidenceStatus(StrEnum):
    """Classification status for reconciled evidence findings."""

    CONFIRMED = "CONFIRMED"
    POTENTIAL = "POTENTIAL"
    CONFLICTING = "CONFLICTING"
    MISSING = "MISSING"
    UNRESOLVED = "UNRESOLVED"


class CaseStatus(StrEnum):
    """Lifecycle status for recall investigation cases."""

    NEW = "NEW"
    INGESTING = "INGESTING"
    INVESTIGATING = "INVESTIGATING"
    AWAITING_APPROVAL = "AWAITING_APPROVAL"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    EXECUTED = "EXECUTED"
    BLOCKED = "BLOCKED"
    FAILED = "FAILED"


class ApprovalDecision(StrEnum):
    """Human approver decisions at the approval gate."""

    APPROVE = "APPROVE"
    REJECT = "REJECT"
    REQUEST_MORE_EVIDENCE = "REQUEST_MORE_EVIDENCE"


class TaskStatus(StrEnum):
    """Execution status for local containment tasks."""

    PENDING = "PENDING"
    CREATED = "CREATED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"


class ToolStatus(StrEnum):
    """Execution status for recorded tool invocations."""

    STARTED = "STARTED"
    SUCCEEDED = "SUCCEEDED"
    FAILED = "FAILED"
    TIMED_OUT = "TIMED_OUT"
