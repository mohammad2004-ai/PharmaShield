"""Strict Pydantic trust-boundary persistence models aligned with docs/DATA_MODEL.md."""

from __future__ import annotations

import hmac
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from pharmashield.domain.enums import (
    ApprovalDecision,
    CaseStatus,
    TaskStatus,
    ToolStatus,
)
from pharmashield.domain.quantities import to_storage_quantity_pair
from pharmashield.domain.utils import (
    canonical_json_dumps,
    normalize_utc_iso8601,
    parse_json_object_or_array,
    sha256_text,
    validate_sha256_hex,
    validate_strict_json_value,
)
from pharmashield.exceptions import DataValidationError

PLAN_VERIFICATION_PASSED_STATUS = "PASSED"


def _require_non_empty_str(value: object, *, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise DataValidationError(f"{field_name} must be a non-empty string.")
    return value.strip()


def _normalize_json_text(
    value: Any,
    *,
    field_name: str,
    require_dict_root: bool = False,
) -> str:
    if value is None:
        raise DataValidationError(f"{field_name} must not be None.")
    if isinstance(value, str):
        parsed = parse_json_object_or_array(value, field_name=field_name)
    elif isinstance(value, (dict, list)):
        parsed = value
    else:
        raise DataValidationError(
            f"{field_name} must be a JSON string or dict/list, got {type(value).__name__}."
        )
    validate_strict_json_value(
        parsed,
        field_name=field_name,
        allow_root_none=False,
        require_dict_root=require_dict_root,
    )
    return canonical_json_dumps(parsed)


class CaseRecord(BaseModel):
    """Operational record for the `cases` table."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    case_id: str
    title: str
    recall_source_id: str | None = None
    status: CaseStatus = CaseStatus.NEW
    created_at: str
    updated_at: str

    @field_validator("case_id", "title")
    @classmethod
    def _non_empty(cls, value: str, info: Any) -> str:
        return _require_non_empty_str(value, field_name=info.field_name)

    @field_validator("recall_source_id")
    @classmethod
    def _optional_non_empty(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _require_non_empty_str(value, field_name="recall_source_id")

    @field_validator("created_at", "updated_at", mode="before")
    @classmethod
    def _validate_utc(cls, value: object) -> str:
        return normalize_utc_iso8601(value)  # type: ignore[arg-type]


class SourceDocumentRecord(BaseModel):
    """Operational record for the `source_documents` table.

    Stores source URI/path and SHA-256 digest; never stores uploaded file binaries.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    document_id: str
    case_id: str
    source_type: str
    source_uri: str
    filename: str
    sha256: str
    media_type: str
    imported_at: str
    metadata_json: str = "{}"

    @field_validator(
        "document_id",
        "case_id",
        "source_type",
        "source_uri",
        "filename",
        "media_type",
    )
    @classmethod
    def _non_empty(cls, value: str, info: Any) -> str:
        return _require_non_empty_str(value, field_name=info.field_name)

    @field_validator("sha256")
    @classmethod
    def _validate_sha(cls, value: str) -> str:
        return validate_sha256_hex(value, field_name="sha256")

    @field_validator("imported_at", mode="before")
    @classmethod
    def _validate_utc(cls, value: object) -> str:
        return normalize_utc_iso8601(value)  # type: ignore[arg-type]

    @field_validator("metadata_json", mode="before")
    @classmethod
    def _validate_json(cls, value: Any) -> str:
        return _normalize_json_text(value, field_name="metadata_json")


class EvidenceRecord(BaseModel):
    """Operational record for the `evidence_records` table.

    Retains original payload alongside normalized payload and provenance metadata.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    evidence_id: str
    case_id: str
    document_id: str | None = None
    record_type: str
    original_payload_json: str
    normalized_payload_json: str
    provenance_json: str
    created_at: str

    @field_validator("evidence_id", "case_id", "record_type")
    @classmethod
    def _non_empty(cls, value: str, info: Any) -> str:
        return _require_non_empty_str(value, field_name=info.field_name)

    @field_validator("document_id")
    @classmethod
    def _optional_doc_id(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _require_non_empty_str(value, field_name="document_id")

    @field_validator(
        "original_payload_json",
        "normalized_payload_json",
        "provenance_json",
        mode="before",
    )
    @classmethod
    def _validate_payloads(cls, value: Any, info: Any) -> str:
        return _normalize_json_text(value, field_name=info.field_name)

    @field_validator("created_at", mode="before")
    @classmethod
    def _validate_utc(cls, value: object) -> str:
        return normalize_utc_iso8601(value)  # type: ignore[arg-type]


class InvestigationRecord(BaseModel):
    """Operational record for the `investigations` table."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    investigation_id: str
    case_id: str
    status: str
    graph_thread_id: str
    state_version: int = Field(ge=0)
    state_json: str
    created_at: str
    updated_at: str

    @field_validator("investigation_id", "case_id", "status", "graph_thread_id")
    @classmethod
    def _non_empty(cls, value: str, info: Any) -> str:
        return _require_non_empty_str(value, field_name=info.field_name)

    @field_validator("state_json", mode="before")
    @classmethod
    def _validate_state_json(cls, value: Any) -> str:
        return _normalize_json_text(value, field_name="state_json")

    @field_validator("created_at", "updated_at", mode="before")
    @classmethod
    def _validate_utc(cls, value: object) -> str:
        return normalize_utc_iso8601(value)  # type: ignore[arg-type]


class PlanRecord(BaseModel):
    """Operational record for the `plans` table."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    plan_id: str
    investigation_id: str
    version: int = Field(ge=1)
    plan_json: str
    evidence_snapshot_sha256: str
    plan_sha256: str
    verification_status: str
    created_at: str

    @field_validator("plan_id", "investigation_id", "verification_status")
    @classmethod
    def _non_empty(cls, value: str, info: Any) -> str:
        return _require_non_empty_str(value, field_name=info.field_name)

    @field_validator("plan_json", mode="before")
    @classmethod
    def _validate_plan_json(cls, value: Any) -> str:
        return _normalize_json_text(value, field_name="plan_json", require_dict_root=True)

    @field_validator("evidence_snapshot_sha256", "plan_sha256")
    @classmethod
    def _validate_hashes(cls, value: str, info: Any) -> str:
        return validate_sha256_hex(value, field_name=info.field_name)

    @field_validator("created_at", mode="before")
    @classmethod
    def _validate_utc(cls, value: object) -> str:
        return normalize_utc_iso8601(value)  # type: ignore[arg-type]

    @model_validator(mode="after")
    def _verify_plan_sha256_matches_content(self) -> PlanRecord:
        """Ensure plan_sha256 matches the SHA-256 of canonicalized plan_json."""
        expected_sha256 = sha256_text(self.plan_json)
        if not hmac.compare_digest(self.plan_sha256, expected_sha256):
            raise DataValidationError(
                "plan_sha256 does not match canonical SHA-256 of plan_json "
                f"(expected {expected_sha256}, got {self.plan_sha256})."
            )
        return self


class ApprovalRequest(BaseModel):
    """Boundary schema for a human approval submission per docs/DATA_MODEL.md."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    approval_id: str
    plan_id: str
    plan_sha256: str
    evidence_snapshot_sha256: str
    approver_id: str
    decision: ApprovalDecision
    reason: str | None = None

    @field_validator("approval_id", "plan_id", "approver_id")
    @classmethod
    def _non_empty(cls, value: str, info: Any) -> str:
        return _require_non_empty_str(value, field_name=info.field_name)

    @field_validator("plan_sha256", "evidence_snapshot_sha256")
    @classmethod
    def _validate_hashes(cls, value: str, info: Any) -> str:
        return validate_sha256_hex(value, field_name=info.field_name)

    @field_validator("reason")
    @classmethod
    def _optional_reason(cls, value: str | None) -> str | None:
        if value is None:
            return None
        stripped = value.strip()
        return stripped if stripped else None


class ApprovalRecord(BaseModel):
    """Operational record for the `approvals` table."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    approval_id: str
    plan_id: str
    plan_sha256: str
    evidence_snapshot_sha256: str
    approver_id: str
    decision: ApprovalDecision
    reason: str | None = None
    decided_at: str
    invalidated_at: str | None = None

    @field_validator("approval_id", "plan_id", "approver_id")
    @classmethod
    def _non_empty(cls, value: str, info: Any) -> str:
        return _require_non_empty_str(value, field_name=info.field_name)

    @field_validator("plan_sha256", "evidence_snapshot_sha256")
    @classmethod
    def _validate_hashes(cls, value: str, info: Any) -> str:
        return validate_sha256_hex(value, field_name=info.field_name)

    @field_validator("reason")
    @classmethod
    def _optional_reason(cls, value: str | None) -> str | None:
        if value is None:
            return None
        stripped = value.strip()
        return stripped if stripped else None

    @field_validator("decided_at", mode="before")
    @classmethod
    def _validate_decided_at(cls, value: object) -> str:
        return normalize_utc_iso8601(value)  # type: ignore[arg-type]

    @field_validator("invalidated_at", mode="before")
    @classmethod
    def _validate_invalidated_at(cls, value: object) -> str | None:
        if value is None:
            return None
        return normalize_utc_iso8601(value)  # type: ignore[arg-type]


class ContainmentTaskRecord(BaseModel):
    """Operational record for the `containment_tasks` table."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    task_id: str
    plan_id: str
    action_key: str
    target_batch_id: str
    target_facility_id: str
    quantity_text: str | None = None
    unit: str | None = None
    status: TaskStatus = TaskStatus.PENDING
    created_at: str
    created_by: str

    @field_validator(
        "task_id",
        "plan_id",
        "action_key",
        "target_batch_id",
        "target_facility_id",
        "created_by",
    )
    @classmethod
    def _non_empty(cls, value: str, info: Any) -> str:
        return _require_non_empty_str(value, field_name=info.field_name)

    @field_validator("created_at", mode="before")
    @classmethod
    def _validate_created_at(cls, value: object) -> str:
        return normalize_utc_iso8601(value)  # type: ignore[arg-type]

    @model_validator(mode="before")
    @classmethod
    def _validate_quantity_and_unit_pair(cls, data: Any) -> Any:
        if isinstance(data, dict):
            qty_raw = data.get("quantity_text")
            unit_raw = data.get("unit")
            qty_text, unit_text = to_storage_quantity_pair(qty_raw, unit_raw)
            updated = dict(data)
            updated["quantity_text"] = qty_text
            updated["unit"] = unit_text
            return updated
        return data


class ToolInvocationRecord(BaseModel):
    """Operational record for the `tool_invocations` table."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    invocation_id: str
    investigation_id: str
    tool_name: str
    input_sha256: str
    output_sha256: str | None = None
    status: ToolStatus = ToolStatus.STARTED
    started_at: str
    finished_at: str | None = None
    error_code: str | None = None

    @field_validator("invocation_id", "investigation_id", "tool_name")
    @classmethod
    def _non_empty(cls, value: str, info: Any) -> str:
        return _require_non_empty_str(value, field_name=info.field_name)

    @field_validator("input_sha256")
    @classmethod
    def _validate_input_sha(cls, value: str) -> str:
        return validate_sha256_hex(value, field_name="input_sha256")

    @field_validator("output_sha256")
    @classmethod
    def _validate_output_sha(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return validate_sha256_hex(value, field_name="output_sha256")

    @field_validator("started_at", mode="before")
    @classmethod
    def _validate_started_at(cls, value: object) -> str:
        return normalize_utc_iso8601(value)  # type: ignore[arg-type]

    @field_validator("finished_at", mode="before")
    @classmethod
    def _validate_finished_at(cls, value: object) -> str | None:
        if value is None:
            return None
        return normalize_utc_iso8601(value)  # type: ignore[arg-type]

    @field_validator("error_code")
    @classmethod
    def _optional_error_code(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _require_non_empty_str(value, field_name="error_code")


class SchemaMigrationRecord(BaseModel):
    """Operational record for the `schema_migrations` table."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    version: int = Field(ge=1)
    applied_at: str
    description: str

    @field_validator("description")
    @classmethod
    def _non_empty_desc(cls, value: str) -> str:
        return _require_non_empty_str(value, field_name="description")

    @field_validator("applied_at", mode="before")
    @classmethod
    def _validate_applied_at(cls, value: object) -> str:
        return normalize_utc_iso8601(value)  # type: ignore[arg-type]
