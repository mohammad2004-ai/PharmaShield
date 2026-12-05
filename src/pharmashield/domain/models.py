"""Strict Pydantic trust-boundary persistence models aligned with docs/DATA_MODEL.md."""

from __future__ import annotations

import hmac
from collections.abc import Iterable
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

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
    sha256_canonical_json,
    sha256_text,
    validate_sha256_hex,
    validate_strict_json_value,
)
from pharmashield.exceptions import DataValidationError

PLAN_VERIFICATION_PASSED_STATUS = "PASSED"
EXECUTABLE_CONTAINMENT_ACTION_TYPES: frozenset[str] = frozenset({"HOLD_TASK", "QUARANTINE_TASK"})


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


class PlanVerificationRecord(BaseModel):
    """Immutable deterministic verification attestation for an exact plan snapshot."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    sequence: int = Field(ge=1)
    verification_id: str
    plan_id: str
    plan_sha256: str
    evidence_snapshot_sha256: str
    verifier_version: str
    result: Literal["PASSED", "FAILED"]
    report_json: str
    report_sha256: str
    verified_at: str

    @field_validator("verification_id", "plan_id", "verifier_version")
    @classmethod
    def _non_empty(cls, value: str, info: Any) -> str:
        return _require_non_empty_str(value, field_name=info.field_name)

    @field_validator("plan_sha256", "evidence_snapshot_sha256", "report_sha256")
    @classmethod
    def _validate_hashes(cls, value: str, info: Any) -> str:
        return validate_sha256_hex(value, field_name=info.field_name)

    @field_validator("report_json", mode="before")
    @classmethod
    def _validate_report_json(cls, value: Any) -> str:
        return _normalize_json_text(value, field_name="report_json", require_dict_root=True)

    @field_validator("verified_at", mode="before")
    @classmethod
    def _validate_verified_at(cls, value: object) -> str:
        return normalize_utc_iso8601(value)  # type: ignore[arg-type]

    @model_validator(mode="after")
    def _verify_report_sha256(self) -> PlanVerificationRecord:
        expected = sha256_text(self.report_json)
        if not hmac.compare_digest(self.report_sha256, expected):
            raise DataValidationError(
                "report_sha256 does not match canonical SHA-256 of report_json."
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


class EvidenceReference(BaseModel):
    """Typed provenance pointer for a persisted evidence record and source document."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    evidence_id: str
    document_id: str | None = None
    record_type: str
    source_label: str
    locator: str
    content_sha256: str
    excerpt: str | None = None

    @field_validator("evidence_id", "record_type", "source_label", "locator")
    @classmethod
    def _non_empty(cls, value: str, info: Any) -> str:
        return _require_non_empty_str(value, field_name=info.field_name)

    @field_validator("document_id")
    @classmethod
    def _optional_document_id(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _require_non_empty_str(value, field_name="document_id")

    @field_validator("content_sha256")
    @classmethod
    def _validate_content_sha256(cls, value: str) -> str:
        return validate_sha256_hex(value, field_name="content_sha256")

    @field_validator("excerpt")
    @classmethod
    def _optional_excerpt(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return value.strip() or None


class PlanContainmentAction(BaseModel):
    """Executable containment action schema extracted deterministically from `plan_json`."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    action_key: str
    action_type: Literal["HOLD_TASK", "QUARANTINE_TASK"]
    target_batch_id: str
    target_facility_id: str
    quantity_text: str | None = None
    unit: str | None = None
    action_id: str | None = None
    rationale: str | None = None
    evidence_refs: list[EvidenceReference] = Field(default_factory=list)

    @field_validator("action_key", "target_batch_id", "target_facility_id")
    @classmethod
    def _non_empty(cls, value: object, info: Any) -> str:
        return _require_non_empty_str(value, field_name=info.field_name)

    @field_validator("action_id", "rationale")
    @classmethod
    def _optional_non_empty(cls, value: object, info: Any) -> str | None:
        if value is None:
            return None
        return _require_non_empty_str(value, field_name=info.field_name)

    @model_validator(mode="before")
    @classmethod
    def _validate_quantity_pair(cls, data: Any) -> Any:
        if isinstance(data, dict):
            qty_text, unit_text = to_storage_quantity_pair(
                data.get("quantity_text"),
                data.get("unit"),
            )
            updated = dict(data)
            updated["quantity_text"] = qty_text
            updated["unit"] = unit_text
            return updated
        return data


def extract_containment_actions_from_plan(
    plan: PlanRecord,
) -> tuple[dict[str, PlanContainmentAction], dict[str, str]]:
    """Parse `plan.plan_json` deterministically into executable containment actions.

    Returns `(containment_actions_by_key, non_containment_action_types_by_key)`.
    Rejects missing/empty/malformed `actions` lists or duplicate `action_key` values.
    """
    parsed = parse_json_object_or_array(plan.plan_json, field_name="plan_json")
    if not isinstance(parsed, dict):
        raise DataValidationError("plan_json must decode to a JSON object.")

    raw_actions = parsed.get("actions")
    if not isinstance(raw_actions, list) or len(raw_actions) == 0:
        raise DataValidationError(
            "plan_json must contain a non-empty 'actions' list of approved actions."
        )

    containment_actions: dict[str, PlanContainmentAction] = {}
    non_containment_types: dict[str, str] = {}
    seen_keys: set[str] = set()

    for index, raw_entry in enumerate(raw_actions):
        if not isinstance(raw_entry, dict):
            raise DataValidationError(f"plan_json.actions[{index}] must be a JSON object.")

        raw_type = _require_non_empty_str(
            raw_entry.get("action_type"),
            field_name=f"plan_json.actions[{index}].action_type",
        )
        raw_key_obj = raw_entry.get("action_key")
        cleaned_key: str | None = None
        if raw_key_obj is not None:
            cleaned_key = _require_non_empty_str(
                raw_key_obj,
                field_name=f"plan_json.actions[{index}].action_key",
            )
            if cleaned_key in seen_keys:
                raise DataValidationError(
                    f"Duplicate action_key {cleaned_key!r} inside plan_json.actions."
                )
            seen_keys.add(cleaned_key)

        if raw_type in EXECUTABLE_CONTAINMENT_ACTION_TYPES:
            try:
                validated = PlanContainmentAction.model_validate(raw_entry)
            except ValidationError as exc:
                raise DataValidationError(
                    f"Invalid containment action at plan_json.actions[{index}]: {exc}"
                ) from exc
            containment_actions[validated.action_key] = validated
        elif cleaned_key is not None:
            non_containment_types[cleaned_key] = raw_type

    return containment_actions, non_containment_types


def verify_containment_task_matches_plan(
    plan: PlanRecord,
    task: ContainmentTaskRecord,
) -> PlanContainmentAction:
    """Verify deterministically that `task` matches an approved containment action in `plan`."""
    if not hmac.compare_digest(task.plan_id, plan.plan_id):
        raise DataValidationError(
            f"Task {task.task_id!r} plan_id {task.plan_id!r} does not match plan {plan.plan_id!r}."
        )

    containment_actions, non_containment_types = extract_containment_actions_from_plan(plan)

    if task.action_key in non_containment_types:
        non_exec_type = non_containment_types[task.action_key]
        raise DataValidationError(
            f"Action {task.action_key!r} has non-containment action_type={non_exec_type!r}; "
            "only HOLD_TASK or QUARANTINE_TASK may create containment tasks."
        )

    matched = containment_actions.get(task.action_key)
    if matched is None:
        raise DataValidationError(
            f"Containment task action_key {task.action_key!r} is not present in approved "
            f"plan {plan.plan_id!r}."
        )

    if not hmac.compare_digest(matched.target_batch_id, task.target_batch_id):
        raise DataValidationError(
            f"Containment task target_batch_id {task.target_batch_id!r} does not match "
            f"approved action batch {matched.target_batch_id!r}."
        )

    if not hmac.compare_digest(matched.target_facility_id, task.target_facility_id):
        raise DataValidationError(
            f"Containment task target_facility_id {task.target_facility_id!r} does not match "
            f"approved action facility {matched.target_facility_id!r}."
        )

    task_qty, task_unit = to_storage_quantity_pair(task.quantity_text, task.unit)
    if matched.quantity_text != task_qty or matched.unit != task_unit:
        raise DataValidationError(
            "Containment task quantity/unit "
            f"({task_qty!r}, {task_unit!r}) does not match approved action "
            f"({matched.quantity_text!r}, {matched.unit!r})."
        )

    return matched



def verify_containment_action_evidence(
    action: PlanContainmentAction,
    *,
    case_id: str,
    evidence_records: Iterable[EvidenceRecord],
    source_documents: Iterable[SourceDocumentRecord],
) -> None:
    """Fail closed unless persisted evidence directly links the action batch to its facility.

    Each reference must resolve to a same-case evidence row and its source document.
    At least one referenced normalized row must contain both the target lot/batch
    identifier and facility identifier. This deliberately does not infer multi-hop
    relationships from separate rows or fuzzy matches.
    """
    cleaned_case_id = _require_non_empty_str(case_id, field_name="case_id")
    if not action.evidence_refs:
        raise DataValidationError(
            f"Containment action {action.action_key!r} has no evidence_refs; "
            "at least one persisted provenance reference is required."
        )

    evidence_by_id = {item.evidence_id: item for item in evidence_records}
    documents_by_id = {item.document_id: item for item in source_documents}
    supporting_reference_found = False

    for reference in action.evidence_refs:
        evidence = evidence_by_id.get(reference.evidence_id)
        if evidence is None:
            raise DataValidationError(
                f"Evidence reference {reference.evidence_id!r} does not resolve "
                "to a persisted record."
            )
        if evidence.case_id != cleaned_case_id:
            raise DataValidationError(
                f"Evidence reference {reference.evidence_id!r} belongs to another case."
            )
        if evidence.record_type != reference.record_type:
            raise DataValidationError(
                f"Evidence reference {reference.evidence_id!r} record_type does not match storage."
            )
        if evidence.document_id is None or reference.document_id is None:
            raise DataValidationError(
                f"Evidence reference {reference.evidence_id!r} is not bound to a source document."
            )
        if evidence.document_id != reference.document_id:
            raise DataValidationError(
                f"Evidence reference {reference.evidence_id!r} document_id does not match storage."
            )

        document = documents_by_id.get(reference.document_id)
        if document is None or document.case_id != cleaned_case_id:
            raise DataValidationError(
                f"Evidence reference {reference.evidence_id!r} source document is missing "
                "or belongs to another case."
            )
        if not hmac.compare_digest(document.sha256, reference.content_sha256):
            raise DataValidationError(
                f"Evidence reference {reference.evidence_id!r} content_sha256 does not match "
                "the persisted source document."
            )

        provenance = parse_json_object_or_array(
            evidence.provenance_json,
            field_name=f"evidence[{evidence.evidence_id}].provenance_json",
        )
        if not isinstance(provenance, dict):
            raise DataValidationError(
                f"Evidence reference {reference.evidence_id!r} provenance must be a JSON object."
            )
        if provenance.get("source_label") != reference.source_label:
            raise DataValidationError(
                f"Evidence reference {reference.evidence_id!r} source_label does not match storage."
            )
        if reference.source_label != document.filename:
            raise DataValidationError(
                f"Evidence reference {reference.evidence_id!r} source_label does not match "
                "the source document filename."
            )
        if provenance.get("locator") != reference.locator:
            raise DataValidationError(
                f"Evidence reference {reference.evidence_id!r} locator does not match storage."
            )

        normalized = parse_json_object_or_array(
            evidence.normalized_payload_json,
            field_name=f"evidence[{evidence.evidence_id}].normalized_payload_json",
        )
        if not isinstance(normalized, dict):
            raise DataValidationError(
                f"Evidence reference {reference.evidence_id!r} normalized payload "
                "must be an object."
            )

        # "lot" is the current normalizer's established field; "batch_id" is the
        # canonical field for new normalized records. Conflicting aliases fail closed.
        observed_batches = [
            normalized[key]
            for key in ("batch_id", "lot")
            if key in normalized
        ]
        batch_matches = bool(observed_batches) and all(
            isinstance(value, str) and hmac.compare_digest(value, action.target_batch_id)
            for value in observed_batches
        )
        facility_value = normalized.get("facility_id")
        facility_matches = (
            isinstance(facility_value, str)
            and hmac.compare_digest(facility_value, action.target_facility_id)
        )
        if batch_matches and facility_matches:
            supporting_reference_found = True

    if not supporting_reference_found:
        raise DataValidationError(
            f"Containment action {action.action_key!r} has valid source references, "
            "but none directly proves the target batch/facility relationship. "
            "A single normalized evidence row must contain matching 'batch_id' or 'lot' "
            "and 'facility_id' fields."
        )


def compute_evidence_snapshot_sha256(
    *,
    case_id: str,
    source_documents: Iterable[SourceDocumentRecord] = (),
    evidence_records: Iterable[EvidenceRecord] = (),
) -> str:
    """Build deterministic canonical evidence snapshot digest across case documents & evidence.

    Canonical rules:
    - Requires non-empty `case_id` and at least one source document or evidence record.
    - Enforces strict case scoping and rejects duplicate IDs.
    - Orders `source_documents` by `document_id` ASC and `evidence_records` by `evidence_id` ASC
      so insertion/query row order cannot alter the digest.
    - Serializes all canonical fields via `sha256_canonical_json` (sorted keys, compact JSON).
    """
    cleaned_case_id = _require_non_empty_str(case_id, field_name="case_id")

    docs_list = list(source_documents)
    evs_list = list(evidence_records)
    if not docs_list and not evs_list:
        raise DataValidationError(
            f"Cannot compute evidence snapshot for case {cleaned_case_id!r}: "
            "no source_documents or evidence_records exist."
        )

    seen_doc_ids: set[str] = set()
    for doc in docs_list:
        if doc.case_id != cleaned_case_id:
            raise DataValidationError(
                f"SourceDocument {doc.document_id!r} belongs to case {doc.case_id!r}, "
                f"expected {cleaned_case_id!r}."
            )
        if doc.document_id in seen_doc_ids:
            raise DataValidationError(
                f"Duplicate source_document {doc.document_id!r} in snapshot."
            )
        seen_doc_ids.add(doc.document_id)

    seen_ev_ids: set[str] = set()
    for ev in evs_list:
        if ev.case_id != cleaned_case_id:
            raise DataValidationError(
                f"EvidenceRecord {ev.evidence_id!r} belongs to case {ev.case_id!r}, "
                f"expected {cleaned_case_id!r}."
            )
        if ev.evidence_id in seen_ev_ids:
            raise DataValidationError(f"Duplicate evidence_record {ev.evidence_id!r} in snapshot.")
        seen_ev_ids.add(ev.evidence_id)

    sorted_docs = sorted(docs_list, key=lambda d: d.document_id)
    sorted_evs = sorted(evs_list, key=lambda e: e.evidence_id)

    snapshot_payload = {
        "snapshot_version": 1,
        "case_id": cleaned_case_id,
        "source_documents": [
            {
                "document_id": doc.document_id,
                "case_id": doc.case_id,
                "source_type": doc.source_type,
                "source_uri": doc.source_uri,
                "filename": doc.filename,
                "sha256": doc.sha256,
                "media_type": doc.media_type,
                "imported_at": doc.imported_at,
                "metadata_json": doc.metadata_json,
            }
            for doc in sorted_docs
        ],
        "evidence_records": [
            {
                "evidence_id": ev.evidence_id,
                "case_id": ev.case_id,
                "document_id": ev.document_id,
                "record_type": ev.record_type,
                "original_payload_json": ev.original_payload_json,
                "normalized_payload_json": ev.normalized_payload_json,
                "provenance_json": ev.provenance_json,
                "created_at": ev.created_at,
            }
            for ev in sorted_evs
        ],
    }
    return sha256_canonical_json(snapshot_payload)
