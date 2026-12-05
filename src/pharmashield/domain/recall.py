"""Typed recall intelligence derived from source-backed FDA enforcement records."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from pharmashield.domain.enums import EvidenceStatus
from pharmashield.domain.models import EvidenceReference
from pharmashield.domain.utils import validate_sha256_hex
from pharmashield.exceptions import DataValidationError

RECALL_INTELLIGENCE_VERSION = "pharmashield-recall-intelligence/1.0"
OPENFDA_DRUG_ENFORCEMENT_SOURCE_TYPE = "openfda_drug_enforcement_json"
OPENFDA_RECALL_STATUS_WARNING = (
    "The openFDA enforcement status is a published snapshot and may not reflect the "
    "current recall lifecycle after classification. Do not use this dataset alone for "
    "public alerts or lifecycle tracking."
)
RECALL_LOT_CANDIDATE_POLICY = (
    "Lot identifiers extracted from code_info are potential candidates only. "
    "They require human/source review and corroborating same-batch evidence before "
    "they may be treated as an investigation match."
)


def _non_empty(value: object, *, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise DataValidationError(f"{field_name} must be a non-empty string.")
    return value.strip()


class RecallLotCandidate(BaseModel):
    """A literal lot/batch token extracted from FDA code_info, never a confirmed match."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    candidate_id: str
    lot_value: str
    source_field: str = "code_info"
    source_excerpt: str
    status: EvidenceStatus = EvidenceStatus.POTENTIAL
    evidence_ref: EvidenceReference

    @field_validator("candidate_id", "lot_value", "source_field", "source_excerpt")
    @classmethod
    def _validate_text(cls, value: str, info: Any) -> str:
        return _non_empty(value, field_name=info.field_name)

    @model_validator(mode="after")
    def _candidate_is_never_confirmed(self) -> RecallLotCandidate:
        if self.status != EvidenceStatus.POTENTIAL:
            raise DataValidationError(
                "FDA code_info lot candidates must remain POTENTIAL until independently "
                "corroborated."
            )
        if self.source_field != "code_info":
            raise DataValidationError("Recall lot candidates must originate from code_info.")
        return self


class RecallProductIntelligence(BaseModel):
    """One product-level enforcement result with preserved source provenance."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    evidence_id: str
    event_id: str
    recall_number: str | None = None
    product_description: str
    recalling_firm: str | None = None
    classification: str | None = None
    reported_status: str | None = None
    reason_for_recall: str | None = None
    product_quantity_text: str | None = None
    recall_initiation_date: str | None = None
    center_classification_date: str | None = None
    report_date: str | None = None
    termination_date: str | None = None
    distribution_pattern: str | None = None
    code_info: str | None = None
    product_type: str | None = None
    voluntary_mandated: str | None = None
    initial_firm_notification: str | None = None
    candidate_lots: list[RecallLotCandidate] = Field(default_factory=list)
    source_ref: EvidenceReference
    status_notice: str = OPENFDA_RECALL_STATUS_WARNING
    lot_candidate_policy: str = RECALL_LOT_CANDIDATE_POLICY

    @field_validator("evidence_id", "event_id", "product_description")
    @classmethod
    def _required_text(cls, value: str, info: Any) -> str:
        return _non_empty(value, field_name=info.field_name)

    @field_validator(
        "recall_number",
        "recalling_firm",
        "classification",
        "reported_status",
        "reason_for_recall",
        "product_quantity_text",
        "recall_initiation_date",
        "center_classification_date",
        "report_date",
        "termination_date",
        "distribution_pattern",
        "code_info",
        "product_type",
        "voluntary_mandated",
        "initial_firm_notification",
    )
    @classmethod
    def _optional_text(cls, value: str | None, info: Any) -> str | None:
        if value is None:
            return None
        return value.strip() or None


class RecallIntelligenceAssessment(BaseModel):
    """Case-scoped recall product set and potential investigation lot targets."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    case_id: str
    source_document_ids: list[str] = Field(min_length=1)
    source_document_sha256: dict[str, str]
    api_last_updated_by_document: dict[str, str | None] = Field(default_factory=dict)
    products: list[RecallProductIntelligence] = Field(min_length=1)
    intake_version: str = RECALL_INTELLIGENCE_VERSION
    lot_candidate_policy: str = RECALL_LOT_CANDIDATE_POLICY
    status_notice: str = OPENFDA_RECALL_STATUS_WARNING

    @field_validator("case_id", "intake_version")
    @classmethod
    def _required_text(cls, value: str, info: Any) -> str:
        return _non_empty(value, field_name=info.field_name)

    @field_validator("source_document_sha256")
    @classmethod
    def _validate_document_hashes(cls, value: dict[str, str]) -> dict[str, str]:
        return {
            key: validate_sha256_hex(digest, field_name=f"source_document_sha256[{key}]")
            for key, digest in value.items()
        }

    @property
    def candidate_lots(self) -> list[RecallLotCandidate]:
        """Return all literal lot candidates without silently deduplicating product scope."""
        return [
            candidate
            for product in self.products
            for candidate in product.candidate_lots
        ]

    @property
    def target_count(self) -> int:
        """Number of potential lot candidates, not confirmed impacted batches."""
        return len(self.candidate_lots)
