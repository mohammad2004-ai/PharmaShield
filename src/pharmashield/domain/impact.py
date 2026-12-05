"""Deterministic, evidence-linked pharmaceutical impact aggregation.

This module aggregates already-traced contributions. It does not discover supply-chain
relationships, upgrade POTENTIAL evidence to CONFIRMED, or infer missing quantities.
Those decisions belong to the deterministic trace/reconciliation stage.
"""

from __future__ import annotations

from collections.abc import Iterable
from decimal import Decimal
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from pharmashield.domain.enums import EvidenceStatus
from pharmashield.domain.models import EvidenceReference
from pharmashield.domain.quantities import (
    format_decimal_canonical,
    from_storage_quantity_pair,
    parse_decimal_quantity,
    to_storage_quantity_pair,
)
from pharmashield.domain.utils import (
    canonical_json_dumps,
    sha256_canonical_json,
    validate_sha256_hex,
)
from pharmashield.exceptions import DataValidationError

IMPACT_CALCULATOR_VERSION = "pharmashield-impact-calculator/1.0"


def _require_non_empty(value: object, *, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise DataValidationError(f"{field_name} must be a non-empty string.")
    return value.strip()


def _reference_sort_key(reference: EvidenceReference) -> tuple[str, ...]:
    return (
        reference.evidence_id,
        reference.document_id or "",
        reference.record_type,
        reference.source_label,
        reference.locator,
        reference.content_sha256,
        reference.excerpt or "",
    )


def _deduplicate_references(
    references: Iterable[EvidenceReference],
) -> list[EvidenceReference]:
    unique = {
        canonical_json_dumps(reference.model_dump(mode="json")): reference
        for reference in references
    }
    return sorted(unique.values(), key=_reference_sort_key)


class ImpactContribution(BaseModel):
    """One trace/reconciliation contribution supplied to the deterministic calculator.

    Status and source references must come from the deterministic investigation layer.
    A contribution is not proof merely because it passes this schema.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    contribution_id: str
    batch_id: str
    facility_id: str
    status: EvidenceStatus
    quantity_text: str | None = None
    unit: str | None = None
    evidence_refs: list[EvidenceReference] = Field(min_length=1)

    @field_validator("contribution_id", "batch_id", "facility_id")
    @classmethod
    def _non_empty(cls, value: str, info: Any) -> str:
        return _require_non_empty(value, field_name=info.field_name)

    @model_validator(mode="before")
    @classmethod
    def _normalize_quantity_pair(cls, data: Any) -> Any:
        if isinstance(data, dict):
            quantity_text, unit = to_storage_quantity_pair(
                data.get("quantity_text"),
                data.get("unit"),
            )
            normalized = dict(data)
            normalized["quantity_text"] = quantity_text
            normalized["unit"] = unit
            return normalized
        return data


class ImpactLine(BaseModel):
    """Aggregated impact for one batch/facility/exact-unit combination.

    A missing confirmed/potential amount is None, not zero. Unknown contributions are
    counted and retain their own evidence references; they are never added numerically.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    batch_id: str
    facility_id: str
    unit: str | None = None
    confirmed_quantity_text: str | None = None
    potential_quantity_text: str | None = None
    unknown_quantity: bool = False
    contribution_count: int = Field(ge=1)
    unknown_contribution_count: int = Field(ge=0)
    evidence_refs: list[EvidenceReference] = Field(min_length=1)
    unknown_evidence_refs: list[EvidenceReference] = Field(default_factory=list)

    @field_validator("batch_id", "facility_id")
    @classmethod
    def _non_empty_ids(cls, value: str, info: Any) -> str:
        return _require_non_empty(value, field_name=info.field_name)

    @field_validator("unit")
    @classmethod
    def _optional_unit(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _require_non_empty(value, field_name="unit")

    @field_validator("confirmed_quantity_text", "potential_quantity_text")
    @classmethod
    def _canonical_quantity(cls, value: str | None, info: Any) -> str | None:
        if value is None:
            return None
        amount = parse_decimal_quantity(value)
        return format_decimal_canonical(amount)

    @model_validator(mode="after")
    def _validate_unit_and_unknown_state(self) -> ImpactLine:
        if (
            self.unit is None
            and (
                self.confirmed_quantity_text is not None
                or self.potential_quantity_text is not None
            )
        ):
            raise DataValidationError("A numeric impact quantity requires a measurement unit.")
        if self.unknown_quantity != (self.unknown_contribution_count > 0):
            raise DataValidationError(
                "unknown_quantity must be true exactly when unknown contributions exist."
            )
        if self.unknown_quantity != bool(self.unknown_evidence_refs):
            raise DataValidationError(
                "unknown_evidence_refs must be present exactly when unknown_quantity is true."
            )
        return self


class ImpactAssessment(BaseModel):
    """Deterministic impact result with canonical input and output fingerprints."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    calculator_version: str
    input_sha256: str
    assessment_sha256: str
    contribution_count: int = Field(ge=1)
    lines: list[ImpactLine] = Field(min_length=1)

    @field_validator("calculator_version")
    @classmethod
    def _non_empty_version(cls, value: str) -> str:
        return _require_non_empty(value, field_name="calculator_version")

    @field_validator("input_sha256", "assessment_sha256")
    @classmethod
    def _validate_hashes(cls, value: str, info: Any) -> str:
        return validate_sha256_hex(value, field_name=info.field_name)


def calculate_impact(
    contributions: Iterable[ImpactContribution],
) -> ImpactAssessment:
    """Aggregate confirmed and potential quantities without erasing uncertainty.

    Rules:
    - CONFIRMED + known quantity contributes only to confirmed_quantity_text.
    - POTENTIAL + known quantity contributes only to potential_quantity_text.
    - All other states, and confirmed/potential records with unknown quantity, are
      counted as unknown and excluded from numeric totals.
    - Aggregation is partitioned by exact batch, facility, and unit. No unit conversion
      or cross-unit sum is attempted.
    - A known numeric zero remains "0"; absent amounts remain None.
    """
    items = list(contributions)
    if not items:
        raise DataValidationError("calculate_impact requires at least one contribution.")

    ordered = sorted(items, key=lambda item: item.contribution_id)
    seen_ids: set[str] = set()
    for item in ordered:
        if item.contribution_id in seen_ids:
            raise DataValidationError(
                f"Duplicate impact contribution_id: {item.contribution_id!r}."
            )
        seen_ids.add(item.contribution_id)

    input_payload = [item.model_dump(mode="json") for item in ordered]
    input_sha256 = sha256_canonical_json(input_payload)

    groups: dict[tuple[str, str, str | None], dict[str, Any]] = {}
    for item in ordered:
        quantity = from_storage_quantity_pair(item.quantity_text, item.unit)
        unit = quantity.unit if quantity is not None else None
        key = (item.batch_id, item.facility_id, unit)
        group = groups.setdefault(
            key,
            {
                "confirmed_total": Decimal("0"),
                "confirmed_seen": False,
                "potential_total": Decimal("0"),
                "potential_seen": False,
                "unknown_count": 0,
                "contribution_count": 0,
                "evidence_refs": [],
                "unknown_evidence_refs": [],
            },
        )
        group["contribution_count"] += 1
        group["evidence_refs"].extend(item.evidence_refs)

        if item.status == EvidenceStatus.CONFIRMED and quantity is not None:
            group["confirmed_total"] += quantity.amount
            group["confirmed_seen"] = True
        elif item.status == EvidenceStatus.POTENTIAL and quantity is not None:
            group["potential_total"] += quantity.amount
            group["potential_seen"] = True
        else:
            group["unknown_count"] += 1
            group["unknown_evidence_refs"].extend(item.evidence_refs)

    lines: list[ImpactLine] = []
    for (batch_id, facility_id, unit), group in sorted(
        groups.items(),
        key=lambda pair: (pair[0][0], pair[0][1], pair[0][2] or ""),
    ):
        unknown_count = int(group["unknown_count"])
        lines.append(
            ImpactLine(
                batch_id=batch_id,
                facility_id=facility_id,
                unit=unit,
                confirmed_quantity_text=(
                    format_decimal_canonical(group["confirmed_total"])
                    if group["confirmed_seen"]
                    else None
                ),
                potential_quantity_text=(
                    format_decimal_canonical(group["potential_total"])
                    if group["potential_seen"]
                    else None
                ),
                unknown_quantity=unknown_count > 0,
                contribution_count=int(group["contribution_count"]),
                unknown_contribution_count=unknown_count,
                evidence_refs=_deduplicate_references(group["evidence_refs"]),
                unknown_evidence_refs=_deduplicate_references(
                    group["unknown_evidence_refs"]
                ),
            )
        )

    assessment_payload = {
        "calculator_version": IMPACT_CALCULATOR_VERSION,
        "input_sha256": input_sha256,
        "contribution_count": len(ordered),
        "lines": [line.model_dump(mode="json") for line in lines],
    }
    return ImpactAssessment(
        **assessment_payload,
        assessment_sha256=sha256_canonical_json(assessment_payload),
    )
