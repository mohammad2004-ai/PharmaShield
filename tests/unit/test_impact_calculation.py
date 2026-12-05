"""Unit tests for deterministic, evidence-linked pharmaceutical impact calculation."""

from __future__ import annotations

from decimal import Decimal

import pytest
from pydantic import ValidationError

from pharmashield.domain import EvidenceReference, EvidenceStatus
from pharmashield.domain.impact import (
    IMPACT_CALCULATOR_VERSION,
    ImpactContribution,
    ImpactLine,
    calculate_impact,
)
from pharmashield.exceptions import DataValidationError


def _reference(evidence_id: str, row: int) -> EvidenceReference:
    return EvidenceReference(
        evidence_id=evidence_id,
        document_id=f"doc-{evidence_id}",
        record_type="inventory_balance",
        source_label="synthetic-inventory.csv",
        locator=f"row:{row}",
        content_sha256=f"{row:064x}",
    )


def _contribution(
    contribution_id: str,
    *,
    status: EvidenceStatus = EvidenceStatus.CONFIRMED,
    quantity_text: str | None = "1",
    unit: str | None = "boxes",
    batch_id: str = "LOT-001",
    facility_id: str = "FAC-001",
    evidence_id: str | None = None,
) -> ImpactContribution:
    return ImpactContribution(
        contribution_id=contribution_id,
        batch_id=batch_id,
        facility_id=facility_id,
        status=status,
        quantity_text=quantity_text,
        unit=unit,
        evidence_refs=[_reference(evidence_id or f"ev-{contribution_id}", 1)],
    )


def test_calculate_impact_aggregates_decimal_quantities_without_float_error() -> None:
    result = calculate_impact(
        [
            _contribution("confirmed-a", quantity_text="0.1"),
            _contribution("confirmed-b", quantity_text="0.2"),
            _contribution(
                "potential-a",
                status=EvidenceStatus.POTENTIAL,
                quantity_text="0.35",
            ),
        ]
    )

    assert result.calculator_version == IMPACT_CALCULATOR_VERSION
    assert result.contribution_count == 3
    assert len(result.lines) == 1
    line = result.lines[0]
    assert line.confirmed_quantity_text == "0.3"
    assert line.potential_quantity_text == "0.35"
    assert line.unit == "boxes"
    assert line.unknown_quantity is False
    assert line.contribution_count == 3


def test_calculate_impact_never_sums_across_different_units() -> None:
    result = calculate_impact(
        [
            _contribution("boxes", quantity_text="3", unit="boxes"),
            _contribution("vials", quantity_text="7", unit="vials"),
        ]
    )

    assert len(result.lines) == 2
    by_unit = {line.unit: line for line in result.lines}
    assert by_unit["boxes"].confirmed_quantity_text == "3"
    assert by_unit["vials"].confirmed_quantity_text == "7"


def test_unknown_and_conflicting_quantities_are_not_treated_as_zero() -> None:
    result = calculate_impact(
        [
            _contribution("known-zero", quantity_text="0", unit="boxes"),
            _contribution(
                "missing-amount",
                status=EvidenceStatus.CONFIRMED,
                quantity_text=None,
                unit=None,
            ),
            _contribution(
                "conflicting-amount",
                status=EvidenceStatus.CONFLICTING,
                quantity_text="9",
                unit="boxes",
            ),
            _contribution(
                "unresolved-amount",
                status=EvidenceStatus.UNRESOLVED,
                quantity_text=None,
                unit=None,
            ),
        ]
    )

    assert len(result.lines) == 2
    by_unit = {line.unit: line for line in result.lines}

    known_unit_line = by_unit["boxes"]
    assert known_unit_line.confirmed_quantity_text == "0"
    assert known_unit_line.unknown_quantity is True
    assert known_unit_line.unknown_contribution_count == 1
    assert known_unit_line.unknown_evidence_refs[0].evidence_id == "ev-conflicting-amount"

    unknown_unit_line = by_unit[None]
    assert unknown_unit_line.confirmed_quantity_text is None
    assert unknown_unit_line.potential_quantity_text is None
    assert unknown_unit_line.unknown_quantity is True
    assert unknown_unit_line.unknown_contribution_count == 2


def test_impact_calculation_is_deterministic_and_input_order_independent() -> None:
    first = _contribution("b", quantity_text="2", evidence_id="ev-b")
    second = _contribution("a", quantity_text="1", evidence_id="ev-a")

    result_one = calculate_impact([first, second])
    result_two = calculate_impact([second, first])

    assert result_one == result_two
    assert result_one.input_sha256 == result_two.input_sha256
    assert result_one.assessment_sha256 == result_two.assessment_sha256
    assert [ref.evidence_id for ref in result_one.lines[0].evidence_refs] == [
        "ev-a",
        "ev-b",
    ]


def test_duplicate_contribution_ids_and_empty_inputs_are_rejected() -> None:
    first = _contribution("duplicate")
    second = _contribution("duplicate", quantity_text="2")

    with pytest.raises(DataValidationError, match="at least one contribution"):
        calculate_impact([])

    with pytest.raises(DataValidationError, match="Duplicate impact contribution_id"):
        calculate_impact([first, second])


def test_contribution_rejects_float_quantity_and_missing_provenance() -> None:
    with pytest.raises(DataValidationError, match="Binary float"):
        ImpactContribution(
            contribution_id="float",
            batch_id="LOT-001",
            facility_id="FAC-001",
            status=EvidenceStatus.CONFIRMED,
            quantity_text=1.5,  # type: ignore[arg-type]
            unit="boxes",
            evidence_refs=[_reference("ev-float", 1)],
        )

    with pytest.raises(ValidationError):
        ImpactContribution(
            contribution_id="without-evidence",
            batch_id="LOT-001",
            facility_id="FAC-001",
            status=EvidenceStatus.CONFIRMED,
            quantity_text="1",
            unit="boxes",
            evidence_refs=[],
        )


def test_impact_line_rejects_numeric_quantity_without_unit() -> None:
    reference = _reference("ev-invalid-line", 1)
    with pytest.raises(DataValidationError, match="requires a measurement unit"):
        ImpactLine(
            batch_id="LOT-001",
            facility_id="FAC-001",
            confirmed_quantity_text="2",
            unit=None,
            contribution_count=1,
            unknown_contribution_count=0,
            unknown_quantity=False,
            evidence_refs=[reference],
        )
