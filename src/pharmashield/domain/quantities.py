"""Authoritative decimal quantity and unit integrity helpers.

Rules enforced:
- Quantities are represented with Decimal strings or exact integers, never binary float.
- Quantity and unit are inseparable: neither may exist without the other.
- Unknown quantity remains None (SQL NULL), never coerced to zero.
- Incompatible units never aggregate together.
"""

from __future__ import annotations

from collections.abc import Iterable
from decimal import Decimal, InvalidOperation

from pydantic import BaseModel, ConfigDict, field_validator

from pharmashield.exceptions import DataValidationError, IncompatibleUnitsError


def parse_decimal_quantity(value: object, *, allow_negative: bool = False) -> Decimal:
    """Parse an authoritative quantity without allowing binary floats."""
    if isinstance(value, bool):
        raise DataValidationError("Boolean cannot be used as a quantity.")
    if isinstance(value, float):
        raise DataValidationError(
            "Binary float is forbidden for authoritative quantities; use Decimal, int, or str."
        )
    if isinstance(value, Decimal):
        dec = value
    elif isinstance(value, int):
        dec = Decimal(value)
    elif isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            raise DataValidationError("Quantity string must not be empty.")
        try:
            dec = Decimal(stripped)
        except InvalidOperation as exc:
            raise DataValidationError(f"Invalid decimal quantity string: {value!r}") from exc
    else:
        raise DataValidationError(f"Unsupported quantity type: {type(value).__name__}")

    if not dec.is_finite():
        raise DataValidationError(f"Quantity must be finite, got {value!r}.")
    if not allow_negative and dec < Decimal("0"):
        raise DataValidationError(f"Quantity must be non-negative, got {dec}.")
    return dec


def format_decimal_canonical(value: Decimal) -> str:
    """Format a finite Decimal cleanly without scientific notation artifacts."""
    normalized = value.normalize()
    text = format(normalized, "f")
    if "." in text:
        text = text.rstrip("0").rstrip(".")
    return "0" if text == "-0" else text


class Quantity(BaseModel):
    """Inseparable quantity amount and measurement unit."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    amount: Decimal
    unit: str

    @field_validator("amount", mode="before")
    @classmethod
    def _validate_amount(cls, value: object) -> Decimal:
        return parse_decimal_quantity(value)

    @field_validator("unit", mode="before")
    @classmethod
    def _validate_unit(cls, value: object) -> str:
        if not isinstance(value, str) or not value.strip():
            raise DataValidationError("Unit must be a non-empty string when quantity is provided.")
        return value.strip()

    @property
    def quantity_text(self) -> str:
        """Return canonical decimal string representation for SQLite storage."""
        return format_decimal_canonical(self.amount)

    def to_storage_pair(self) -> tuple[str, str]:
        """Return (quantity_text, unit) tuple for persistence."""
        return (self.quantity_text, self.unit)


def to_storage_quantity_pair(
    quantity_text: str | Decimal | int | None,
    unit: str | None,
) -> tuple[str | None, str | None]:
    """Validate and convert nullable quantity/unit inputs into storage pairs.

    Unknown quantity is represented as (None, None). Supplying only one of
    quantity_text or unit is rejected.
    """
    if isinstance(quantity_text, float):
        raise DataValidationError(
            "Binary float is forbidden for authoritative quantities; use Decimal, int, or str."
        )

    if quantity_text is None and unit is None:
        return (None, None)

    if quantity_text is None or unit is None:
        raise DataValidationError(
            "Quantity and unit are inseparable: both must be provided or both must be None."
        )

    qty = Quantity(amount=quantity_text, unit=unit)
    return qty.to_storage_pair()


def from_storage_quantity_pair(
    quantity_text: str | None,
    unit: str | None,
) -> Quantity | None:
    """Reconstruct a Quantity or None from SQLite columns, rejecting partial pairs."""
    if quantity_text is None and unit is None:
        return None
    if quantity_text is None or unit is None:
        raise DataValidationError(
            "Corrupt quantity/unit pair: quantity_text and unit must both be NULL or non-NULL."
        )
    return Quantity(amount=quantity_text, unit=unit)


def sum_quantities(quantities: Iterable[Quantity]) -> Quantity:
    """Sum quantities only if all have the exact same unit and at least one exists.

    Raises IncompatibleUnitsError when attempting to aggregate incompatible units.
    """
    items = list(quantities)
    if not items:
        raise DataValidationError("Cannot sum an empty sequence of quantities.")

    expected_unit = items[0].unit
    total = Decimal("0")
    for item in items:
        if item.unit != expected_unit:
            raise IncompatibleUnitsError(
                f"Cannot aggregate incompatible units: {expected_unit!r} and {item.unit!r}."
            )
        total += item.amount

    return Quantity(amount=total, unit=expected_unit)
