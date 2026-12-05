"""Deterministic UTC timestamp, canonical JSON, and SHA-256 helpers."""

from __future__ import annotations

import hashlib
import json
import math
from datetime import UTC, datetime
from typing import Any

from pharmashield.exceptions import DataValidationError


def utc_now_iso() -> str:
    """Return the current UTC timestamp formatted as ISO-8601 with 'Z' suffix."""
    return datetime.now(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")


def normalize_utc_iso8601(value: str | datetime) -> str:
    """Validate and normalize a datetime or ISO-8601 string to UTC ISO-8601 ('Z').

    Rejects naive datetimes (without explicit timezone offset) to prevent
    ambiguous local-time persistence.
    """
    if isinstance(value, datetime):
        dt = value
    elif isinstance(value, str):
        raw = value.strip()
        if not raw:
            raise DataValidationError("Timestamp must not be empty.")
        try:
            dt = datetime.fromisoformat(raw)
        except ValueError as exc:
            raise DataValidationError(f"Invalid ISO-8601 timestamp: {value!r}") from exc
    else:
        raise DataValidationError(f"Unsupported timestamp type: {type(value).__name__}")

    if dt.tzinfo is None or dt.utcoffset() is None:
        raise DataValidationError(
            f"Timestamp must include explicit UTC/timezone offset: {value!r}"
        )

    dt_utc = dt.astimezone(UTC)
    return dt_utc.isoformat(timespec="microseconds").replace("+00:00", "Z")


def _reject_non_standard_json_constant(constant: str) -> Any:
    raise DataValidationError(
        f"Non-standard JSON constant {constant!r} is forbidden in canonical JSON."
    )


def validate_strict_json_value(
    value: Any,
    *,
    field_name: str,
    allow_root_none: bool = False,
    require_dict_root: bool = False,
) -> Any:
    """Validate JSON values strictly without silent type coercion or data loss.

    Rejects root None/null, non-string dict keys, NaN/Infinity floats, and
    non-JSON Python types such as tuple, set, bytes, or custom objects.
    """
    if value is None and not allow_root_none:
        raise DataValidationError(f"{field_name} must not be None or JSON null.")
    if require_dict_root and not isinstance(value, dict):
        raise DataValidationError(
            f"{field_name} must be a JSON object (dict), got {type(value).__name__}."
        )
    _validate_json_node(value, field_name=field_name)
    return value


def _validate_json_node(node: Any, *, field_name: str) -> None:
    if node is None or isinstance(node, (str, bool, int)):
        return
    if isinstance(node, float):
        if not math.isfinite(node):
            raise DataValidationError(f"{field_name} contains non-finite float value {node!r}.")
        return
    if isinstance(node, list):
        for item in node:
            _validate_json_node(item, field_name=field_name)
        return
    if isinstance(node, dict):
        for key, val in node.items():
            if not isinstance(key, str):
                raise DataValidationError(
                    f"{field_name} dictionary keys must be str, got {type(key).__name__}."
                )
            _validate_json_node(val, field_name=field_name)
        return
    raise DataValidationError(
        f"Unsupported type {type(node).__name__} in {field_name}; "
        "only strict JSON types (dict, list, str, int, finite float, bool, None) are allowed."
    )


def canonical_json_dumps(payload: Any) -> str:
    """Serialize data deterministically with sorted keys and stable separators.

    Canonicalization contract (aligned with docs/SECURITY_AND_APPROVAL.md):
    - UTF-8 JSON with `sort_keys=True`
    - Compact stable separators `(",", ":")`
    - `ensure_ascii=False` and `allow_nan=False`
    - Strict type checking (no tuple->list or non-str key coercion)
    """
    _validate_json_node(payload, field_name="payload")
    try:
        return json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise DataValidationError(f"Payload is not valid canonical JSON: {exc}") from exc


def parse_json_object_or_array(raw_json: str, *, field_name: str) -> Any:
    """Parse a non-empty JSON string, rejecting NaN/Infinity constants."""
    if not isinstance(raw_json, str) or not raw_json.strip():
        raise DataValidationError(f"{field_name} must be a non-empty JSON string.")
    try:
        return json.loads(raw_json, parse_constant=_reject_non_standard_json_constant)
    except DataValidationError:
        raise
    except json.JSONDecodeError as exc:
        raise DataValidationError(f"{field_name} is not valid JSON: {exc}") from exc


def sha256_text(text: str) -> str:
    """Compute lowercase hexadecimal SHA-256 digest of UTF-8 text."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sha256_canonical_json(payload: Any) -> str:
    """Compute SHA-256 digest of a canonicalized JSON payload."""
    if isinstance(payload, str):
        parsed = parse_json_object_or_array(payload, field_name="payload")
        validate_strict_json_value(parsed, field_name="payload")
        return sha256_text(canonical_json_dumps(parsed))
    validate_strict_json_value(payload, field_name="payload")
    return sha256_text(canonical_json_dumps(payload))


def validate_sha256_hex(value: str, *, field_name: str = "sha256") -> str:
    """Validate and normalize a 64-character hexadecimal SHA-256 string."""
    if not isinstance(value, str):
        raise DataValidationError(f"{field_name} must be a string.")
    normalized = value.strip().lower()
    if len(normalized) != 64 or any(ch not in "0123456789abcdef" for ch in normalized):
        raise DataValidationError(
            f"{field_name} must be a 64-character lowercase hexadecimal SHA-256 digest."
        )
    return normalized
