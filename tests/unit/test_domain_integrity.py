"""Unit tests for config, UTC timestamps, quantities, units, and boundary models."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone
from decimal import Decimal
from pathlib import Path

import pytest
from pydantic import ValidationError

from pharmashield.config import DEFAULT_DB_PATH, AppSettings, StorageConfig, get_storage_config
from pharmashield.domain import (
    ApprovalDecision,
    CaseRecord,
    CaseStatus,
    ContainmentTaskRecord,
    EvidenceRecord,
    Quantity,
    SourceDocumentRecord,
    TaskStatus,
    canonical_json_dumps,
    from_storage_quantity_pair,
    normalize_utc_iso8601,
    parse_decimal_quantity,
    sha256_canonical_json,
    sha256_text,
    sum_quantities,
    to_storage_quantity_pair,
    utc_now_iso,
)
from pharmashield.exceptions import (
    DatabaseConfigurationError,
    DataValidationError,
    IncompatibleUnitsError,
)


def test_default_storage_config_uses_approved_runtime_path() -> None:
    cfg = get_storage_config()
    assert cfg.db_path == Path("data/runtime/pharmashield.db")
    assert cfg.db_path == DEFAULT_DB_PATH
    assert cfg.foreign_keys is True
    assert cfg.busy_timeout_ms > 0
    assert cfg.journal_mode == "WAL"
    assert cfg.require_wal is True


def test_app_settings_from_env_parses_values() -> None:
    settings = AppSettings.from_env(
        {
            "PHARMASHIELD_ENV": "test",
            "PHARMASHIELD_DB_PATH": "data/runtime/custom.db",
            "PHARMASHIELD_BUSY_TIMEOUT_MS": "7500",
            "PHARMASHIELD_REQUIRE_WAL": "true",
        }
    )
    assert settings.env == "test"
    assert settings.storage.db_path == Path("data/runtime/custom.db")
    assert settings.storage.busy_timeout_ms == 7500
    assert settings.storage.require_wal is True

    with pytest.raises(DatabaseConfigurationError):
        AppSettings.from_env({"PHARMASHIELD_BUSY_TIMEOUT_MS": "not_an_int"})


def test_storage_config_rejects_unknown_fields_and_invalid_timeout() -> None:
    with pytest.raises(ValidationError):
        StorageConfig(unknown_option="x")  # type: ignore[call-arg]
    with pytest.raises(ValidationError):
        StorageConfig(busy_timeout_ms=0)


def test_utc_iso8601_normalization_and_naive_rejection() -> None:
    now_iso = utc_now_iso()
    assert now_iso.endswith("Z")
    parsed = datetime.fromisoformat(now_iso)
    assert parsed.tzinfo == UTC

    plus_three = datetime(2026, 12, 4, 15, 30, 0, tzinfo=timezone(timedelta(hours=3)))
    assert normalize_utc_iso8601(plus_three) == "2026-12-04T12:30:00.000000Z"
    assert normalize_utc_iso8601("2026-12-04T15:30:00+03:00") == "2026-12-04T12:30:00.000000Z"

    with pytest.raises(DataValidationError):
        normalize_utc_iso8601("2026-12-04T12:30:00")

    with pytest.raises(DataValidationError):
        normalize_utc_iso8601("")


def test_canonical_json_and_hashing_determinism() -> None:
    a = {"b": 2, "a": [1, {"y": "z", "x": 10}]}
    b = {"a": [1, {"x": 10, "y": "z"}], "b": 2}
    assert canonical_json_dumps(a) == canonical_json_dumps(b)
    assert sha256_canonical_json(a) == sha256_canonical_json(b)
    assert len(sha256_text("synthetic")) == 64


def test_quantity_rejects_binary_floats_and_preserves_decimal_precision() -> None:
    with pytest.raises(DataValidationError):
        parse_decimal_quantity(12.5)
    with pytest.raises(DataValidationError):
        Quantity(amount=12.5, unit="tablets")  # type: ignore[arg-type]
    with pytest.raises(DataValidationError):
        to_storage_quantity_pair(1.25, "boxes")  # type: ignore[arg-type]
    with pytest.raises(DataValidationError):
        parse_decimal_quantity(True)
    with pytest.raises(DataValidationError):
        parse_decimal_quantity("NaN")
    with pytest.raises(DataValidationError):
        parse_decimal_quantity("-5")

    qty = Quantity(amount="0.100", unit="kg")
    assert qty.amount == Decimal("0.100")
    assert qty.to_storage_pair() == ("0.1", "kg")


def test_quantity_and_unit_inseparability_and_unknown_null_distinction() -> None:
    assert to_storage_quantity_pair(None, None) == (None, None)
    assert from_storage_quantity_pair(None, None) is None

    # Known zero stays "0" with its unit; unknown stays None (NULL)
    assert to_storage_quantity_pair("0", "vials") == ("0", "vials")
    zero_qty = from_storage_quantity_pair("0", "vials")
    assert zero_qty is not None
    assert zero_qty.amount == Decimal("0")
    assert zero_qty.unit == "vials"

    with pytest.raises(DataValidationError):
        to_storage_quantity_pair("10", None)
    with pytest.raises(DataValidationError):
        to_storage_quantity_pair(None, "boxes")
    with pytest.raises(DataValidationError):
        to_storage_quantity_pair("10", "   ")
    with pytest.raises(DataValidationError):
        from_storage_quantity_pair("10", None)


def test_incompatible_units_cannot_be_aggregated() -> None:
    q1 = Quantity(amount="12", unit="boxes")
    q2 = Quantity(amount="8", unit="boxes")
    total = sum_quantities([q1, q2])
    assert total.amount == Decimal("20")
    assert total.unit == "boxes"

    q_other = Quantity(amount="100", unit="tablets")
    with pytest.raises(IncompatibleUnitsError):
        sum_quantities([q1, q_other])


def test_trust_boundary_models_forbid_unknown_fields_and_binary_blobs() -> None:
    now = utc_now_iso()
    with pytest.raises(ValidationError):
        CaseRecord(
            case_id="case-001",
            title="Synthetic Recall Case",
            status=CaseStatus.NEW,
            created_at=now,
            updated_at=now,
            unexpected_field="bad",  # type: ignore[call-arg]
        )

    with pytest.raises(ValidationError):
        SourceDocumentRecord(
            document_id="doc-001",
            case_id="case-001",
            source_type="synthetic_fixture",
            source_uri="data/scenarios/sample.json",
            filename="sample.json",
            sha256="a" * 64,
            media_type="application/json",
            imported_at=now,
            file_bytes=b"not-allowed",  # type: ignore[call-arg]
        )

    with pytest.raises(DataValidationError):
        ContainmentTaskRecord(
            task_id="task-001",
            plan_id="plan-001",
            action_key="act-001",
            target_batch_id="LOT-SYNTH-01",
            target_facility_id="FAC-SYNTH-01",
            quantity_text="25",
            unit=None,
            status=TaskStatus.PENDING,
            created_at=now,
            created_by="operator-demo",
        )

    ev = EvidenceRecord(
        evidence_id="ev-001",
        case_id="case-001",
        document_id=None,
        record_type="receipt",
        original_payload_json={"qty_raw": "24 boxes", "lot_raw": "lot-01"},
        normalized_payload_json={"quantity": "24", "unit": "boxes", "lot": "LOT-01"},
        provenance_json={"source_label": "synth.csv", "locator": "row:2"},
        created_at=now,
    )
    assert '"qty_raw":"24 boxes"' in ev.original_payload_json
    assert '"lot":"LOT-01"' in ev.normalized_payload_json
    assert ApprovalDecision.APPROVE.value == "APPROVE"
