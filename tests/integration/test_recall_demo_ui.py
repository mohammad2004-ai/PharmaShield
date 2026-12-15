"""UI interaction regression; automated simulated review, not actual operator approval."""
import json
from pathlib import Path

from streamlit.testing.v1 import AppTest


def by_label(elements, label):
    return next(element for element in elements if element.label == label)


def test_synthetic_review_requires_login_confirmation_and_explicit_execution(tmp_path, monkeypatch):
    secret = "ui-regression-synthetic-demo-credential-0123456789"
    monkeypatch.setenv("PHARMASHIELD_APP_DATA", str(tmp_path))
    monkeypatch.setenv("PHARMASHIELD_SYNTHETIC_DEMO", "1")
    monkeypatch.setenv("PHARMASHIELD_DEMO_APPROVAL_SECRET", secret)
    script = Path(__file__).parents[2] / "src/pharmashield/app/streamlit_app.py"
    at = AppTest.from_file(str(script), default_timeout=15).run()
    by_label(at.button, "Create synthetic recall bundle").click().run()
    assert not at.exception
    by_label(at.button, "Prepare verified synthetic hold plan").click().run()
    assert not at.exception
    assert not any(button.label == "Create approved local demo hold" for button in at.button)
    by_label(at.text_input, "Local demo credential from the launcher terminal").set_value(secret)
    by_label(at.button, "Unlock human demo review").click().run()
    assert by_label(at.button, "Create approved local demo hold").disabled
    by_label(at.selectbox, "Human decision").select("APPROVE")
    by_label(at.button, "Record human decision").click().run()
    assert any("Review the plan" in error.value for error in at.error)
    assert by_label(at.button, "Create approved local demo hold").disabled
    by_label(at.text_area, "Human review reason").set_value("Automated UI regression review.")
    at.checkbox[0].check()
    by_label(at.button, "Record human decision").click().run()
    assert not at.exception
    assert not by_label(at.button, "Create approved local demo hold").disabled
    before = json.loads((tmp_path / "recall-result.json").read_text(encoding="utf-8"))
    assert before["status"] == "AWAITING_HUMAN_REVIEW"
    assert before["cases"][0]["tasks"] == []
    by_label(at.button, "Create approved local demo hold").click().run()
    assert not at.exception
    report = json.loads((tmp_path / "recall-result.json").read_text(encoding="utf-8"))
    assert report["status"] == "COMPLETE"
    assert len(report["audit_events"]) == 1
    assert report["cases"][0]["tasks"][0]["quantity_text"] == "12"
    assert secret not in json.dumps(report)


def test_wrong_credential_logs_diagnostic_without_exposing_secret(tmp_path, monkeypatch):
    secret = "ui-regression-synthetic-demo-credential-0123456789"
    wrong_secret = "wrong-operator-credential-do-not-leak-0123456789"
    diag_dir = tmp_path / "diag"
    monkeypatch.setenv("PHARMASHIELD_APP_DATA", str(tmp_path))
    monkeypatch.setenv("PHARMASHIELD_DIAGNOSTICS_PATH", str(diag_dir))
    monkeypatch.setenv("PHARMASHIELD_SYNTHETIC_DEMO", "1")
    monkeypatch.setenv("PHARMASHIELD_DEMO_APPROVAL_SECRET", secret)
    script = Path(__file__).parents[2] / "src/pharmashield/app/streamlit_app.py"
    at = AppTest.from_file(str(script), default_timeout=15).run()
    by_label(at.button, "Create synthetic recall bundle").click().run()
    by_label(at.button, "Prepare verified synthetic hold plan").click().run()
    by_label(at.text_input, "Local demo credential from the launcher terminal").set_value(
        wrong_secret
    )
    by_label(at.button, "Unlock human demo review").click().run()
    assert any("Demo credential rejected" in err.value for err in at.error)
    assert any("Diagnostic:" in err.value for err in at.error)
    diag_files = list(diag_dir.glob("*.json"))
    assert len(diag_files) == 1
    diag_text = diag_files[0].read_text(encoding="utf-8")
    assert secret not in diag_text
    assert wrong_secret not in diag_text


def test_whitespace_paste_and_rotated_secret_cache_invalidation(tmp_path, monkeypatch):
    secret_v1 = "first-operator-credential-0123456789-abcdefghij"
    secret_v2 = "second-operator-credential-0123456789-klmnopqrs"
    monkeypatch.setenv("PHARMASHIELD_APP_DATA", str(tmp_path))
    monkeypatch.setenv("PHARMASHIELD_DIAGNOSTICS_PATH", str(tmp_path / "diag"))
    monkeypatch.setenv("PHARMASHIELD_SYNTHETIC_DEMO", "1")
    monkeypatch.setenv("PHARMASHIELD_DEMO_APPROVAL_SECRET", secret_v1)
    script = Path(__file__).parents[2] / "src/pharmashield/app/streamlit_app.py"
    at = AppTest.from_file(str(script), default_timeout=15).run()
    by_label(at.button, "Create synthetic recall bundle").click().run()
    by_label(at.button, "Prepare verified synthetic hold plan").click().run()
    by_label(at.text_input, "Local demo credential from the launcher terminal").set_value(
        f"  {secret_v1}\n"
    )
    by_label(at.button, "Unlock human demo review").click().run()
    assert not at.exception
    assert "synthetic_approval_session" in at.session_state

    # Rotate credential in env: cached demo resource must refresh and stale session must clear.
    monkeypatch.setenv("PHARMASHIELD_DEMO_APPROVAL_SECRET", secret_v2)
    at.run()
    assert "synthetic_approval_session" not in at.session_state
    by_label(at.text_input, "Local demo credential from the launcher terminal").set_value(
        secret_v1
    )
    by_label(at.button, "Unlock human demo review").click().run()
    assert any("Demo credential rejected" in err.value for err in at.error)
    by_label(at.text_input, "Local demo credential from the launcher terminal").set_value(
        secret_v2
    )
    by_label(at.button, "Unlock human demo review").click().run()
    assert "synthetic_approval_session" in at.session_state


def test_unconfigured_demo_secret_shows_clear_error(tmp_path, monkeypatch):
    monkeypatch.setenv("PHARMASHIELD_APP_DATA", str(tmp_path))
    monkeypatch.setenv("PHARMASHIELD_SYNTHETIC_DEMO", "1")
    monkeypatch.delenv("PHARMASHIELD_DEMO_APPROVAL_SECRET", raising=False)
    script = Path(__file__).parents[2] / "src/pharmashield/app/streamlit_app.py"
    at = AppTest.from_file(str(script), default_timeout=15).run()
    by_label(at.button, "Create synthetic recall bundle").click().run()
    by_label(at.button, "Prepare verified synthetic hold plan").click().run()
    assert any("not configured" in err.value for err in at.error)
