"""Streamlit frontend interaction tests; no model or vector calls are mocked as live."""
from pathlib import Path

from streamlit.testing.v1 import AppTest


def test_case_creation_and_evidence_intake_ui(tmp_path, monkeypatch):
    monkeypatch.setenv("PHARMASHIELD_APP_DATA", str(tmp_path / "ui"))
    script = Path(__file__).parents[2] / "src/pharmashield/app/streamlit_app.py"
    app = AppTest.from_file(str(script), default_timeout=20).run()
    assert not app.exception
    app.text_input[0].set_value("Synthetic UI case")
    app.button[0].click().run()
    assert not app.exception
    app.text_area[0].set_value("Synthetic receipt: Cedar LOT-UI-001")
    # Existing case button remains first; source persistence is second.
    next(x for x in app.button if x.label == "Persist original evidence").click().run()
    assert not app.exception
    assert any("not yet verified" in x.value for x in app.success)
    assert any("UNVERIFIED SOURCE" in x.label for x in app.expander)
