"""CLI helper for launching the PharmaShield AI Streamlit review console."""

from __future__ import annotations

import json
from pathlib import Path


def main() -> None:
    """Print the exact local command for starting the Streamlit application."""
    entrypoint = Path(__file__).resolve().with_name("streamlit_app.py")
    payload = {
        "entrypoint": str(entrypoint),
        "launch_command": "streamlit run src/pharmashield/app/streamlit_app.py",
    }
    print(json.dumps(payload, indent=2))


if __name__ == "__main__":
    main()
