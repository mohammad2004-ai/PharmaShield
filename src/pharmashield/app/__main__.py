"""CLI helper for launching the PharmaShield AI local-only Streamlit review console."""

from __future__ import annotations

import json
from pathlib import Path

LOCAL_ONLY_LAUNCH_COMMAND = (
    "streamlit run src/pharmashield/app/streamlit_app.py "
    "--server.address 127.0.0.1 --server.port 8501"
)


def main() -> None:
    """Print the exact local-only command for starting the Streamlit application."""
    entrypoint = Path(__file__).resolve().with_name("streamlit_app.py")
    payload = {
        "entrypoint": str(entrypoint),
        "bind_address": "127.0.0.1",
        "port": 8501,
        "launch_command": LOCAL_ONLY_LAUNCH_COMMAND,
    }
    print(json.dumps(payload, indent=2))


if __name__ == "__main__":
    main()
