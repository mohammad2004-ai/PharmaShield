"""Private local failure records; never use these payloads as UI messages."""
from __future__ import annotations

import json
import logging
import os
import traceback
import uuid
from pathlib import Path
from typing import Any

from pharmashield.domain.utils import utc_now_iso


def record_failure(exc: BaseException, *, context: dict[str, Any]) -> str:
    """Preserve available cause/context chains without guessing SDK-hidden errors."""
    diagnostic_id = str(uuid.uuid4())
    payload = {
        "diagnostic_id": diagnostic_id,
        "timestamp": utc_now_iso(),
        "context": context,
        "exception_type": f"{type(exc).__module__}.{type(exc).__qualname__}",
        "message": str(exc),
        "traceback": "".join(traceback.format_exception(exc)),
    }
    root = Path(os.environ.get("PHARMASHIELD_DIAGNOSTICS_PATH", "data/runtime/diagnostics"))
    try:
        root.mkdir(parents=True, exist_ok=True)
        with (root / f"{diagnostic_id}.json").open("x", encoding="utf-8") as stream:
            json.dump(payload, stream, ensure_ascii=False, indent=2, default=str)
    except OSError:
        # Diagnostics must not replace the original application exception.
        logging.getLogger(__name__).exception("Could not persist diagnostic %s", diagnostic_id)
    return diagnostic_id


def record_operation(operation: dict[str, Any]) -> None:
    """Persist internal SDK progress/results separately from operational evidence."""
    root = Path(os.environ.get("PHARMASHIELD_DIAGNOSTICS_PATH", "data/runtime/diagnostics"))
    # UUID parsing prevents arbitrary filenames even if a caller supplies malformed metadata.
    key = str(uuid.UUID(operation["operation_id"]))
    try:
        target = root / "operations"
        target.mkdir(parents=True, exist_ok=True)
        (target / f"{key}.json").write_text(
            json.dumps(operation, indent=2, ensure_ascii=False, default=str), encoding="utf-8",
        )
    except OSError:
        logging.getLogger(__name__).exception("Could not persist operation %s", key)
