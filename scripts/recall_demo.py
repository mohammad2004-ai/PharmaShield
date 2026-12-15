"""Normal-terminal launcher: fresh or verified existing synthetic scenario for human UI review."""

from __future__ import annotations

import argparse
import os
import secrets
import subprocess
import sys
import uuid
from pathlib import Path

from native_acceptance import native_guard


def prepare_demo_store(
    *,
    repo: Path,
    store_dir: Path | None = None,
    approval_secret: str | None = None,
) -> tuple[Path, str, list[tuple[str, str, str, str]]]:
    """Create a fresh synthetic store or validate an existing verified store with a new secret."""
    import json

    from pharmashield.app.recall_demo import DEMO_VERSION, SyntheticRecallDemo
    from pharmashield.config import StorageConfig
    from pharmashield.storage import initialize_database

    secret = approval_secret or secrets.token_urlsafe(32)
    summary: list[tuple[str, str, str, str]] = []

    if store_dir is not None:
        run = store_dir.resolve()
        db_path = run / "store" / "pharmashield.db"
        if not db_path.exists():
            raise FileNotFoundError(f"Existing demo store database not found: {db_path}")
        storage = initialize_database(StorageConfig(db_path=db_path))
        demo = SyntheticRecallDemo(storage, approval_secret=secret)
        for case in storage.cases.list_all():
            investigations = [
                row
                for row in storage.investigations.list_by_case(case.case_id)
                if json.loads(row.state_json).get("lane") == DEMO_VERSION
            ]
            if not investigations:
                continue
            demo._check_case(case.case_id)
            plan = storage.plans.get_latest_for_investigation(investigations[-1].investigation_id)
            if plan is None:
                raise RuntimeError(f"Case {case.case_id} has no persisted plan.")
            summary.append((case.title, case.case_id, plan.plan_id, plan.verification_status))
        if not summary:
            raise RuntimeError(f"No verified synthetic recall cases found in {db_path}")
        demo.export_result(run / "store" / "recall-result.json")
        return run, secret, summary

    run = repo / "outputs" / "final-delivery" / f"recall-demo-{uuid.uuid4()}"
    run.mkdir(parents=True, exist_ok=False)
    storage = initialize_database(StorageConfig(db_path=run / "store" / "pharmashield.db"))
    demo = SyntheticRecallDemo(storage, approval_secret=secret)
    for variant in ("A", "B"):
        case = demo.seed(variant)
        plan = demo.prepare_plan(case.case_id)
        summary.append((variant, case.case_id, plan.plan_id, plan.verification_status))
    demo.export_result(run / "store" / "recall-result.json")
    return run, secret, summary


def main(argv: list[str] | None = None) -> int:
    native_guard()  # no SDK calls; preserve the existing non-elevated execution requirement
    parser = argparse.ArgumentParser(description="Launch PharmaShield synthetic recall UI demo.")
    parser.add_argument(
        "--store-dir",
        type=Path,
        default=None,
        help="Optional existing outputs/final-delivery/recall-demo-<uuid> directory to resume.",
    )
    args = parser.parse_args(argv)
    repo = Path(__file__).resolve().parents[1]
    run, secret, summary = prepare_demo_store(repo=repo, store_dir=args.store_dir)
    for label, case_id, plan_id, status in summary:
        print(f"SYNTHETIC CASE {label}: {case_id}; PLAN {plan_id}; {status}")

    import json

    from pharmashield.domain import utc_now_iso

    session_tag = secrets.token_hex(4)
    mode_label = "RESUMED VERIFIED STORE" if args.store_dir is not None else "NEW STORE"
    (run / "store" / "launcher-session.json").write_text(
        json.dumps(
            {
                "launcher_session_id": session_tag,
                "launcher_pid": os.getpid(),
                "started_at": utc_now_iso(),
                "mode": mode_label,
                "store_dir": str(run / "store"),
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    env = os.environ.copy()
    env["PHARMASHIELD_APP_DATA"] = str(run / "store")
    env["PHARMASHIELD_DIAGNOSTICS_PATH"] = str(run / "private-diagnostics")
    env["PHARMASHIELD_SYNTHETIC_DEMO"] = "1"
    env["PHARMASHIELD_DEMO_APPROVAL_SECRET"] = secret
    env["PHARMASHIELD_LAUNCHER_SESSION_ID"] = session_tag
    print(f"{mode_label}: {run}")
    print(f"LAUNCHER SESSION ID: {session_tag}")
    print("No SAG/model calls were made. Human review is still required for unapproved plans.")
    print("LOCAL DEMO CREDENTIAL (do not share - copy the standalone token line below):")
    print(secret)
    print("Open http://127.0.0.1:8501 -> Synthetic recall & containment")
    return subprocess.call(
        [
            sys.executable,
            "-m",
            "streamlit",
            "run",
            str(repo / "src" / "pharmashield" / "app" / "streamlit_app.py"),
            "--server.address",
            "127.0.0.1",
            "--server.port",
            "8501",
            "--server.maxUploadSize",
            "25",
            "--server.headless",
            "true",
            "--browser.gatherUsageStats",
            "false",
        ],
        cwd=repo,
        env=env,
    )


if __name__ == "__main__":
    raise SystemExit(main())
