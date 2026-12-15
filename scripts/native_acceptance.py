"""Operator-launched acceptance runner. Never launch through a restricted tool route."""
from __future__ import annotations

import argparse
import asyncio
import ctypes
import importlib.metadata
import json
import os
import subprocess
import sys
import time
import traceback
import uuid
import xml.etree.ElementTree as ET
from ctypes import wintypes
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "outputs" / "final-delivery"


def native_guard():
    """Reject elevated or managed AppContainer execution, without inspecting identities."""
    if os.name != "nt":
        raise SystemExit("Use the operator's ordinary Windows PowerShell session.")
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    api = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel.GetCurrentProcess.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    api.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD,
                                   ctypes.POINTER(wintypes.HANDLE)]
    api.GetTokenInformation.argtypes = [wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID,
                                      wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
    handle = wintypes.HANDLE()
    if not api.OpenProcessToken(kernel.GetCurrentProcess(), 8, ctypes.byref(handle)):
        raise SystemExit("Cannot verify normal execution. No tests or SDK calls started.")
    try:
        for label, number in (("elevated", 20), ("AppContainer", 29)):
            value, size = wintypes.DWORD(), wintypes.DWORD()
            if not api.GetTokenInformation(handle, number, ctypes.byref(value),
                                          ctypes.sizeof(value), ctypes.byref(size)):
                raise SystemExit("Cannot verify token flag; stopping before application work.")
            if value.value:
                raise SystemExit(f"Refusing {label} execution. Use a normal operator terminal.")
    finally:
        kernel.CloseHandle(handle)


def versions():
    return {name: importlib.metadata.version(name) for name in (
        "zleap-sag", "lancedb", "pyarrow", "streamlit", "langgraph", "pytest", "ruff",
    )} | {"python": sys.version, "pid": os.getpid(), "executable": sys.executable}


def save(path, value):
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False, default=str), encoding="utf-8")


def suite():
    run = OUT / ("suite-" + str(uuid.uuid4()))
    run.mkdir(parents=True)
    result = {"versions": versions(), "checks": [], "run_directory": str(run)}
    commands = [
        [sys.executable, "-m", "pytest", "-v", "--junitxml", str(run / "pytest.xml")],
        [sys.executable, "-m", "ruff", "check", "."],
        [sys.executable, "-m", "compileall", "-q", "src", "scripts"],
        [sys.executable, "-m", "pharmashield.storage"],
    ]
    for index, command in enumerate(commands):
        env = os.environ.copy()
        env["PYTHONPATH"] = str(ROOT / "src")
        env["PHARMASHIELD_DB_PATH"] = str(run / "bootstrap.db")
        env["PHARMASHIELD_AUDIT_PATH"] = str(run / "audit" / "events.jsonl")
        before = time.perf_counter()
        log = run / f"check-{index}.log"
        print("RUN", subprocess.list2cmdline(command), flush=True)
        with log.open("w", encoding="utf-8") as output:
            completed = subprocess.run(command, cwd=ROOT, env=env, stdout=output,
                                       stderr=subprocess.STDOUT, check=False)
        result["checks"].append({"command": command, "exit_code": completed.returncode,
                                 "seconds": time.perf_counter() - before, "log": str(log)})
        print("EXIT", completed.returncode, "LOG", log, flush=True)
        save(run / "result.json", result)
    if (run / "pytest.xml").exists():
        suites = ET.parse(run / "pytest.xml").getroot().iter("testsuite")
        result["pytest_totals"] = {
            key: sum(int(s.get(key, 0)) for s in list(ET.parse(
                run / "pytest.xml").getroot().iter("testsuite")))
            for key in ("tests", "errors", "failures", "skipped")
        }
        del suites
    result["passed"] = all(x["exit_code"] == 0 for x in result["checks"])
    save(run / "result.json", result)
    print(json.dumps(result, indent=2), flush=True)
    return 0 if result["passed"] else 1


async def live():
    # Native guard has already passed before any application/SDK imports.
    from pharmashield.agents.ollama_adapter import OllamaSettings
    from pharmashield.app.service import PharmaShieldApplication
    from pharmashield.retrieval.contracts import RetrievalQuery
    from pharmashield.retrieval.provenance import revalidate_retrieved_evidence

    run = OUT / ("live-" + str(uuid.uuid4()))
    run.mkdir(parents=True)
    os.environ["PHARMASHIELD_DIAGNOSTICS_PATH"] = str(run / "private-diagnostics")
    report = {"versions": versions(), "run_directory": str(run), "cases": [],
              "status": "RUNNING", "case_isolation": "NOT TESTED"}
    app = PharmaShieldApplication(run / "store", OllamaSettings.from_env())
    start = time.perf_counter()
    try:
        health = await app.ollama.healthcheck()
        report["ollama"] = health.model_dump(mode="json")
        if not all((health.available, health.configured_chat_model,
                    health.configured_embedding_model)):
            raise RuntimeError("Ollama/models unavailable; integration sequence stopped.")
        for suffix, supplier, batch in (("A", "Cedar", "SYNTH-A-001"),
                                         ("B", "Maple", "SYNTH-B-002")):
            case = app.create_case(f"Synthetic Case {suffix} {uuid.uuid4()}")
            row = app.submit_text(case.case_id,
                f"Synthetic Supplier {supplier} delivered synthetic batch {batch} "
                f"to Synthetic Pharmacy {suffix} on 2026-12-01. "
                "This is synthetic supply-chain evidence, not a clinical safety assertion.")
            entry = {"case_id": case.case_id, "evidence_id": row.evidence_id,
                     "document_id": row.document_id, "batch": batch}
            report["cases"].append(entry)
            print("LIVE CASE", suffix, "START", case.case_id, flush=True)
            save(run / "result.json", report)
            snapshot = await app.investigate(case.case_id, f"Find delivery evidence for {batch}")
            entry["investigation"] = snapshot.model_dump(mode="json")
            entry["operations"] = app.retriever.operations[-1:]
            save(run / "result.json", report)
            if snapshot.status == "FAILED" or snapshot.errors:
                raise RuntimeError("Investigation incomplete; remaining live sequence stopped.")
            if not snapshot.retrieved_evidence:
                raise RuntimeError("Real SAG retrieval returned no traceable evidence.")
            if any(x.case_id != case.case_id or x.evidence_id != row.evidence_id
                   for x in snapshot.retrieved_evidence):
                raise RuntimeError("Cross-case/source binding failure.")
            import lancedb

            operation = app.retriever.operations[-1]
            table = lancedb.connect(str(Path(operation["storage_directory"]) / "lancedb"))
            vector_table = table.open_table("source_chunks")
            entry["persisted_vector_rows"] = vector_table.count_rows()
            entry["persisted_vector_schema"] = str(vector_table.schema)
            if entry["persisted_vector_rows"] < 1:
                raise RuntimeError("No persisted vector rows after successful operation.")
            # Reopen both operational store and SAG engine via a new application instance.
            reopened = PharmaShieldApplication(run / "store", app.settings)
            hits = await reopened.retriever.retrieve(RetrievalQuery(
                case_id=case.case_id, investigation_id=snapshot.investigation_id,
                query=batch, evidence_ids=(row.evidence_id,),
            ))
            if not hits or any(revalidate_retrieved_evidence(reopened.storage, x).evidence_id
                               != row.evidence_id for x in hits):
                raise RuntimeError("Persistence/reopen retrieval verification failed.")
            entry["reopen_hits"] = [x.model_dump(mode="json") for x in hits]
            entry["status"] = "PASS"
            save(run / "result.json", report)
            print("LIVE CASE", suffix, "PASS", flush=True)
        a, b = report["cases"]
        denied = await app.retriever.retrieve(RetrievalQuery(
            case_id=a["case_id"], investigation_id=str(uuid.uuid4()), query=b["batch"],
            evidence_ids=(b["evidence_id"],),
        ))
        if denied:
            raise RuntimeError("Cross-case retrieval leaked evidence.")
        scoped_hits = await app.retriever.retrieve(RetrievalQuery(
            case_id=a["case_id"], investigation_id=str(uuid.uuid4()), query=b["batch"],
        ))
        if any(hit.case_id != a["case_id"] or hit.evidence_id != a["evidence_id"]
               for hit in scoped_hits):
            raise RuntimeError("Backend-scoped query leaked another case's evidence.")
        report["cross_case_checks"] = {
            "foreign_evidence_filter_hits": len(denied),
            "backend_scoped_hits": [x.evidence_id for x in scoped_hits],
            "all_hits_bound_to_requested_case": True,
        }
        report.update(status="PASS", case_isolation="PASS")
    except Exception as exc:
        report.update(status="FAIL", exception_type=type(exc).__name__, message=str(exc),
                      traceback="".join(traceback.format_exception(exc)))
        print("LIVE SEQUENCE STOPPED; NO RETRY", str(exc), flush=True)
    finally:
        report["operations"] = app.retriever.operations
        report["elapsed_seconds"] = time.perf_counter() - start
        save(run / "result.json", report)
        print("LIVE RESULT", report["status"], run / "result.json", flush=True)
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    native_guard()
    parser = argparse.ArgumentParser()
    parser.add_argument("--suite", action="store_true")
    parser.add_argument("--live", action="store_true")
    args = parser.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    raise SystemExit(asyncio.run(live()) if args.live else suite())
