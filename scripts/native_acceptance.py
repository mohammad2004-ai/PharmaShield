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


async def live_recall():
    """Live end-to-end acceptance combining real SAG/LanceDB/Ollama with recall & containment."""
    import secrets

    import lancedb

    from pharmashield.agents.ollama_adapter import OllamaSettings
    from pharmashield.app.recall_demo import LocalDemoSessions
    from pharmashield.app.service import PharmaShieldApplication
    from pharmashield.domain.enums import ApprovalDecision
    from pharmashield.retrieval.contracts import RetrievalQuery
    from pharmashield.retrieval.provenance import revalidate_retrieved_evidence
    from pharmashield.services import (
        ActorSource,
        ApprovalSubmissionContext,
        RecallReferenceMatchingService,
    )

    run = OUT / ("live-recall-" + str(uuid.uuid4()))
    run.mkdir(parents=True)
    os.environ["PHARMASHIELD_DIAGNOSTICS_PATH"] = str(run / "private-diagnostics")
    report = {
        "versions": versions(),
        "run_directory": str(run),
        "synthetic_exercise_only": True,
        "approval_mode": "automated_live_acceptance_harness_not_human_operator_signoff",
        "status": "RUNNING",
    }
    app = PharmaShieldApplication(run / "store", OllamaSettings.from_env())
    start = time.perf_counter()
    try:
        health = await app.ollama.healthcheck()
        report["ollama"] = health.model_dump(mode="json")
        if not all((
            health.available,
            health.configured_chat_model,
            health.configured_embedding_model,
        )):
            raise RuntimeError("Ollama/models unavailable; live recall sequence stopped.")

        # Case 1: Compact multi-record synthetic recall case processed through live SAG + Ollama
        case1 = app.create_case(f"SYNTHETIC Live Recall Case 1 {uuid.uuid4()}")
        catalog_payload = {
            "catalog_version": "pharmashield-synthetic-reference-catalog/1.0",
            "synthetic_data_only": True,
            "disclaimer": "100% synthetic live acceptance catalog.",
            "reference_date": "2026-12-15",
            "products": [
                {
                    "product_id": "PROD-SYNTH-AMOX-500",
                    "synthetic_ndc": "99999-0101-01",
                    "product_name": "SynthAmox 500mg Capsules",
                    "dosage_form": "Capsule",
                    "strength": "500mg",
                    "manufacturer_id": "MFR-CEDAR",
                    "manufacturer_name": "Cedar Synthetic Labs",
                    "authorized_supplier_ids": ["SUP-CEDAR"],
                    "active_batches": [
                        {
                            "batch_id": "LOT-AMOX-2026A",
                            "manufactured_date": "2026-06-01",
                            "expiration_date": "2028-06-01",
                        },
                        {
                            "batch_id": "LOT-AMOX-2026B",
                            "manufactured_date": "2026-06-15",
                            "expiration_date": "2028-06-15",
                        },
                    ],
                }
            ],
        }
        recall_payload = {
            "meta": {"disclaimer": "SYNTHETIC ONLY", "results": {"total": 2}},
            "results": [
                {
                    "event_id": "SYNTH-EVT-2026-001",
                    "recall_number": "SYNTH-REC-2026-001",
                    "classification": "Class I",
                    "status": "Ongoing",
                    "product_type": "Drugs",
                    "recalling_firm": "Cedar Synthetic Labs",
                    "product_description": (
                        "SYNTHETIC SynthAmox 500mg Capsules (NDC 99999-0101-01)"
                    ),
                    "code_info": "Lot #: LOT-AMOX-2026A; Batch #: LOT-AMOX-2026B",
                    "reason_for_recall": "SYNTHETIC packaging seal integrity test scenario.",
                    "product_quantity": "500 boxes",
                    "distribution_pattern": "Synthetic North Regional Network",
                    "recall_initiation_date": "2026-12-01",
                    "report_date": "2026-12-05",
                },
                {
                    "event_id": "SYNTH-EVT-2023-099",
                    "recall_number": "SYNTH-REC-2023-099",
                    "classification": "Class III",
                    "status": "Terminated",
                    "product_type": "Drugs",
                    "recalling_firm": "Cedar Synthetic Labs",
                    "product_description": "SYNTHETIC Historical Closed Lot",
                    "code_info": "Lot #: LOT-HIST-2023",
                    "reason_for_recall": "SYNTHETIC closed historical notice.",
                    "product_quantity": "50 boxes",
                    "distribution_pattern": "Synthetic Archive",
                    "recall_initiation_date": "2023-01-10",
                    "report_date": "2023-06-01",
                },
            ],
        }
        trace_csv = (
            b"relationship_id,relationship_type,batch_id,from_node_type,from_node_id,"
            b"to_node_type,to_node_id,status,quantity_text,unit\n"
            b"rel-amox-1,RECEIPT,LOT-AMOX-2026A,SUPPLIER,SUP-CEDAR,"
            b"FACILITY,PHARM-CENTRAL-01,CONFIRMED,120,boxes\n"
            b"rel-hist-1,RECEIPT,LOT-HIST-2023,SUPPLIER,SUP-CEDAR,"
            b"FACILITY,PHARM-CENTRAL-01,CONFIRMED,15,boxes\n"
        )
        inv_csv = (
            b"balance_id,batch_id,facility_id,observed_at,status,quantity_text,unit\n"
            b"bal-amox-1,LOT-AMOX-2026A,PHARM-CENTRAL-01,2026-12-10T18:00:00Z,CONFIRMED,48,boxes\n"
            b"bal-hist-1,LOT-HIST-2023,PHARM-CENTRAL-01,2026-12-10T18:00:00Z,CONFIRMED,15,boxes\n"
        )

        app.ingest_product_catalog_json(
            case1.case_id,
            json.dumps(catalog_payload).encode("utf-8"),
            filename="synthetic-catalog.json",
            source_uri="synthetic://live-recall/catalog.json",
        )
        app.ingest_recall_json(
            case1.case_id,
            json.dumps(recall_payload).encode("utf-8"),
            filename="synthetic-recall.json",
            source_uri="synthetic://live-recall/recall.json",
        )
        app.ingest_trace_csv(
            case1.case_id,
            trace_csv,
            filename="synthetic-trace.csv",
            source_uri="synthetic://live-recall/trace.csv",
        )
        app.ingest_inventory_csv(
            case1.case_id,
            inv_csv,
            filename="synthetic-inventory.csv",
            source_uri="synthetic://live-recall/inventory.csv",
        )

        print("LIVE RECALL CASE 1 INVESTIGATE START", case1.case_id, flush=True)
        snapshot1 = await app.investigate(
            case1.case_id,
            "Investigate recall SYNTH-REC-2026-001 and batch LOT-AMOX-2026A inventory impact",
            allow_sqlite_fallback=False,
            max_replanning_rounds=0,
        )
        if snapshot1.status == "FAILED" or snapshot1.errors or not snapshot1.retrieved_evidence:
            raise RuntimeError(f"Case 1 live SAG investigation failed: {snapshot1.errors}")

        last_op = app.retriever.operations[-1]
        vector_table = lancedb.connect(
            str(Path(last_op["storage_directory"]) / "lancedb")
        ).open_table("source_chunks")
        case1_vector_rows = vector_table.count_rows()
        if case1_vector_rows < 1:
            raise RuntimeError("No LanceDB rows persisted for Case 1.")

        ref_service = RecallReferenceMatchingService(app.storage)
        ref1 = ref_service.assess_case(case_id=case1.case_id)
        by_lot1 = {
            f.lot_or_batch_id: f
            for f in ref1.findings
            if f.lot_or_batch_id is not None
        }
        if (
            by_lot1["LOT-AMOX-2026A"].classification != "CONFIRMED_DATA_MATCH"
            or by_lot1["LOT-AMOX-2026A"].confirmed_quantity_by_unit.get("boxes") != "48"
            or by_lot1["LOT-AMOX-2026B"].classification != "NO_MATCH"
            or by_lot1["LOT-HIST-2023"].classification != "EXCLUDED_EXPIRED_REFERENCE"
        ):
            raise RuntimeError(f"Unexpected Case 1 reference matching classification: {by_lot1}")

        plan1 = app.prepare_containment_plan(case1.case_id, snapshot1.investigation_id)
        plan1_payload = json.loads(plan1.plan_json)
        if len(plan1_payload["actions"]) != 1 or (
            plan1_payload["actions"][0]["target_batch_id"] != "LOT-AMOX-2026A"
            or plan1_payload["actions"][0]["quantity_text"] != "48"
        ):
            raise RuntimeError("Containment plan failed to isolate active 48-box on-hand target.")

        ephemeral_secret = secrets.token_urlsafe(32)
        sessions = LocalDemoSessions(ephemeral_secret)
        session = sessions.login(ephemeral_secret)
        del ephemeral_secret
        ctx = ApprovalSubmissionContext(
            actor_id=session.actor_id,
            actor_source=ActorSource.HUMAN_SESSION,
            session_token=session.token,
        )
        approval1 = app.submit_human_decision(
            case1.case_id,
            plan1.plan_id,
            authorizer=sessions,
            context=ctx,
            decision=ApprovalDecision.APPROVE,
            reason="Automated live acceptance verification of synthetic 48-box hold proposal.",
        )
        tasks1 = app.execute_approved_containment(
            case1.case_id,
            plan1.plan_id,
            verifier=sessions.verifier(session.token),
            actor_id=session.actor_id,
        )
        tasks1_dup = app.execute_approved_containment(
            case1.case_id,
            plan1.plan_id,
            verifier=sessions.verifier(session.token),
            actor_id=session.actor_id,
        )
        if len(tasks1) != 1 or [t.task_id for t in tasks1] != [t.task_id for t in tasks1_dup]:
            raise RuntimeError("Containment task creation or idempotency check failed.")
        app.acknowledge_synthetic_containment(
            case1.case_id,
            plan1.plan_id,
            verifier=sessions.verifier(session.token),
            actor_id=session.actor_id,
        )
        print("LIVE RECALL CASE 1 PASS", flush=True)

        # Case 2: Independent full multi-scenario synthetic reference dataset + isolation check
        case2 = app.load_synthetic_reference_scenario(
            case_title=f"SYNTHETIC Multi-Scenario Reference Case 2 {uuid.uuid4()}"
        )
        ref2 = ref_service.assess_case(case_id=case2.case_id)
        case2_evidence_ids = tuple(
            r.evidence_id for r in app.storage.evidence_records.list_by_case(case2.case_id)
        )
        leaked = await app.retriever.retrieve(
            RetrievalQuery(
                case_id=case1.case_id,
                investigation_id=str(uuid.uuid4()),
                query="LOT-MET-850X",
                evidence_ids=case2_evidence_ids[:3],
            )
        )
        if leaked:
            raise RuntimeError("Cross-case retrieval leaked Case 2 reference evidence into Case 1.")

        # Reopen store from disk and verify complete persisted state + audit chains
        reopened = PharmaShieldApplication(run / "store", app.settings)
        reopen_hits = await reopened.retriever.retrieve(
            RetrievalQuery(
                case_id=case1.case_id,
                investigation_id=snapshot1.investigation_id,
                query="LOT-AMOX-2026A",
            )
        )
        if not reopen_hits or any(
            revalidate_retrieved_evidence(reopened.storage, h).case_id != case1.case_id
            for h in reopen_hits
        ):
            raise RuntimeError("Reopened SAG/provenance verification failed.")
        reopened.storage.audit_logs.verify_chain()
        if not reopened.lifecycle_audit.verify_chain():
            raise RuntimeError("Lifecycle audit hash chain verification failed on reopen.")
        final_report1 = reopened.build_investigation_report(case1.case_id)
        if final_report1["workflow_lifecycle_state"] != "CONTAINMENT_COMPLETED":
            raise RuntimeError(
                f"Expected CONTAINMENT_COMPLETED, got {final_report1['workflow_lifecycle_state']}"
            )

        report.update(
            status="PASS",
            case_isolation="PASS",
            case1={
                "case_id": case1.case_id,
                "investigation_id": snapshot1.investigation_id,
                "investigation_status": snapshot1.status,
                "persisted_vector_rows": case1_vector_rows,
                "reopen_hit_count": len(reopen_hits),
                "reference_summary_counts": ref1.summary_counts,
                "plan_id": plan1.plan_id,
                "plan_sha256": plan1.plan_sha256,
                "approval_id": approval1.approval_id,
                "task_ids": [t.task_id for t in tasks1],
                "workflow_lifecycle_state": final_report1["workflow_lifecycle_state"],
                "containment_audit_events": len(final_report1["containment_audit_events"]),
                "lifecycle_audit_events": len(final_report1["lifecycle_audit_events"]),
            },
            case2_reference_dataset={
                "case_id": case2.case_id,
                "summary_counts": ref2.summary_counts,
                "finding_count": len(ref2.findings),
                "cross_case_leak_hits": len(leaked),
            },
            audit_chains_verified=True,
        )
    except Exception as exc:
        report.update(
            status="FAIL",
            exception_type=type(exc).__name__,
            message=str(exc),
            traceback="".join(traceback.format_exception(exc)),
        )
        print("LIVE RECALL STOPPED", str(exc), flush=True)
    finally:
        report["sag_operation_count"] = len(app.retriever.operations)
        report["elapsed_seconds"] = time.perf_counter() - start
        save(run / "result.json", report)
        print("LIVE RECALL RESULT", report["status"], run / "result.json", flush=True)
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    native_guard()
    parser = argparse.ArgumentParser()
    parser.add_argument("--suite", action="store_true")
    parser.add_argument("--live", action="store_true")
    parser.add_argument("--live-recall", action="store_true")
    args = parser.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    if args.live_recall:
        raise SystemExit(asyncio.run(live_recall()))
    raise SystemExit(asyncio.run(live()) if args.live else suite())
