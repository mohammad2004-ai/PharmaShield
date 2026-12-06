"""Integration, architectural guardrail, and Streamlit AppTest smoke tests."""

from __future__ import annotations

import ast
import hashlib
import json
from pathlib import Path

import pytest

from pharmashield.app.presenters import (
    UNKNOWN_QUANTITY_LABEL,
    build_impact_line_rows,
    build_recall_matching_rows,
    split_trace_edges_by_certainty,
)
from pharmashield.config import StorageConfig
from pharmashield.domain import (
    ApprovalDecision,
    ApprovalRecord,
    ApprovalRequest,
    CaseRecord,
    CaseStatus,
    ContainmentTaskRecord,
    InvestigationRecord,
    PlanImpactBinding,
    PlanRecord,
    SourceDocumentRecord,
    TaskStatus,
    ToolInvocationRecord,
    ToolStatus,
    sha256_canonical_json,
    sha256_text,
    utc_now_iso,
)
from pharmashield.domain.enums import EvidenceStatus
from pharmashield.domain.trace import TraceNode
from pharmashield.exceptions import RecordNotFoundError
from pharmashield.ingestion.inventory_csv import parse_inventory_balance_csv
from pharmashield.ingestion.trace_csv import parse_relationship_csv
from pharmashield.services import (
    ActorSource,
    ApplicationWorkspaceService,
    ApprovalGateway,
    ApprovalSubmissionContext,
    AuthorizationCheckResult,
    InventoryReconciliationService,
    RecallIntelligenceService,
    RecallSupplyChainMatchingService,
)
from pharmashield.storage import initialize_database

TRACE_HEADER = (
    b"relationship_id,relationship_type,batch_id,from_node_type,from_node_id,"
    b"to_node_type,to_node_id,status,quantity_text,unit\n"
)
INVENTORY_HEADER = (
    b"balance_id,batch_id,facility_id,observed_at,status,quantity_text,unit\n"
)


class _TestApproverAuthorizer:
    def verify_approver(
        self,
        *,
        request: ApprovalRequest,
        context: ApprovalSubmissionContext,
    ) -> AuthorizationCheckResult:
        return AuthorizationCheckResult(
            authorized=(
                context.actor_source == ActorSource.HUMAN_SESSION
                and context.actor_id == "qa-reviewer-1"
            ),
            reason="Verified QA test session.",
        )


def _live_approver_ok(approval: ApprovalRecord) -> bool:
    return approval.approver_id == "qa-reviewer-1"


def _seed_populated_workspace(tmp_path: Path) -> tuple[Path, Path, str]:
    db_path = tmp_path / "ui-workspace.db"
    audit_path = tmp_path / "audit" / "events.jsonl"
    storage = initialize_database(StorageConfig(db_path=db_path, audit_path=audit_path))
    now = utc_now_iso()

    case_id = "case-ui-001"
    case = storage.cases.create(
        CaseRecord(
            case_id=case_id,
            title="Synthetic Ampicillin Vial Recall Review",
            recall_source_id="openfda-99001",
            status=CaseStatus.EXECUTED,
            created_at=now,
            updated_at=now,
        )
    )

    recall_bytes = json.dumps(
        {
            "meta": {
                "last_updated": "2026-12-01",
                "results": {"skip": 0, "limit": 1, "total": 1},
            },
            "results": [
                {
                    "event_id": "99001",
                    "recall_number": "D-990-2026",
                    "product_description": "Synthetic Sterile Vial 500mg",
                    "recalling_firm": "Example Pharma Corp",
                    "classification": "Class II",
                    "status": "Ongoing",
                    "reason_for_recall": "Particulate inspection review",
                    "product_quantity": "1200 cartons",
                    "code_info": "Lot #: LOT-CONF; Lot #: LOT-POT; Lot #: LOT-ABSENT",
                }
            ],
        },
        separators=(",", ":"),
    ).encode("utf-8")

    trace_bytes = TRACE_HEADER + (
        b"rel-conf-1,RECEIPT,LOT-CONF,SUPPLIER,SUP-A,FACILITY,FAC-MAIN,CONFIRMED,100,boxes\n"
        b"rel-pot-1,RECEIPT,LOT-POT,SUPPLIER,SUP-B,FACILITY,FAC-AUX,POTENTIAL,20,boxes\n"
        b"rel-conflict-1,TRANSFER,LOT-CONFLICT,FACILITY,FAC-MAIN,FACILITY,FAC-CLINIC,CONFIRMED,5,boxes\n"
        b"rel-conflict-1,TRANSFER,LOT-CONFLICT,FACILITY,FAC-MAIN,FACILITY,FAC-OTHER,CONFIRMED,6,boxes\n"
        b"rel-missing-1,DISTRIBUTION,LOT-CONFLICT,FACILITY,FAC-MAIN,FACILITY,FAC-UNKN,MISSING,,\n"
    )

    inventory_bytes = INVENTORY_HEADER + (
        b"bal-conf-1,LOT-CONF,FAC-MAIN,2026-12-05T10:00:00Z,CONFIRMED,12,boxes\n"
        b"bal-pot-1,LOT-POT,FAC-AUX,2026-12-05T10:00:00Z,POTENTIAL,7,boxes\n"
        b"bal-unk-1,LOT-CONFLICT,FAC-AUX,2026-12-05T10:00:00Z,UNRESOLVED,,\n"
    )

    openfda_doc = storage.source_documents.create(
        SourceDocumentRecord(
            document_id="doc-openfda",
            case_id=case.case_id,
            source_type="openfda_drug_enforcement_json",
            source_uri="https://api.fda.gov/drug/enforcement.json?limit=1",
            filename="openfda.json",
            sha256=hashlib.sha256(recall_bytes).hexdigest(),
            media_type="application/json",
            imported_at=now,
        )
    )
    trace_doc = storage.source_documents.create(
        SourceDocumentRecord(
            document_id="doc-trace",
            case_id=case.case_id,
            source_type="synthetic_csv",
            source_uri="data/scenarios/trace.csv",
            filename="trace.csv",
            sha256=hashlib.sha256(trace_bytes).hexdigest(),
            media_type="text/csv",
            imported_at=now,
        )
    )
    inventory_doc = storage.source_documents.create(
        SourceDocumentRecord(
            document_id="doc-inventory",
            case_id=case.case_id,
            source_type="synthetic_csv",
            source_uri="data/scenarios/inventory.csv",
            filename="inventory.csv",
            sha256=hashlib.sha256(inventory_bytes).hexdigest(),
            media_type="text/csv",
            imported_at=now,
        )
    )

    RecallIntelligenceService(storage).ingest_openfda_response(
        recall_bytes,
        document_id=openfda_doc.document_id,
        case_id=case.case_id,
    )
    for row in [
        *parse_relationship_csv(trace_bytes, document=trace_doc, case_id=case.case_id),
        *parse_inventory_balance_csv(
            inventory_bytes,
            document=inventory_doc,
            case_id=case.case_id,
        ),
    ]:
        storage.evidence_records.create(row)

    investigation = storage.investigations.create(
        InvestigationRecord(
            investigation_id="inv-ui-001",
            case_id=case.case_id,
            status="AWAITING_APPROVAL",
            graph_thread_id="thread-ui-001",
            state_version=2,
            state_json={"stage": "review_ready", "replanning_rounds": 0},
            created_at=now,
            updated_at=now,
        )
    )
    storage.tool_invocations.create(
        ToolInvocationRecord(
            invocation_id="tool-ui-001",
            investigation_id=investigation.investigation_id,
            tool_name="inventory_reconciliation",
            input_sha256=sha256_text("input-001"),
            output_sha256=sha256_text("output-001"),
            status=ToolStatus.SUCCEEDED,
            started_at=now,
            finished_at=now,
        )
    )

    inventory_assessment = InventoryReconciliationService(storage).assess_case(
        case_id=case.case_id
    )
    confirmed_balance = next(
        bal
        for bal in inventory_assessment.balances
        if bal.batch_id == "LOT-CONF" and bal.facility_id == "FAC-MAIN"
    )
    binding = PlanImpactBinding.from_assessment(inventory_assessment)
    plan_payload = {
        "schema_version": 2,
        "version": 1,
        "impact_binding": binding.model_dump(mode="json"),
        "actions": [
            {
                "action_key": "hold:LOT-CONF:FAC-MAIN",
                "action_type": "HOLD_TASK",
                "target_batch_id": "LOT-CONF",
                "target_facility_id": "FAC-MAIN",
                "quantity_text": "12",
                "unit": "boxes",
                "rationale": "Hold confirmed on-hand balance pending human investigation.",
                "evidence_refs": [
                    ref.model_dump(mode="json") for ref in confirmed_balance.evidence_refs
                ],
            }
        ],
    }
    evidence_sha = storage.source_documents.compute_case_evidence_snapshot_sha256(
        case.case_id
    )
    plan = storage.plans.create(
        PlanRecord(
            plan_id="plan-ui-001",
            investigation_id=investigation.investigation_id,
            version=1,
            plan_json=plan_payload,
            evidence_snapshot_sha256=evidence_sha,
            plan_sha256=sha256_canonical_json(plan_payload),
            verification_status="PENDING",
            created_at=now,
        )
    )
    verification = storage.verification.verify_plan(plan.plan_id)
    assert verification.result == "PASSED"

    gateway = ApprovalGateway(storage, authorizer=_TestApproverAuthorizer())
    gateway.submit_decision(
        ApprovalRequest(
            approval_id="approval-ui-001",
            plan_id=plan.plan_id,
            plan_sha256=plan.plan_sha256,
            evidence_snapshot_sha256=plan.evidence_snapshot_sha256,
            approver_id="qa-reviewer-1",
            decision=ApprovalDecision.APPROVE,
            reason="Verified evidence matches confirmed balance.",
        ),
        context=ApprovalSubmissionContext(
            actor_id="qa-reviewer-1",
            actor_source=ActorSource.HUMAN_SESSION,
            session_id="session-ui-test",
        ),
    )
    storage.containment_tasks.create(
        ContainmentTaskRecord(
            task_id="task-ui-001",
            plan_id=plan.plan_id,
            action_key="hold:LOT-CONF:FAC-MAIN",
            target_batch_id="LOT-CONF",
            target_facility_id="FAC-MAIN",
            quantity_text="12",
            unit="boxes",
            status=TaskStatus.CREATED,
            created_at=now,
            created_by="qa-reviewer-1",
        ),
        verify_approver=_live_approver_ok,
    )
    return db_path, audit_path, case_id


def test_workspace_service_bootstraps_cleanly_on_empty_database(tmp_path: Path) -> None:
    db_path = tmp_path / "empty.db"
    audit_path = tmp_path / "audit" / "events.jsonl"
    initialize_database(StorageConfig(db_path=db_path, audit_path=audit_path))

    service = ApplicationWorkspaceService.from_env(
        {
            "PHARMASHIELD_ENV": "test",
            "PHARMASHIELD_DB_PATH": str(db_path),
            "PHARMASHIELD_AUDIT_PATH": str(audit_path),
        }
    )

    overview = service.get_overview()
    assert overview.cases == []
    assert overview.audit_events == []
    assert overview.runtime.env == "test"
    assert overview.runtime.read_only_storage is True
    assert overview.runtime.total_cases == 0
    assert overview.runtime.audit_event_count == 0
    assert overview.runtime.audit_chain_valid is True
    assert overview.runtime.wal_verified is True
    assert overview.runtime.foreign_keys_enabled is True
    assert overview.runtime.applied_migrations == [1, 2, 3]
    assert overview.runtime.sag_status == "DEGRADED_FALLBACK_ACTIVE"
    assert overview.runtime.ollama_status == "UNAVAILABLE_NOT_CONFIGURED"

    with pytest.raises(RecordNotFoundError):
        service.load_case_workspace("nonexistent-case")


def test_workspace_service_preserves_service_outputs_and_uncertainty(tmp_path: Path) -> None:
    db_path, audit_path, case_id = _seed_populated_workspace(tmp_path)
    service = ApplicationWorkspaceService.from_env(
        {
            "PHARMASHIELD_ENV": "test",
            "PHARMASHIELD_DB_PATH": str(db_path),
            "PHARMASHIELD_AUDIT_PATH": str(audit_path),
        }
    )

    overview = service.get_overview()
    assert len(overview.cases) == 1
    assert overview.cases[0].case.case_id == case_id
    assert overview.cases[0].source_document_count == 3
    assert overview.cases[0].investigation_count == 1
    assert len(overview.audit_events) == 1

    snapshot = service.load_case_workspace(case_id)
    assert snapshot.case.case_id == case_id
    assert snapshot.recall_error is None
    assert snapshot.trace_error is None
    assert snapshot.inventory_error is None
    assert snapshot.recall_matching_error is None
    assert snapshot.audit_error is None

    # 1. Recall Intelligence: all candidates stay POTENTIAL; status notice preserved
    assert snapshot.recall_assessment is not None
    assert snapshot.recall_assessment.target_count == 3
    assert all(
        lot.status == EvidenceStatus.POTENTIAL
        for lot in snapshot.recall_assessment.candidate_lots
    )
    assert "published snapshot" in snapshot.recall_assessment.status_notice

    # 2. Traceability: CONFIRMED & POTENTIAL separated; conflicts & missing preserved
    assert snapshot.trace_graph is not None
    confirmed_edges, potential_edges = split_trace_edges_by_certainty(snapshot.trace_graph)
    assert len(confirmed_edges) == 1
    assert len(potential_edges) == 1
    assert len(snapshot.trace_graph.conflicts) == 1
    assert len(snapshot.trace_graph.unresolved_relationships) == 1

    trace_res = service.trace_batch_path(
        case_id=case_id,
        batch_id="LOT-CONF",
        source_node=TraceNode(node_type="SUPPLIER", node_id="SUP-A"),
        target_node=TraceNode(node_type="FACILITY", node_id="FAC-MAIN"),
    )
    assert trace_res.status == "CONFIRMED"
    assert len(trace_res.confirmed_paths) == 1
    assert trace_res.potential_paths == []

    # 3. Inventory & Impact: verbatim outputs from InventoryReconciliationService, None != 0
    direct_inventory = InventoryReconciliationService(service.storage).assess_case(
        case_id=case_id
    )
    assert snapshot.inventory_assessment == direct_inventory
    impact_rows = build_impact_line_rows(snapshot.inventory_assessment)
    assert any(
        row["batch_id"] == "LOT-CONF"
        and row["facility_id"] == "FAC-MAIN"
        and row["confirmed_quantity_text"] == "12"
        and row["potential_quantity_text"] == "None"
        for row in impact_rows
    )
    assert any(
        row["batch_id"] == "LOT-POT"
        and row["confirmed_quantity_text"] == "None"
        and row["potential_quantity_text"] == "7"
        for row in impact_rows
    )
    assert any(
        row["batch_id"] == "LOT-CONFLICT"
        and row["facility_id"] == "FAC-AUX"
        and row["unknown_quantity"] is True
        and row["confirmed_quantity_text"] == "None"
        for row in impact_rows
    )
    assert UNKNOWN_QUANTITY_LABEL != "0"

    # 4. Recall Matching: exact hits stay POTENTIAL even when local stock is CONFIRMED
    direct_matching = RecallSupplyChainMatchingService(service.storage).assess_case(
        case_id=case_id
    )
    assert snapshot.recall_matching_assessment == direct_matching
    match_rows = build_recall_matching_rows(snapshot.recall_matching_assessment)
    by_lot = {row["lot_value"]: row for row in match_rows}
    assert by_lot["LOT-CONF"]["match_disposition"] == "EXACT_BATCH_ID_PRESENT"
    assert by_lot["LOT-CONF"]["evidence_status"] == "POTENTIAL"
    assert by_lot["LOT-ABSENT"]["match_disposition"] == "NO_EXACT_BATCH_ID_EVIDENCE"
    assert by_lot["LOT-ABSENT"]["evidence_status"] == "POTENTIAL"

    # 5. Review & Audit: plan schema v2, verification attestation, approval, task, audit event
    assert len(snapshot.investigations) == 1
    inv_view = snapshot.investigations[0]
    assert len(inv_view.tool_invocations) == 1
    assert len(inv_view.plans) == 1
    plan_view = inv_view.plans[0]
    assert plan_view.schema_version == 2
    assert plan_view.is_legacy_schema_v1 is False
    assert plan_view.has_current_passed_verification is True
    assert plan_view.active_approval is not None
    assert plan_view.active_approval.decision == ApprovalDecision.APPROVE
    assert len(plan_view.containment_tasks) == 1
    assert len(snapshot.case_audit_events) == 1


def test_workspace_service_handles_partial_cases_and_audit_tampering_gracefully(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "partial.db"
    audit_path = tmp_path / "audit" / "events.jsonl"
    storage = initialize_database(StorageConfig(db_path=db_path, audit_path=audit_path))
    now = utc_now_iso()
    storage.cases.create(
        CaseRecord(
            case_id="case-empty-artifacts",
            title="Case without documents or evidence yet",
            status=CaseStatus.NEW,
            created_at=now,
            updated_at=now,
        )
    )

    service = ApplicationWorkspaceService(storage)
    empty_case = service.load_case_workspace("case-empty-artifacts")
    assert empty_case.evidence_snapshot_sha256 is None
    assert empty_case.recall_assessment is None
    assert empty_case.recall_error is not None
    assert empty_case.recall_error.error_type == "DataValidationError"
    assert empty_case.inventory_assessment is None
    assert empty_case.inventory_error is not None
    assert empty_case.inventory_error.error_type == "DataValidationError"
    assert empty_case.recall_matching_assessment is None
    assert empty_case.recall_matching_error is not None
    assert empty_case.trace_graph is not None
    assert empty_case.trace_graph.edges == []

    # Case with trace + inventory CSV but no recall_product evidence yet
    trace_bytes = (
        TRACE_HEADER
        + b"rel-1,RECEIPT,LOT-X,SUPPLIER,SUP-1,FACILITY,FAC-1,CONFIRMED,10,boxes\n"
    )
    inv_bytes = (
        INVENTORY_HEADER
        + b"bal-1,LOT-X,FAC-1,2026-12-05T10:00:00Z,CONFIRMED,10,boxes\n"
    )
    storage.cases.create(
        CaseRecord(
            case_id="case-trace-no-recall",
            title="Trace and inventory only",
            status=CaseStatus.INVESTIGATING,
            created_at=now,
            updated_at=now,
        )
    )
    t_doc = storage.source_documents.create(
        SourceDocumentRecord(
            document_id="doc-t-only",
            case_id="case-trace-no-recall",
            source_type="synthetic_csv",
            source_uri="data/scenarios/trace.csv",
            filename="trace.csv",
            sha256=hashlib.sha256(trace_bytes).hexdigest(),
            media_type="text/csv",
            imported_at=now,
        )
    )
    i_doc = storage.source_documents.create(
        SourceDocumentRecord(
            document_id="doc-i-only",
            case_id="case-trace-no-recall",
            source_type="synthetic_csv",
            source_uri="data/scenarios/inventory.csv",
            filename="inventory.csv",
            sha256=hashlib.sha256(inv_bytes).hexdigest(),
            media_type="text/csv",
            imported_at=now,
        )
    )
    for row in [
        *parse_relationship_csv(trace_bytes, document=t_doc, case_id="case-trace-no-recall"),
        *parse_inventory_balance_csv(
            inv_bytes,
            document=i_doc,
            case_id="case-trace-no-recall",
        ),
    ]:
        storage.evidence_records.create(row)

    partial_snap = service.load_case_workspace("case-trace-no-recall")
    assert partial_snap.inventory_assessment is not None
    assert len(partial_snap.inventory_assessment.balances) == 1
    assert partial_snap.recall_error is not None
    assert partial_snap.recall_matching_error is not None

    # Corrupt audit projection and ensure runtime surfaces integrity error without crashing
    audit_path.parent.mkdir(parents=True, exist_ok=True)
    audit_path.write_text('{"corrupted": true}\n', encoding="utf-8")
    degraded_runtime = service.get_runtime_status()
    assert degraded_runtime.audit_chain_valid is False
    assert degraded_runtime.audit_chain_error is not None
    degraded_snap = service.load_case_workspace("case-trace-no-recall")
    assert degraded_snap.audit_error is not None


def test_streamlit_ui_modules_contain_no_direct_sql_or_repository_imports() -> None:
    import re

    app_dir = Path(__file__).resolve().parents[2] / "src" / "pharmashield" / "app"
    py_files = sorted(app_dir.glob("*.py"))
    assert py_files, "Expected UI modules under src/pharmashield/app/"

    forbidden_modules = {
        "sqlite3",
        "pharmashield.services.approval_gateway",
    }
    sql_patterns = (
        re.compile(r"\bSELECT\b.+\bFROM\b", re.IGNORECASE | re.DOTALL),
        re.compile(r"\bINSERT\s+INTO\b", re.IGNORECASE),
        re.compile(r"\bUPDATE\s+\w+\s+SET\b", re.IGNORECASE),
        re.compile(r"\bDELETE\s+FROM\b", re.IGNORECASE),
        re.compile(r"\bCREATE\s+TABLE\b", re.IGNORECASE),
    )

    for py_file in py_files:
        source = py_file.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name not in forbidden_modules, (
                        f"Forbidden import {alias.name!r} in {py_file.name}"
                    )
                    assert not alias.name.startswith("pharmashield.storage"), (
                        f"Direct storage import {alias.name!r} forbidden in {py_file.name}"
                    )
            elif isinstance(node, ast.ImportFrom) and node.module:
                assert node.module not in forbidden_modules, (
                    f"Forbidden import from {node.module!r} in {py_file.name}"
                )
                assert not node.module.startswith("pharmashield.storage"), (
                    f"Direct storage import from {node.module!r} forbidden in {py_file.name}"
                )
            elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                for pattern in sql_patterns:
                    assert not pattern.search(node.value), (
                        f"SQL statement found inside string literal in {py_file.name}"
                    )


def test_streamlit_apptest_smoke_empty_and_populated_without_ollama_or_sag(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from streamlit.testing.v1 import AppTest

    app_entrypoint = (
        Path(__file__).resolve().parents[2]
        / "src"
        / "pharmashield"
        / "app"
        / "streamlit_app.py"
    )

    # Clear optional Ollama/SAG env vars to prove offline startup without them
    for env_key in (
        "OLLAMA_BASE_URL",
        "OLLAMA_CHAT_MODEL",
        "OLLAMA_EMBEDDING_MODEL",
        "SAG_INDEX_PATH",
        "RETRIEVAL_BACKEND",
    ):
        monkeypatch.delenv(env_key, raising=False)

    # 1. Smoke test on explicitly initialized empty database
    empty_db = tmp_path / "smoke-empty.db"
    empty_audit = tmp_path / "smoke-empty-audit" / "events.jsonl"
    initialize_database(StorageConfig(db_path=empty_db, audit_path=empty_audit))
    monkeypatch.setenv("PHARMASHIELD_ENV", "test")
    monkeypatch.setenv("PHARMASHIELD_DB_PATH", str(empty_db))
    monkeypatch.setenv("PHARMASHIELD_AUDIT_PATH", str(empty_audit))

    empty_app = AppTest.from_file(str(app_entrypoint), default_timeout=15)
    empty_app.run()
    assert not empty_app.exception
    assert any("PharmaShield AI" in item.value for item in empty_app.title)
    assert any("no recall cases have been persisted yet" in item.value for item in empty_app.info)
    assert any("UNAVAILABLE_NOT_CONFIGURED" in item.value for item in empty_app.info)
    assert any("DEGRADED_FALLBACK_ACTIVE" in item.value for item in empty_app.info)

    # 2. Smoke test on populated scenario database
    db_path, audit_path, _ = _seed_populated_workspace(tmp_path / "populated")
    monkeypatch.setenv("PHARMASHIELD_DB_PATH", str(db_path))
    monkeypatch.setenv("PHARMASHIELD_AUDIT_PATH", str(audit_path))

    populated_app = AppTest.from_file(str(app_entrypoint), default_timeout=15)
    populated_app.run()
    assert not populated_app.exception
    assert len(populated_app.selectbox) >= 1
    assert any("openFDA Snapshot Limitation" in item.value for item in populated_app.warning)
    assert any("Read-Only Review Boundary" in item.value for item in populated_app.warning)
    assert len(populated_app.button) == 3
    assert all(btn.disabled for btn in populated_app.button)


def test_local_only_streamlit_config_and_launch_command_guardrail() -> None:
    import tomllib

    from pharmashield.app.__main__ import LOCAL_ONLY_LAUNCH_COMMAND

    repo_root = Path(__file__).resolve().parents[2]
    config_path = repo_root / ".streamlit" / "config.toml"
    assert config_path.is_file(), "Missing .streamlit/config.toml local-only configuration."

    parsed = tomllib.loads(config_path.read_text(encoding="utf-8"))
    server = parsed.get("server")
    assert isinstance(server, dict), "Missing [server] section in .streamlit/config.toml."
    assert server.get("address") == "127.0.0.1"
    assert server.get("port") == 8501
    assert "--server.address 127.0.0.1" in LOCAL_ONLY_LAUNCH_COMMAND
    assert "--server.port 8501" in LOCAL_ONLY_LAUNCH_COMMAND


def test_readonly_ui_never_auto_creates_missing_db_or_directories(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from streamlit.testing.v1 import AppTest

    from pharmashield.exceptions import DatabaseConnectionError

    missing_dir = tmp_path / "uninitialized_dir"
    missing_db = missing_dir / "pharmashield.db"
    missing_audit = missing_dir / "audit" / "events.jsonl"

    with pytest.raises(DatabaseConnectionError, match="python -m pharmashield.storage"):
        ApplicationWorkspaceService.from_env(
            {
                "PHARMASHIELD_ENV": "test",
                "PHARMASHIELD_DB_PATH": str(missing_db),
                "PHARMASHIELD_AUDIT_PATH": str(missing_audit),
            }
        )
    assert not missing_dir.exists()
    assert not missing_db.exists()

    app_entrypoint = (
        Path(__file__).resolve().parents[2]
        / "src"
        / "pharmashield"
        / "app"
        / "streamlit_app.py"
    )
    monkeypatch.setenv("PHARMASHIELD_ENV", "test")
    monkeypatch.setenv("PHARMASHIELD_DB_PATH", str(missing_db))
    monkeypatch.setenv("PHARMASHIELD_AUDIT_PATH", str(missing_audit))

    app = AppTest.from_file(str(app_entrypoint), default_timeout=15)
    app.run()
    assert not app.exception
    assert any("python -m pharmashield.storage" in item.value for item in app.error)
    assert not missing_dir.exists()
    assert not missing_db.exists()


def test_streamlit_reruns_never_run_migrations_or_sync_jsonl_and_preserve_data(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from streamlit.testing.v1 import AppTest

    import pharmashield.storage.repositories as repo_mod
    from pharmashield.storage.audit import AuditLogRepository
    from pharmashield.storage.migrations import MigrationRunner

    db_path, audit_path, case_id = _seed_populated_workspace(tmp_path)
    original_audit_bytes = audit_path.read_bytes()

    def _forbid_migrate(*_args: object, **_kwargs: object) -> object:
        raise AssertionError("migrations.migrate() must never run during UI read/rerun.")

    def _forbid_sync_jsonl(*_args: object, **_kwargs: object) -> object:
        raise AssertionError("audit_logs.sync_jsonl() must never run during UI read/rerun.")

    open_calls = 0
    real_open_ro = repo_mod.open_readonly_storage

    def _counting_open_ro(*args: object, **kwargs: object) -> object:
        nonlocal open_calls
        open_calls += 1
        return real_open_ro(*args, **kwargs)

    monkeypatch.setattr(MigrationRunner, "migrate", _forbid_migrate)
    monkeypatch.setattr(AuditLogRepository, "sync_jsonl", _forbid_sync_jsonl)
    monkeypatch.setattr(repo_mod, "open_readonly_storage", _counting_open_ro)
    monkeypatch.setenv("PHARMASHIELD_ENV", "test")
    monkeypatch.setenv("PHARMASHIELD_DB_PATH", str(db_path))
    monkeypatch.setenv("PHARMASHIELD_AUDIT_PATH", str(audit_path))

    app_entrypoint = (
        Path(__file__).resolve().parents[2]
        / "src"
        / "pharmashield"
        / "app"
        / "streamlit_app.py"
    )
    app = AppTest.from_file(str(app_entrypoint), default_timeout=15)
    app.run()
    assert not app.exception
    # Simulate multiple user reruns / widget interactions
    app.run()
    app.run()
    assert not app.exception

    # Service resource cached across reruns; zero migrations or JSONL writes occurred
    assert open_calls == 1
    assert audit_path.read_bytes() == original_audit_bytes

    # Verify DB records are completely unchanged
    service = ApplicationWorkspaceService.from_env(
        {
            "PHARMASHIELD_ENV": "test",
            "PHARMASHIELD_DB_PATH": str(db_path),
            "PHARMASHIELD_AUDIT_PATH": str(audit_path),
        }
    )
    snap = service.load_case_workspace(case_id)
    assert len(snap.source_documents) == 3
    assert len(snap.investigations) == 1
    assert len(snap.investigations[0].plans[0].approvals) == 1
    assert len(snap.investigations[0].plans[0].containment_tasks) == 1
    assert len(snap.case_audit_events) == 1


def test_audit_projection_tampering_and_truncation_detected_without_auto_repair(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from streamlit.testing.v1 import AppTest

    db_path, audit_path, _ = _seed_populated_workspace(tmp_path)
    env_map = {
        "PHARMASHIELD_ENV": "test",
        "PHARMASHIELD_DB_PATH": str(db_path),
        "PHARMASHIELD_AUDIT_PATH": str(audit_path),
    }

    # 1. Truncate events.jsonl to empty (shorter valid prefix) — must FAIL, never auto-repair
    audit_path.write_bytes(b"")
    service = ApplicationWorkspaceService.from_env(env_map)
    runtime_empty = service.get_runtime_status()
    assert runtime_empty.audit_chain_valid is False
    assert runtime_empty.audit_chain_error is not None
    assert "AuditIntegrityError" in runtime_empty.audit_chain_error
    assert audit_path.read_bytes() == b""

    # 2. Tamper events.jsonl with corrupted JSON — must FAIL and keep tampered bytes untouched
    tampered_bytes = b'{"tampered": true}\n'
    audit_path.write_bytes(tampered_bytes)
    runtime_tampered = service.get_runtime_status()
    assert runtime_tampered.audit_chain_valid is False
    assert runtime_tampered.audit_chain_error is not None
    assert audit_path.read_bytes() == tampered_bytes

    app_entrypoint = (
        Path(__file__).resolve().parents[2]
        / "src"
        / "pharmashield"
        / "app"
        / "streamlit_app.py"
    )
    monkeypatch.setenv("PHARMASHIELD_ENV", "test")
    monkeypatch.setenv("PHARMASHIELD_DB_PATH", str(db_path))
    monkeypatch.setenv("PHARMASHIELD_AUDIT_PATH", str(audit_path))
    app = AppTest.from_file(str(app_entrypoint), default_timeout=15)
    app.run()
    assert not app.exception
    assert any("Audit ledger/projection verification failed" in item.value for item in app.error)
    assert audit_path.read_bytes() == tampered_bytes

    # 3. Delete events.jsonl while SQLite has committed events — must FAIL without recreating file
    audit_path.unlink()
    runtime_missing = service.get_runtime_status()
    assert runtime_missing.audit_chain_valid is False
    assert runtime_missing.audit_chain_error is not None
    assert not audit_path.exists()


def test_readonly_connection_blocks_direct_writes_and_journal_mutation(tmp_path: Path) -> None:
    import sqlite3

    db_path, audit_path, _ = _seed_populated_workspace(tmp_path)
    service = ApplicationWorkspaceService.from_env(
        {
            "PHARMASHIELD_ENV": "test",
            "PHARMASHIELD_DB_PATH": str(db_path),
            "PHARMASHIELD_AUDIT_PATH": str(audit_path),
        }
    )
    assert service.storage.db.read_only is True

    with service.storage.db.connection() as conn:
        with pytest.raises(sqlite3.OperationalError):
            conn.execute(
                "INSERT INTO cases (case_id, title, status, created_at, updated_at) "
                "VALUES ('c-ro', 'blocked', 'NEW', '2026-12-06T00:00:00Z', '2026-12-06T00:00:00Z');"
            )
        with pytest.raises(sqlite3.OperationalError):
            conn.execute("PRAGMA journal_mode = delete;")
