"""Explicitly synthetic recall-to-local-hold demonstration using existing security gates."""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time
import uuid

from pharmashield.app.containment_planner import (
    build_containment_plan_payload,
    persist_and_verify_plan,
)
from pharmashield.domain import (
    PRODUCT_CATALOG_SOURCE_TYPE,
    ApprovalDecision,
    ApprovalRequest,
    CaseRecord,
    CaseStatus,
    ContainmentTaskRecord,
    InvestigationRecord,
    SourceDocumentRecord,
    TaskStatus,
    parse_product_catalog_json,
    utc_now_iso,
)
from pharmashield.exceptions import (
    ApprovalAuthorizationError,
    DataValidationError,
    IntegrityViolationError,
)
from pharmashield.ingestion.inventory_csv import parse_inventory_balance_csv
from pharmashield.ingestion.openfda_drug_enforcement import parse_openfda_drug_enforcement_response
from pharmashield.ingestion.trace_csv import parse_relationship_csv
from pharmashield.services import (
    ActorSource,
    ApprovalGateway,
    ApprovalSubmissionContext,
    AuthorizationCheckResult,
    RecallReferenceMatchingService,
    RecallSupplyChainMatchingService,
)
from pharmashield.services.recall_reference_service import DEFAULT_SCENARIO_DIR

DEMO_VERSION = "synthetic-recall-demo/1"
ACTOR = "local-synthetic-demo-approver"


class LocalDemoSessions:
    """Local demo role provider; disabled without an operator-held launcher secret.

    This is a loopback-only demonstration credential, not a production identity provider.
    Session credentials are random, process-local, time-bounded and revocable; never persisted.
    """

    def __init__(
        self,
        secret: str | None,
        *,
        session_ttl_seconds: float = 3600.0,
        credential_ttl_seconds: float | None = None,
    ):
        cleaned = secret.strip() if isinstance(secret, str) else ""
        self._secret: str | None = cleaned if len(cleaned) >= 32 else None
        if session_ttl_seconds <= 0:
            raise DataValidationError("session_ttl_seconds must be positive.")
        if credential_ttl_seconds is not None and credential_ttl_seconds <= 0:
            raise DataValidationError("credential_ttl_seconds must be positive when set.")
        self._session_ttl_seconds = float(session_ttl_seconds)
        self._credential_expires_at: float | None = (
            time.monotonic() + float(credential_ttl_seconds)
            if credential_ttl_seconds is not None
            else None
        )
        self._sessions: dict[str, tuple[str, float]] = {}

    @property
    def is_configured(self) -> bool:
        """Return True only when a valid >=32-char unexpired launcher credential is active."""
        if self._secret is None:
            return False
        if (
            self._credential_expires_at is not None
            and time.monotonic() >= self._credential_expires_at
        ):
            return False
        return True

    def is_active(self, context: ApprovalSubmissionContext | None) -> bool:
        """Check that a session context matches an unexpired in-memory session."""
        if not self.is_configured:
            self._sessions.clear()
            return False
        if not isinstance(context, ApprovalSubmissionContext):
            return False
        if (
            context.actor_source != ActorSource.HUMAN_SESSION
            or context.actor_id != ACTOR
            or not isinstance(context.session_id, str)
            or not isinstance(context.credentials_token, str)
        ):
            return False
        entry = self._sessions.get(context.session_id)
        if entry is None:
            return False
        token, expires_at = entry
        if time.monotonic() >= expires_at:
            self._sessions.pop(context.session_id, None)
            return False
        return hmac.compare_digest(token, context.credentials_token)

    def login(self, secret: str) -> ApprovalSubmissionContext:
        if self._secret is None:
            raise ApprovalAuthorizationError(
                "Local demo approval credential is not configured in this server process."
            )
        if (
            self._credential_expires_at is not None
            and time.monotonic() >= self._credential_expires_at
        ):
            self._sessions.clear()
            raise ApprovalAuthorizationError(
                "Local demo approval credential has expired. Restart or rotate the launcher."
            )
        if not isinstance(secret, str):
            raise ApprovalAuthorizationError("Local demo approval credential rejected.")
        cleaned = secret.strip()
        if not cleaned:
            raise ApprovalAuthorizationError("Local demo approval credential is required.")
        if cleaned.upper().startswith("LOCAL DEMO CREDENTIAL"):
            raise ApprovalAuthorizationError(
                "Paste only the credential token itself (omit the terminal label prefix)."
            )
        if any(ch.isspace() for ch in cleaned):
            raise ApprovalAuthorizationError(
                "Credential contains internal whitespace or line-wrap breaks; "
                "copy the single standalone token line from the active launcher terminal."
            )
        if not hmac.compare_digest(cleaned, self._secret):
            raise ApprovalAuthorizationError("Local demo approval credential rejected.")
        session, token = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        self._sessions[session] = (token, time.monotonic() + self._session_ttl_seconds)
        return ApprovalSubmissionContext(
            actor_id=ACTOR,
            actor_source=ActorSource.HUMAN_SESSION,
            session_id=session,
            credentials_token=token,
        )

    def logout(self, context):
        if isinstance(context, ApprovalSubmissionContext) and context.session_id:
            self._sessions.pop(context.session_id, None)

    def verify_approver(self, *, request, context):
        valid = request.approver_id == ACTOR and self.is_active(context)
        return AuthorizationCheckResult(authorized=valid, reason="Local synthetic demo session.")

    def verifier(self, context):
        def active(approval):
            request = ApprovalRequest(
                approval_id=approval.approval_id,
                plan_id=approval.plan_id,
                plan_sha256=approval.plan_sha256,
                evidence_snapshot_sha256=approval.evidence_snapshot_sha256,
                approver_id=approval.approver_id,
                decision=approval.decision,
            )
            return self.verify_approver(request=request, context=context).authorized

        return active


class SyntheticRecallDemo:
    """Deterministic domain lane; does not run SAG or alter earlier evidence stores."""

    def __init__(self, storage, *, approval_secret: str | None = None):
        self.storage = storage
        self.sessions = LocalDemoSessions(approval_secret)

    def seed(self, variant: str = "A"):
        if variant == "REF":
            return self._seed_reference_bundle()
        if variant not in {"A", "B"}:
            raise DataValidationError("Choose synthetic scenario A, B, or REF.")
        now, case_id = utc_now_iso(), str(uuid.uuid4())
        supplier, qty = ("Cedar", "12") if variant == "A" else ("Maple", "7")
        batch = f"SYNTH-{variant}-00{1 if variant == 'A' else 2}"
        facility = f"SYNTH-PHARMACY-{variant}"
        recall = json.dumps(
            {
                "meta": {"last_updated": "2026-12-01"},
                "results": [
                    {
                        "event_id": f"SYNTH-EVENT-{variant}",
                        "recall_number": f"SYNTH-RECALL-{variant}",
                        "product_description": "SYNTHETIC DEMO PRODUCT - NOT A REAL RECALL",
                        "recalling_firm": f"Synthetic Supplier {supplier}",
                        "code_info": f"Lot #: {batch}",
                        "reason_for_recall": "Synthetic exercise only; no clinical claim.",
                    }
                ],
            },
            sort_keys=True,
        ).encode()
        trace = (
            "relationship_id,relationship_type,batch_id,from_node_type,from_node_id,"
            "to_node_type,to_node_id,status,quantity_text,unit\n"
            f"synthetic-receipt,RECEIPT,{batch},SUPPLIER,SYNTH-{supplier},FACILITY,"
            f"{facility},CONFIRMED,100,boxes\n"
        ).encode()
        inventory = (
            "balance_id,batch_id,facility_id,observed_at,status,quantity_text,unit\n"
            f"synthetic-balance,{batch},{facility},2026-12-02T10:00:00Z,CONFIRMED,{qty},boxes\n"
        ).encode()
        # A complete source bundle is retained in document metadata, including original bytes.
        # Atomic seeding avoids a partially configured case being presented as ready.
        with self.storage.db.transaction() as conn:
            case = self.storage.cases.create(
                CaseRecord(
                    case_id=case_id,
                    title=f"SYNTHETIC recall {variant} - {supplier}",
                    created_at=now,
                    updated_at=now,
                ),
                conn=conn,
            )
            for name, raw, source_type in (
                ("synthetic-recall.json", recall, "openfda_drug_enforcement_json"),
                ("synthetic-trace.csv", trace, "synthetic_csv"),
                ("synthetic-inventory.csv", inventory, "synthetic_csv"),
            ):
                document = self.storage.source_documents.create(
                    SourceDocumentRecord(
                        document_id=str(uuid.uuid4()),
                        case_id=case_id,
                        source_type=source_type,
                        source_uri=f"synthetic://{case_id}/{name}",
                        filename=name,
                        sha256=hashlib.sha256(raw).hexdigest(),
                        media_type="application/json" if name.endswith("json") else "text/csv",
                        imported_at=now,
                        metadata_json={"demo_version": DEMO_VERSION, "original_utf8": raw.decode()},
                    ),
                    conn=conn,
                )
                if name.endswith("json"):
                    # Parser is pure; persist inside the enclosing transaction.
                    products = parse_openfda_drug_enforcement_response(
                        raw,
                        document=document,
                        case_id=case_id,
                    )
                    # Service conversion is shared with the regular import path below.
                    for record in products.evidence_records:
                        self.storage.evidence_records.create(record, conn=conn)
                else:
                    parser = (
                        parse_relationship_csv if "trace" in name else parse_inventory_balance_csv
                    )
                    for record in parser(raw, document=document, case_id=case_id):
                        self.storage.evidence_records.create(record, conn=conn)
        return case

    def _seed_reference_bundle(self):
        folder = DEFAULT_SCENARIO_DIR.resolve()
        manifest = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
        files = manifest["files"]
        now, case_id = utc_now_iso(), str(uuid.uuid4())
        bundle = [
            (
                files["product_catalog"],
                (folder / files["product_catalog"]).read_bytes(),
                PRODUCT_CATALOG_SOURCE_TYPE,
                "application/json",
            ),
            (
                files["recall_notices"],
                (folder / files["recall_notices"]).read_bytes(),
                "openfda_drug_enforcement_json",
                "application/json",
            ),
            (
                files["trace_relationships"],
                (folder / files["trace_relationships"]).read_bytes(),
                "synthetic_csv",
                "text/csv",
            ),
            (
                files["pharmacy_inventory"],
                (folder / files["pharmacy_inventory"]).read_bytes(),
                "synthetic_csv",
                "text/csv",
            ),
        ]
        with self.storage.db.transaction() as conn:
            case = self.storage.cases.create(
                CaseRecord(
                    case_id=case_id,
                    title="SYNTHETIC recall REF - Multi-Scenario Reference",
                    created_at=now,
                    updated_at=now,
                ),
                conn=conn,
            )
            recall_doc_id: str | None = None
            for name, raw, source_type, media_type in bundle:
                document = self.storage.source_documents.create(
                    SourceDocumentRecord(
                        document_id=str(uuid.uuid4()),
                        case_id=case_id,
                        source_type=source_type,
                        source_uri=f"synthetic://{case_id}/{name}",
                        filename=name,
                        sha256=hashlib.sha256(raw).hexdigest(),
                        media_type=media_type,
                        imported_at=now,
                        metadata_json={
                            "demo_version": DEMO_VERSION,
                            "original_utf8": raw.decode("utf-8"),
                        },
                    ),
                    conn=conn,
                )
                if source_type == "openfda_drug_enforcement_json":
                    recall_doc_id = document.document_id
                    records = parse_openfda_drug_enforcement_response(
                        raw, document=document, case_id=case_id
                    ).evidence_records
                elif source_type == PRODUCT_CATALOG_SOURCE_TYPE:
                    records = parse_product_catalog_json(
                        raw, document=document, case_id=case_id
                    )
                elif "trace" in name:
                    records = parse_relationship_csv(raw, document=document, case_id=case_id)
                else:
                    records = parse_inventory_balance_csv(raw, document=document, case_id=case_id)
                for record in records:
                    self.storage.evidence_records.create(record, conn=conn)
            if recall_doc_id is not None:
                self.storage.cases.update_recall_source(case_id, recall_doc_id, conn=conn)
        return self.storage.cases.get_by_id(case.case_id)

    def _check_case(self, case_id):
        documents = self.storage.source_documents.list_by_case(case_id)
        if not documents:
            raise DataValidationError("Synthetic source bundle is missing.")
        for doc in documents:
            metadata = json.loads(doc.metadata_json)
            original = metadata.get("original_utf8")
            if (
                metadata.get("demo_version") != DEMO_VERSION
                or not isinstance(original, str)
                or hashlib.sha256(original.encode()).hexdigest() != doc.sha256
            ):
                raise DataValidationError("Only intact synthetic demo sources are permitted.")
            raw = original.encode()
            if doc.source_type == "openfda_drug_enforcement_json":
                expected = parse_openfda_drug_enforcement_response(
                    raw,
                    document=doc,
                    case_id=case_id,
                ).evidence_records
            elif doc.source_type == PRODUCT_CATALOG_SOURCE_TYPE:
                expected = parse_product_catalog_json(raw, document=doc, case_id=case_id)
            elif doc.source_type == "synthetic_csv" and (
                "trace" in doc.filename or "inventory" in doc.filename
            ):
                parser = (
                    parse_relationship_csv
                    if "trace" in doc.filename
                    else parse_inventory_balance_csv
                )
                expected = parser(raw, document=doc, case_id=case_id)
            else:
                raise DataValidationError("Unknown synthetic source type.")
            actual = self.storage.evidence_records.list_by_document(doc.document_id)
            # Reparse source bytes rather than trusting a mutable normalized record.
            if {row.evidence_id: row.model_dump() for row in expected} != {
                row.evidence_id: row.model_dump() for row in actual
            }:
                raise DataValidationError("Synthetic evidence no longer matches its source bytes.")

    def prepare_plan(self, case_id):
        self._check_case(case_id)
        for row in reversed(self.storage.investigations.list_by_case(case_id)):
            if json.loads(row.state_json).get("lane") == DEMO_VERSION:
                current = self.storage.plans.get_latest_for_investigation(row.investigation_id)
                if current is not None:
                    # Immutable demo bundle: repeated clicks must not propose duplicate holds.
                    return current
        payload, matching, _ = build_containment_plan_payload(
            self.storage,
            case_id=case_id,
            version=1,
            extra_fields={"synthetic_demo": DEMO_VERSION},
        )
        now, inv_id = utc_now_iso(), str(uuid.uuid4())
        # Plan and investigation are created together. No approval/task is created here.
        with self.storage.db.transaction() as conn:
            self.storage.investigations.create(
                InvestigationRecord(
                    investigation_id=inv_id,
                    case_id=case_id,
                    status="AWAITING_APPROVAL",
                    graph_thread_id=str(uuid.uuid4()),
                    state_version=1,
                    state_json={
                        "lane": DEMO_VERSION,
                        "recall_matching": matching.model_dump(mode="json"),
                    },
                    created_at=now,
                    updated_at=now,
                ),
                conn=conn,
            )
            verified_plan, _ = persist_and_verify_plan(
                self.storage,
                case_id=case_id,
                investigation_id=inv_id,
                version=1,
                payload=payload,
                evidence_snapshot_sha256=matching.evidence_snapshot_sha256,
                conn=conn,
            )
        return verified_plan

    def _plan(self, case_id, plan_id):
        self._check_case(case_id)
        plan = self.storage.plans.get_by_id(plan_id)
        inv = self.storage.investigations.get_by_id(plan.investigation_id) if plan else None
        if inv is None or inv.case_id != case_id:
            raise DataValidationError("Plan does not belong to the selected synthetic case.")
        if json.loads(plan.plan_json).get("synthetic_demo") != DEMO_VERSION:
            raise DataValidationError("Only synthetic demo plans are permitted.")
        return plan

    def decide(self, case_id, plan_id, *, context, decision, reason):
        plan = self._plan(case_id, plan_id)
        if not reason or not reason.strip():
            raise DataValidationError("A human review reason is required.")
        selected = ApprovalDecision(decision)
        request = ApprovalRequest(
            approval_id=str(uuid.uuid4()),
            plan_id=plan.plan_id,
            plan_sha256=plan.plan_sha256,
            evidence_snapshot_sha256=plan.evidence_snapshot_sha256,
            approver_id=ACTOR,
            decision=selected,
            reason=reason.strip(),
        )
        # Verify caller authentication/origin before revealing or checking plan decision state.
        if (
            not isinstance(context, ApprovalSubmissionContext)
            or context.actor_source != ActorSource.HUMAN_SESSION
            or not self.sessions.verify_approver(request=request, context=context).authorized
        ):
            raise ApprovalAuthorizationError(
                "Unauthorized or non-human actor denied at human review boundary."
            )
        with self.storage.db.transaction() as conn:
            existing = self.storage.approvals.get_active_for_plan(plan.plan_id, conn=conn)
            if existing is not None and existing.decision in {
                ApprovalDecision.APPROVE,
                ApprovalDecision.REJECT,
            }:
                raise IntegrityViolationError(
                    f"Plan {plan.plan_id!r} already has a recorded {existing.decision.value} "
                    "decision and cannot be silently overwritten."
                )
            approval = ApprovalGateway(self.storage, authorizer=self.sessions).submit_decision(
                request,
                context=context, conn=conn,
            )
            status = {
                ApprovalDecision.APPROVE: CaseStatus.APPROVED,
                ApprovalDecision.REJECT: CaseStatus.REJECTED,
                ApprovalDecision.REQUEST_MORE_EVIDENCE: CaseStatus.AWAITING_APPROVAL,
            }[selected]
            self.storage.cases.update_status(case_id, status, conn=conn)
        return approval

    def execute(self, case_id, plan_id, *, context):
        plan = self._plan(case_id, plan_id)
        verifier = self.sessions.verifier(context)
        tasks = []
        with self.storage.db.transaction() as conn:
            self.storage.approvals.verify_execution_approval(
                plan_id, verify_approver=verifier, conn=conn
            )
            for action in json.loads(plan.plan_json)["actions"]:
                existing = self.storage.containment_tasks.get_by_action_key(
                    action["action_key"], conn=conn
                )
                if existing is not None:
                    tasks.append(existing)
                    continue
                tasks.append(
                    self.storage.containment_tasks.create(
                        ContainmentTaskRecord(
                            task_id=str(uuid.uuid4()),
                            plan_id=plan_id,
                            action_key=action["action_key"],
                            target_batch_id=action["target_batch_id"],
                            target_facility_id=action["target_facility_id"],
                            quantity_text=action["quantity_text"],
                            unit=action["unit"],
                            status=TaskStatus.CREATED,
                            created_at=utc_now_iso(),
                            created_by=ACTOR,
                        ),
                        verify_approver=verifier,
                        conn=conn,
                    )
                )
            self.storage.cases.update_status(case_id, CaseStatus.EXECUTED, conn=conn)
        self.storage.audit_logs.sync_jsonl()
        self.storage.audit_logs.list_events()
        return tasks

    def export_result(self, path):
        """Read back persisted decisions/tasks and verified audit; exclude credentials."""
        from pathlib import Path

        cases = []
        for case in self.storage.cases.list_all():
            investigations = [
                row
                for row in self.storage.investigations.list_by_case(case.case_id)
                if json.loads(row.state_json).get("lane") == DEMO_VERSION
            ]
            if not investigations:
                continue
            self._check_case(case.case_id)
            plan = self.storage.plans.get_latest_for_investigation(
                investigations[-1].investigation_id
            )
            matching = RecallSupplyChainMatchingService(self.storage).assess_case(
                case_id=case.case_id
            )
            ref_matching = RecallReferenceMatchingService(self.storage).assess_case(
                case_id=case.case_id
            )
            cases.append(
                {
                    "case": case.model_dump(mode="json"),
                    "matching": matching.model_dump(mode="json"),
                    "reference_matching": ref_matching.model_dump(mode="json"),
                    "plan": plan.model_dump(mode="json"),
                    "decisions": [
                        row.model_dump(mode="json")
                        for row in self.storage.approvals.list_by_plan(plan.plan_id)
                    ],
                    "tasks": [
                        row.model_dump(mode="json")
                        for row in self.storage.containment_tasks.list_by_plan(plan.plan_id)
                    ],
                }
            )
        events = self.storage.audit_logs.list_events()
        result = {
            "scenario": DEMO_VERSION,
            "recorded_at": utc_now_iso(),
            "cases": cases,
            "audit_events": [event.model_dump(mode="json") for event in events],
            "status": "COMPLETE"
            if cases and all(row["tasks"] for row in cases)
            else "AWAITING_HUMAN_REVIEW",
            "sag_reexecuted": False,
        }
        target = Path(path)
        temporary = target.with_suffix(".tmp")
        temporary.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
        temporary.replace(target)
        return result
