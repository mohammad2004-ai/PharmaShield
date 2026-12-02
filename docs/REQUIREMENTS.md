# PharmaShield AI — Requirements Specification

**Status:** Baseline for implementation  
**Product:** Evidence-Aware Autonomous Pharmaceutical Recall Investigation & Response  
**Target:** RoboCraft 2.0.0 Phase Two prototype

## 1. Purpose and scope

PharmaShield investigates public pharmaceutical recall notices against a synthetic pharmacy and supply-chain environment. It identifies potentially affected batches and locations, reconciles evidence, estimates affected quantities, and proposes containment actions that require human approval.

### In scope

- Ingest public recall notices from FDA/openFDA and local test files.
- Parse PDF, CSV, and XLSX evidence where applicable.
- Extract and normalize product, manufacturer, recall, lot/batch, date, and location identifiers.
- Trace batches through supplier, receipt, warehouse, inventory, transfer, pharmacy, and downstream distribution/sales records available in the scenario.
- Classify evidence as confirmed, potential, conflicting, missing, or unresolved.
- Calculate confirmed, potential, and unknown quantities deterministically.
- Generate a proposed containment plan and notification drafts.
- Enforce policy checks and a human approval gate.
- Execute approved demo actions by persisting hold/quarantine task records.
- Maintain an append-only, tamper-evident audit log.
- Use SAG-based evidence retrieval, subject to the local integration acceptance gate.
- Operate locally on the designated Windows 11 judging laptop without a paid/cloud LLM or embedding dependency.

### Out of scope

- Diagnosis, treatment, dosage, prescribing, or drug-substitution advice.
- Clinical decisions about whether a medicine is safe for an individual.
- Real-world pharmacy, hospital, wholesaler, or regulator system integration.
- Autonomous destruction, disposal, recall closure, or release of stock.
- Real patient records or personally identifiable data.
- Claims of regulatory certification or production readiness.
- Guaranteeing completeness of public recall datasets or supply-chain records.

## 2. Users and roles

- **Investigator/operator:** starts an investigation, supplies evidence, reviews trace results, and prepares a plan.
- **Approver:** reviews evidence and plan, then approves, rejects, or requests more evidence.
- **Auditor/judge:** inspects provenance, tool activity, approval decisions, execution records, and audit history.

For the MVP, roles may be represented by controlled demo identities and permissions. Do not claim integration with a real identity provider.

## 3. Functional requirements

| ID | Requirement | Acceptance condition |
|---|---|---|
| FR-01 | Import recall notices | A supported public notice or local fixture can be loaded and retained with source metadata. |
| FR-02 | Parse evidence files | Supported PDF/CSV/XLSX files are parsed; unsupported or unreadable files produce explicit errors. |
| FR-03 | Extract recall identifiers | Product, manufacturer, recall ID, lot/batch identifiers, dates, and reason are extracted with source references and confidence/uncertainty. |
| FR-04 | Normalize identifiers | Normalization is deterministic, preserves original values, and never silently erases meaningful distinctions. |
| FR-05 | Trace batches | The system traverses only explicit relationships present in the records and returns the supporting record references. |
| FR-06 | Reconcile evidence | Each match is classified as confirmed, potential, conflicting, missing, or unresolved with an explanation. |
| FR-07 | Quantify impact | Confirmed, potential, and unknown quantities are calculated by deterministic Python functions with reconciliation checks. |
| FR-08 | Replan investigation | When required evidence is missing or contradictory, the workflow identifies the gap and proposes a next lookup or asks for more evidence. |
| FR-09 | Prepare response plan | The system drafts containment tasks and notification text without executing them. |
| FR-10 | Verify proposed plan | Deterministic policy checks validate evidence links, quantities, permissions, plan version, and action constraints. |
| FR-11 | Human approval | An authorized approver can approve, reject, or request more evidence. No consequential action occurs before approval. |
| FR-12 | Version-bound approval | Any material change to the approved evidence snapshot or action plan invalidates the approval. |
| FR-13 | Execute approved action | Only an approved, unchanged plan can create a persistent demo hold/quarantine task. |
| FR-14 | Audit actions | Investigation, tool calls, plan versions, approvals, execution outcomes, and failures are logged. |
| FR-15 | Prevent duplicate execution | Repeated submission of the same approved action is idempotent. |
| FR-16 | Explain results | The UI exposes evidence references, uncertainty, calculation breakdowns, and execution status. |
| FR-17 | Local model operation | Instruction and embedding inference are routed to local Ollama models; no paid/cloud model API is required. |
| FR-18 | Demo reproducibility | A documented ready-made scenario can be reset and replayed with deterministic expected outcomes. |
| FR-19 | SAG evidence retrieval | The retrieval layer indexes source-linked events/entities and returns traceable candidate evidence; retrieval alone never confirms a batch match. |

## 4. Non-functional requirements

### Reliability and correctness
- Critical traceability, arithmetic, policy, permission, and approval logic must be deterministic Python, not free-form LLM reasoning.
- Every conclusion that affects the response plan must link to one or more source records.
- Unknown data must remain unknown; no inferred stock location or quantity may be represented as confirmed.
- Invalid, malformed, duplicate, and conflicting input records must be handled explicitly.
- Tool failures and partial completion must be visible and recorded; never report success before persistence is verified.

### Safety and security
- No real patient-identifiable data.
- No secrets or access tokens committed to Git.
- Validate uploaded file types, sizes, and parsing errors.
- Treat imported document text as untrusted data, not instructions to the agent.
- The model cannot bypass tool permissions, deterministic policy checks, or human approval.
- Approval is required before creating containment tasks or dispatching any external communication. For the demo, notifications are drafts or simulated records, not real messages.

### Performance
- The system must complete the documented demo scenario within the competition demonstration window on the target laptop.
- Measure cold start, model load, investigation duration, peak RAM, and peak VRAM.
- Avoid concurrent model calls unless measurements demonstrate adequate memory headroom.
- Performance thresholds will be set after baseline measurements, not fabricated in advance.

### Usability
- A judge can launch the app and complete the ready-made scenario using the README.
- The UI clearly separates source evidence, inferred/potential matches, unresolved gaps, proposed actions, approval, and execution results.
- Error messages must explain the issue and the next safe step.

### Maintainability and testability
- Separate ingestion, SAG retrieval, deterministic domain logic, workflow orchestration, UI, operational storage, and audit concerns.
- Use typed Pydantic schemas at tool and persistence boundaries.
- Unit-test deterministic logic and integration-test the full approval/execution path.
- Use Ruff and pytest in the development workflow.

## 5. Data requirements

### Source categories
1. Public recall notices (initial candidate: FDA/openFDA).
2. Published synthetic pharmaceutical supply-chain data (TRACE-X-Bench candidate, subject to schema/license validation).
3. Project-generated synthetic operational records to connect notices to receipts, stock, transfers, locations, and downstream distribution.

### Minimum domain entities
- RecallNotice
- Product
- Manufacturer
- Batch/Lot
- Supplier
- Facility
- Receipt
- InventoryBalance
- StockMovement
- Distribution/SaleEvent
- EvidenceReference
- Investigation
- ImpactAssessment
- ResponsePlan
- Approval
- ContainmentTask
- AuditEvent

### Data integrity
- Each record has a stable identifier and source/provenance metadata.
- Original source values are retained alongside normalized values.
- Quantities include units and cannot be aggregated across incompatible units.
- Relationships must be explicit; fuzzy matching may produce candidates but cannot silently establish confirmed relationships.
- Dataset licenses, versions, download dates, and transformation steps must be documented.

## 6. Human approval and action policy

The approval gate is mandatory. The approver must be shown:
- the recall notice and source;
- exact batch/product match evidence;
- affected facilities and quantities, separated by certainty;
- missing/conflicting evidence;
- proposed action, target, and expected effect;
- plan version and evidence snapshot identifier.

Available decisions: **Approve**, **Reject**, **Request More Evidence**.

A changed plan requires a new approval. The MVP's demonstrable action is limited to creating persistent containment task records in the project's own local SQLite database and audit log. It does not connect to or alter a real pharmacy inventory system.

## 7. Model requirements and selection gate

- Model serving: Ollama, local only, for both instruction and embedding models.
- Retrieval: SAG through the `zleap-sag` Python engine, initially evaluated at version 0.15.0.
- SAG's default embedded storage uses SQLite + LanceDB; no standalone database server is required.
- The SAG engine must be configured to use local Ollama-compatible chat and embedding endpoints. This integration is a release gate, not an assumed completed capability.
- Target hardware: Windows 11, NVIDIA RTX 4060 with 8 GB VRAM and 16 GB system RAM.
- Candidate models include Ministral and Llama families; final selection is open.
- Compare candidates on extraction accuracy, structured-output validity, tool-call correctness, evidence-grounded explanations, replanning, latency, RAM/VRAM, and stability.
- The selected model must pass the same fixed evaluation set. A model name or benchmark score alone is not sufficient.
- Use a single shared local model for the workflow; do not allocate a separate LLM to each logical agent.
- The LLM may interpret unstructured documents, suggest investigation steps, and draft explanations. It may not calculate authoritative quantities or approve/execute actions.

## 8. MVP release acceptance

The MVP is accepted only when:
1. The project runs on the designated laptop from a clean setup using documented commands.
2. A public recall notice and synthetic operational records can be ingested.
3. A batch investigation produces evidence-linked trace results.
4. Missing and conflicting records are correctly surfaced.
5. Quantities reconcile against source records.
6. The response plan is blocked until human approval.
7. A modified plan invalidates prior approval.
8. An approved action creates a persistent, inspectable hold/quarantine task and audit event.
9. Repeated execution does not create duplicate tasks.
10. Tests cover the safety gate, traceability, reconciliation, persistence, failure paths, and replayable demo scenario.
11. The demo works without cloud model APIs and uses no real patient data.

## 9. Open decisions / validation gates

These are intentionally not represented as completed facts:
- Validate TRACE-X-Bench schema, license, downloadability, and mappings to the domain entities.
- Finalize the local model only after the comparative evaluation.
- Verify exact dependency versions together in a clean Windows 11 environment and then lock them.
- Validate SAG (`zleap-sag`) with local Ollama chat and embedding models, including citation fidelity, incremental updates, and resource usage.
- Establish measured performance thresholds from the first integrated prototype.
