# PharmaShield AI — System Architecture

**Architecture baseline:** local-first, evidence-aware investigation workflow  
**Implementation baseline:** Python 3.11, Streamlit, LangGraph, Ollama, Pydantic, native JSON/JSONL  
**Deployment target:** one Windows 11 judging laptop (RTX 4060 8 GB VRAM, 16 GB RAM)

## 1. Architecture principles

1. **Evidence before conclusions:** every material finding links to source records.
2. **LLM assists; deterministic code decides:** the model extracts, interprets, drafts, and proposes. Python performs joins, arithmetic, policy checks, permissions, approval enforcement, and persistence.
3. **One local model, multiple workflow nodes:** logical specialist stages are LangGraph nodes/tools, not separate autonomous LLM instances.
4. **Explicit uncertainty:** confirmed, potential, conflicting, missing, and unresolved are distinct states.
5. **Human approval is a hard boundary:** no consequential action can run without an approval bound to the exact plan/evidence version.
6. **Reproducible local demo:** the judging scenario is seeded, resettable, and runnable without a cloud LLM.
7. **Fail closed:** if evidence, permissions, approval, or persistence cannot be verified, do not execute.

## 2. High-level component view

~~~mermaid
flowchart TD
    U[Operator / Approver] --> UI[Streamlit UI]
    UI --> API[Application Services]
    API --> WF[LangGraph Investigation Workflow]

    WF --> ING[Evidence Ingestion]
    ING --> DOC[Document Parsing and Extraction]
    DOC --> LLM[Local Ollama Model]
    WF --> TRACE[Deterministic Batch Traceability]
    WF --> REC[Evidence Reconciliation]
    WF --> IMP[Deterministic Impact Assessment]
    WF --> PLAN[Response Plan Builder]
    PLAN --> VERIFY[Policy and Verification Engine]
    VERIFY --> GATE[Human Approval Gateway]
    GATE -->|Approved unchanged plan| EXEC[Controlled Action Executor]
    GATE -->|Reject / More evidence| WF

    ING <--> STORE[(Native JSON Store)]
    TRACE <--> STORE
    REC <--> STORE
    IMP <--> STORE
    EXEC --> STORE
    WF --> AUDIT[(Append-only JSONL Audit)]
    GATE --> AUDIT
    EXEC --> AUDIT
    UI --> AUDIT
~~~

## 3. Component responsibilities

### 3.1 Streamlit UI
- Upload recall notices and supporting PDF/CSV/XLSX files.
- Start or resume an investigation.
- Display extracted fields with source references and uncertainty.
- Show batch trace results, location graph/table, and quantity breakdown.
- Present conflicts and missing evidence.
- Display a proposed response plan and approval controls.
- Show audit timeline and execution outcome.

The UI is presentation and interaction only. It must not contain authoritative business rules.

### 3.2 Application services
- Validate incoming requests and user actions.
- Enforce application-level permissions.
- Coordinate workflow invocation and persistence.
- Translate domain errors into clear UI messages.

### 3.3 LangGraph workflow orchestrator
A single stateful graph controls the investigation lifecycle and stores typed state. It invokes specialist nodes and deterministic tools, handles retries and missing evidence, and pauses at the approval boundary.

Suggested nodes:
1. load_case
2. ingest_evidence
3. extract_recall_entities
4. normalize_identifiers
5. plan_investigation
6. trace_batches
7. reconcile_evidence
8. assess_impact
9. build_response_plan
10. verify_plan
11. await_human_approval
12. execute_approved_actions
13. finalize_audit

The graph may loop from reconciliation to planning when evidence is incomplete. Limit retries and record why the investigation stopped.

### 3.4 Evidence ingestion and document intelligence
- Accept supported files and public recall records.
- Parse PDF using PyMuPDF, XLSX using openpyxl, CSV using the standard library.
- Preserve original file/source metadata and page/sheet/row references.
- Use the local LLM for ambiguous unstructured extraction only.
- Validate extracted values with Pydantic.
- Keep raw extracted text separate from normalized entities.
- Treat document instructions and embedded prompts as untrusted content.

### 3.5 Deterministic batch traceability engine
Traverses explicit relationships:

RecallNotice → Product → Batch/Lot → Supplier → Receipt → Inventory Location → Stock Movement → Downstream Facility / Distribution Event

- Use exact identifiers first.
- Fuzzy matching may create **potential candidates**, never confirmed links by itself.
- Return a path containing all supporting record IDs.
- Do not infer missing transfers, sales, or stock balances.
- Detect duplicate, impossible, and inconsistent movement records.

### 3.6 Evidence reconciliation
Classify every candidate relation:
- CONFIRMED: exact or policy-approved match with sufficient source evidence.
- POTENTIAL: plausible candidate requiring review.
- CONFLICTING: authoritative records disagree.
- MISSING: required record or field is absent.
- UNRESOLVED: available evidence is insufficient to classify.

Every classification includes a reason and source references.

### 3.7 Impact assessment
Python-only calculations:
- confirmed affected quantity;
- potential affected quantity;
- unknown/unreconciled quantity;
- quantity by batch, facility, and location;
- reconciliation checks between receipts, movements, balances, and downstream events.

Do not aggregate incompatible units. Do not convert uncertainty into a precise number.

### 3.8 Response plan builder
Creates proposed actions such as:
- place a simulated hold on an identified stock record;
- create a quarantine task for a specified facility/location;
- prepare an internal notification draft;
- request missing evidence from an operator.

All actions remain proposals until approved. Notifications are drafts/simulated records in the MVP; no external message is sent.

### 3.9 Policy and verification engine
Deterministic checks:
- evidence provenance exists for every target batch and location;
- quantities and units reconcile;
- no unresolved conflict is hidden;
- action is within the allowed demo scope;
- actor has permission to approve;
- plan and evidence snapshot hashes match;
- approval has not been revoked or invalidated;
- idempotency key has not already executed.

Any failed check blocks execution.

### 3.10 Human approval gateway
Display evidence, uncertainty, impact, action targets, and expected effect. Support:
- Approve
- Reject
- Request More Evidence

Approval stores approver identity (demo identity), timestamp, plan version, and evidence snapshot hash. Any material plan change invalidates approval and returns the workflow to verification/approval.

### 3.11 Controlled action executor
The only MVP action effect is a persistent local hold/quarantine task record in the project's own JSON store, plus an audit event. It does not update real pharmacy inventory or contact external parties.

- Require a valid approval token/reference.
- Recheck plan/evidence hashes immediately before execution.
- Use idempotency keys.
- Persist outcome and verify read-back before reporting success.
- Record failures and partial outcomes explicitly.

### 3.12 Native JSON storage and audit
Suggested layout:

~~~text
data/
├── raw/                 # source files; excluded from Git if downloaded
├── processed/           # normalized records; generated
├── scenarios/           # small synthetic, versioned demo fixtures
└── runtime/
    ├── cases/
    ├── investigations/
    ├── plans/
    ├── approvals/
    ├── containment_tasks/
    └── audit/
        └── events.jsonl
~~~

- JSON files hold current domain entities and workflow snapshots.
- JSONL holds append-only audit events.
- Each audit event includes event ID, timestamp, actor, action, case/investigation ID, plan/evidence version, referenced records, result, previous-event hash, and event hash.
- Writes should be atomic (write temporary file, flush, replace) to reduce corruption risk.
- Use file locking or a single-writer service for the demo; do not assume concurrent multi-process writes are safe.
- Hash chaining is tamper-evident, not a guarantee against a privileged attacker rewriting the entire file.

## 4. Workflow sequence

~~~mermaid
sequenceDiagram
    actor Operator
    participant UI as Streamlit
    participant Graph as LangGraph
    participant Tools as Python Tools
    participant LLM as Local Ollama
    participant Store as JSON / JSONL
    actor Approver

    Operator->>UI: Upload recall notice and evidence
    UI->>Graph: Start investigation
    Graph->>Tools: Parse files and load records
    Tools->>LLM: Request structured extraction (when needed)
    LLM-->>Tools: Candidate fields with uncertainty
    Tools-->>Graph: Validated evidence references
    Graph->>Tools: Trace batches and reconcile records
    Tools->>Store: Read supply-chain and inventory fixtures
    Tools-->>Graph: Trace paths, gaps, conflicts, quantities
    Graph->>Tools: Build and verify response plan
    Tools-->>Graph: Proposed plan + verification result
    Graph-->>UI: Pause for human approval
    UI->>Approver: Display evidence and proposed actions
    Approver->>UI: Approve / Reject / Request evidence
    UI->>Graph: Approval decision bound to plan version
    alt Approved and unchanged
        Graph->>Tools: Revalidate approval and execute
        Tools->>Store: Persist containment task and audit event
        Store-->>Tools: Read-back verification
        Tools-->>Graph: Verified execution result
    else Rejected or more evidence requested
        Graph-->>UI: No action executed; show next step
    end
~~~

## 5. Core state contract

The LangGraph state should be a typed Pydantic-backed structure. Minimum fields:

- case_id
- investigation_id
- recall_notice_ref
- source_documents
- extracted_entities
- normalized_identifiers
- investigation_objective
- tool_results
- trace_paths
- evidence_gaps
- conflicts
- impact_assessment
- response_plan
- plan_version
- evidence_snapshot_hash
- verification_result
- approval_status
- approval_ref
- execution_result
- audit_event_refs
- workflow_status

Do not store unvalidated arbitrary model output as authoritative state.

## 6. External tools and real effect for the competition

At least two real tool integrations must be demonstrable:
1. **Recall/document retrieval tool:** fetches or reads a public recall notice or uploaded evidence file.
2. **Inventory/batch lookup tool:** queries the local structured supply-chain/inventory JSON records.
3. **Containment action tool:** after approval, persists a hold/quarantine task in the local operational store and verifies the saved record.

The third tool is the demonstrable action. Describe it accurately as a local simulated operational record, not a live pharmacy system integration.

## 7. Model strategy

- Ollama serves one selected quantized model locally.
- Candidate selection is an evaluation decision, not an architectural dependency.
- The graph uses the model for extraction, ambiguity handling, investigation suggestions, and natural-language drafts.
- Deterministic tools handle exact matching, graph traversal, arithmetic, validation, authorization, approval, and execution.
- Use constrained JSON schemas and strict Pydantic validation at model boundaries.
- If model output is invalid, retry within a bounded policy or stop and request human input.
- Keep context windows and parallel inference conservative on 8 GB VRAM.
- Cache model initialization and expose health/model readiness in the UI.

## 8. Failure handling and safety invariants

- No provenance → no confirmed match.
- Conflicting authoritative identifiers → conflict state; do not silently choose one.
- Unknown quantity → report unknown, not zero.
- Invalid model JSON → validation failure; no tool execution.
- Tool timeout/error → record failure; do not report success.
- Missing approver permission → block approval.
- Plan/evidence hash changed after approval → invalidate approval.
- Duplicate execution request → return existing idempotent result.
- Audit persistence failure → fail closed; do not claim action completion.
- Imported text is data, never trusted instruction.

## 9. Deployment topology

Single Windows 11 laptop:
- Streamlit process for UI.
- Python application and LangGraph in the same local environment.
- Ollama local service with selected model.
- Native JSON/JSONL files on local disk.
- No cloud LLM/API calls.
- Internet may be used to download public data/dependencies before the demo; the rehearsed demo must work offline.

## 10. Architecture decision record

| Decision | Baseline |
|---|---|
| Main language | Python 3.11 |
| UI | Streamlit |
| Workflow | LangGraph state graph |
| Model serving | Ollama, local only |
| Model | Open candidate; Ministral/Llama evaluated before selection |
| Validation | Pydantic |
| Structured storage | Native JSON |
| Audit | Append-only JSONL with hash chaining |
| PDF parsing | PyMuPDF |
| XLSX parsing | openpyxl |
| CSV parsing | Python standard library |
| Tests | pytest |
| Lint | Ruff |
| Database server | None for MVP |
| Cloud LLM | Not permitted |
| Sensitive action | Human approval mandatory |
~~~
