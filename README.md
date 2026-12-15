# PharmaShield AI

**Evidence-Aware Autonomous Pharmaceutical Recall Investigation & Response**

PharmaShield AI is a local-first prototype that investigates pharmaceutical recall notices against structured supply-chain and inventory records. It traces affected batches, reconciles incomplete or conflicting evidence, estimates affected quantities, and prepares containment actions for human approval.

> **Safety boundary:** PharmaShield is a competition/research prototype. It does not provide diagnosis, treatment, dosage, or drug-substitution advice. It does not autonomously decide that a medicine is safe or unsafe, destroy stock, or execute sensitive actions without explicit human approval. The demo must use public and synthetic data only; never use real patient-identifiable information.

## Project status

The repository includes a verified storage, provenance, approval, audit, deterministic impact, and source-backed supply-chain trace foundation. Strict SHA-256-verified CSV adapters ingest explicit relationships and point-in-time inventory balances. Inventory reconciliation selects the latest balance per batch/facility, links it to a supplier-to-facility trace path, and computes confirmed/potential/unknown impact without reusing receipt or transfer quantities as stock-on-hand. Plan schema version 2 independently recomputes live inventory impact and checks containment quantities.

Recall intelligence now imports saved openFDA Drug Enforcement JSON responses, persists product-level records with source provenance, and extracts literal Lot/Batch candidates from code_info. These candidates remain POTENTIAL and require corroborating same-batch evidence; the adapter does not fetch the API live or issue public alerts. FDA's reported status is retained only as a source snapshot, not a live lifecycle indicator.

The local Streamlit application now connects case creation, synthetic UTF-8 text intake,
structured synthetic recall notice intake, SHA-256-verified JSON/CSV/PDF/XLSX ingestion,
source/evidence persistence, the LangGraph investigation workflow, local Ollama analysis,
SAG/LanceDB retrieval (with explicit, non-silent SQLite fallback when enabled),
deterministic recall matching, supply-chain tracing, inventory reconciliation and impact
calculation, schema-v2 containment plan verification, operator-authenticated human review,
synthetic local containment task creation, hash-chained SQLite/JSONL audit trails, and
downloadable final investigation reports. Live acceptance is recorded separately from unit
tests in the final delivery report; this prototype must not be described as production-ready.

The explicitly synthetic recall demo connects saved-format recall reference records, exact
batch matching, inventory-bound plan verification, local human review, and persistent demo
hold tasks in Streamlit. Launchers support both fresh stores and resuming an existing
verified store (`--store-dir` / `-StoreDir`) with a newly rotated local demo credential
(`PHARMASHIELD_DEMO_APPROVAL_SECRET`); matching remains `POTENTIAL` and no real containment
is performed. See [Synthetic recall demonstration](docs/RECALL_DEMO.md) for the full
launch/review flow. Actual human approval acceptance is separate from automated UI test
simulation.

## Core workflow

1. Import a public recall notice and synthetic pharmacy/supply-chain records.
2. Extract product, manufacturer, recall identifier, lot/batch identifiers, dates, and recall details with source provenance.
3. Search receipt, inventory, transfer, and downstream-distribution records for relevant batches.
4. Reconcile confirmed matches, potential matches, conflicts, missing evidence, and unresolved records.
5. Calculate confirmed, potential, and unknown quantities using deterministic Python logic.
6. Generate a proposed containment plan and notification drafts.
7. Validate the plan against evidence, policy, permissions, and data consistency.
8. Present the versioned plan to a human reviewer.
9. Execute only the approved, unchanged plan by creating persistent hold/quarantine task records and append-only audit events.

## Technology baseline

- Python 3.11
- Streamlit user interface
- LangGraph workflow orchestration
- **SAG (SQL-Retrieval Augmented Generation)** through the `zleap-sag` Python engine for event/entity-based evidence indexing and multi-hop retrieval; adoption is gated by a local integration benchmark
- Ollama for local-only LLM and embedding model serving through its OpenAI-compatible local API
- Local demonstration models: `qwen3:4b-instruct` and `bge-m3:latest` (operator-approved;
  comparative quality/hardware benchmarking is not claimed)
- SQLite for PharmaShield operational records and approvals; SAG's default knowledge index uses its own SQLite + LanceDB local storage
- Pydantic for validated schemas
- JSON for versioned synthetic scenario fixtures and JSONL for append-only audit events
- PyMuPDF for PDF ingestion; openpyxl and Python's csv module for tabular files
- pytest and Ruff for testing and code quality

The LLM and embedding models run locally through Ollama. The application must not require paid model APIs or send project data to a cloud LLM. Ollama itself is installed and run separately from Python dependencies. The SAG Python package is installed with pip; its default SQLite/LanceDB backend is embedded and does not require a separately installed database server. Confirm actual Ollama compatibility and resource use in the integration gate before treating SAG as production-ready.

## Hardware target

The primary judging machine is a Windows 11 laptop with NVIDIA RTX 4060 (8 GB VRAM) and 16 GB system RAM. Model quantization, context length, concurrency, and GPU memory use must be measured on this machine. The project should support an offline demonstration after dependencies and model weights have been installed.

## Repository structure

~~~text
PharmaShield/
├── docs/
│   ├── ARCHITECTURE.md
│   ├── REQUIREMENTS.md
│   └── TEAM_ROLES.md
├── src/
│   └── pharmashield/
├── data/
│   ├── raw/
│   ├── processed/
│   └── scenarios/
├── tests/
├── artifacts/
├── .env.example
├── .gitignore
├── README.md
└── requirements.txt
~~~

Directories will be created as implementation work begins. Do not commit downloaded datasets, private records, model weights, secrets, virtual environments, or generated runtime audit data.

## Setup

### 1. Prerequisites

- Windows 11
- Python 3.11
- Git
- Ollama for Windows
- Sufficient free disk space for the selected local model and datasets

### 2. Create and activate a virtual environment

PowerShell:

~~~powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
~~~

### 3. Install and verify Ollama

Install Ollama from its official website, start the local service, then verify:

~~~powershell
ollama --version
ollama list
~~~

The scripts use the already-installed `qwen3:4b-instruct` and `bge-m3:latest` models.
No weights are downloaded automatically. Analysis checks the local service and both model
tags before starting; missing models leave the investigation unavailable.

### 4. Run tests

~~~powershell
pytest
ruff check .
~~~

### 5. Run the application

From an ordinary, non-administrator PowerShell opened by the operator:

```powershell
& .\scripts\start-demo.ps1
```

Open http://127.0.0.1:8501. Create a synthetic case, submit synthetic text or structured recall/trace/inventory/PDF/XLSX files, run the investigation, review deterministic matching and impact, and (when launched with an operator credential via `scripts/start-recall-demo.ps1`) review, approve/reject, and execute synthetic local hold tasks. Findings remain subject to human review. The interface is local-only and never executes real pharmacy stock changes or external notification actions.

The script sets `PYTHONPATH=src` and the approved local model names. It does not load `.env`
automatically, install dependencies, download models or change system policy. Existing
explicit environment values can configure the app data root and local endpoint.

Native acceptance commands (never run live indexing through a restricted agent route):

```powershell
& .\scripts\verify-native.ps1 -Mode suite
& .\scripts\verify-native.ps1 -Mode live
```

Each execution creates a fresh report directory under ignored `outputs/final-delivery/`.
The runner rejects elevated/AppContainer execution before tests or SDK imports. The live
sequence stops on its first failure. It uses new synthetic cases/operations/storage and
checks real retrieval, case isolation and reopen. Reports include exact exit codes and
durations; unit/fake-provider results are never counted as live model acceptance.

See [local demo and configuration](docs/LOCAL_DEMO.md) and
[workflow implementation](docs/AI_WORKFLOW.md).

## Data sources and data policy

- **FDA/openFDA drug recall information:** public recall notices and associated product/lot details, subject to source-field limitations and the official API documentation.
- **TRACE-X-Bench:** candidate synthetic pharmaceutical supply-chain data. Its schema, license, provenance, and ability to map to the project entities must be verified before adoption.
- **PharmaShield scenario data:** project-generated synthetic receipts, stock balances, transfers, distribution/sales events, missing records, and conflicting records used to connect recall notices to a reproducible pharmacy network.

The source data and synthetic operational records must be clearly distinguished in the UI and exported reports. A public recall notice is not proof that a particular local pharmacy holds the affected batch. Missing links must remain explicitly unknown; the system must never invent a traceability path.

## Human approval and audit guarantees

- No hold, quarantine, notification dispatch, or other consequential action is executed before an authorized human approval.
- Approval is bound to a specific plan version and evidence snapshot.
- Any material change to evidence, quantities, destinations, or proposed actions invalidates the previous approval.
- Rejected, pending, failed, and completed actions are recorded distinctly.
- Execution is idempotent: repeating the same approved request must not create duplicate actions.
- Audit events are append-only JSONL records with timestamps, actor/action metadata, evidence references, and integrity hashes.

## Documentation

- [Requirements](docs/REQUIREMENTS.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Implementation blueprint](docs/IMPLEMENTATION_BLUEPRINT.md)
- [Data model and SQLite contract](docs/DATA_MODEL.md)
- [Agent and tool contracts](docs/AGENT_CONTRACTS.md)
- [SAG integration contract](docs/SAG_INTEGRATION.md)
- [Security, approval, and audit invariants](docs/SECURITY_AND_APPROVAL.md)
- [Test and demo plan](docs/TEST_AND_DEMO_PLAN.md)
- [Team first coding session](docs/TEAM_START_HERE.md)
- [Team roles](docs/TEAM_ROLES.md)

## License

No license has been selected yet. Until a license is added, all rights are reserved by default.

Recall-to-supply-chain matching now correlates every literal FDA lot candidate with same-case
relationship and inventory evidence using case-sensitive exact `batch_id` equality. Exact
hits expose matched trace rows, conflicts, unresolved rows, and inventory balances with their
source references; no-hit findings explicitly do not prove absence. Every finding stays
POTENTIAL because an exact lot string alone does not establish local product identity. The
matching service is read-only and runs against one SQLite read snapshot.
