# PharmaShield AI

**Evidence-Aware Autonomous Pharmaceutical Recall Investigation & Response**

PharmaShield AI is a local-first prototype that investigates pharmaceutical recall notices against structured supply-chain and inventory records. It traces affected batches, reconciles incomplete or conflicting evidence, estimates affected quantities, and prepares containment actions for human approval.

> **Safety boundary:** PharmaShield is a competition/research prototype. It does not provide diagnosis, treatment, dosage, or drug-substitution advice. It does not autonomously decide that a medicine is safe or unsafe, destroy stock, or execute sensitive actions without explicit human approval. The demo must use public and synthetic data only; never use real patient-identifiable information.

## Project status

The repository includes a verified storage, provenance, approval, audit, deterministic impact, and source-backed supply-chain trace foundation. Strict SHA-256-verified CSV adapters ingest explicit relationships and point-in-time inventory balances. Inventory reconciliation selects the latest balance per batch/facility, links it to a supplier-to-facility trace path, and computes confirmed/potential/unknown impact without reusing receipt or transfer quantities as stock-on-hand. Plan schema version 2 independently recomputes live inventory impact and checks containment quantities.

Recall intelligence now imports saved openFDA Drug Enforcement JSON responses, persists product-level records with source provenance, and extracts literal Lot/Batch candidates from code_info. These candidates remain POTENTIAL and require corroborating same-batch evidence; the adapter does not fetch the API live or issue public alerts. FDA's reported status is retained only as a source snapshot, not a live lifecycle indicator.

This is **not yet an end-to-end runnable application**. General PDF/XLSX parsing, direct/live openFDA fetching, curated scenario fixtures, LangGraph workflow wiring, SAG/Ollama integration, Streamlit UI, full Windows-laptop verification, and the complete end-to-end user workflow remain incomplete or gated. Plan schema version 1 is legacy compatibility only and does not provide inventory-impact verification; new containment plans must use schema version 2. Do not expose the executor as an application feature until the remaining security review is closed.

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
- Local instruction and embedding models selected through comparative project-specific evaluation (no final model pair is selected yet)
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

The final model and exact pull command will be documented after the model evaluation gate is completed. The application must check model availability at startup and display a clear actionable error if the model is missing.

### 4. Configure environment and initialize local storage

Copy `.env.example` to `.env` (or export PowerShell environment variables) for operational SQLite storage and audit paths:

~~~powershell
$env:PYTHONPATH = "src"
$env:PHARMASHIELD_ENV = "development"
$env:PHARMASHIELD_DB_PATH = "data/runtime/pharmashield.db"
$env:PHARMASHIELD_AUDIT_PATH = "data/runtime/audit/events.jsonl"
python -m pharmashield.storage
~~~

`python -m pharmashield.storage` initializes SQLite migrations (`[1, 2, 3]`), verifies WAL/foreign keys, and synchronizes the JSONL audit projection. Local Ollama and `zleap-sag` are optional for running the deterministic review UI; when unavailable, the console clearly displays degraded/offline fallback status.

### 5. Run the Streamlit review application (Local-Only)

> **Local-Only Security Notice:** This Streamlit review console displays recall evidence, response plans, approvals, and audit records without user authentication. It is strictly **Local-Only** (`127.0.0.1:8501`, enforced in `.streamlit/config.toml` and CLI flags). Do **not** bind it to `0.0.0.0` or expose it on a shared network or public server without an audited authentication and access-control boundary.

Ensure storage has been explicitly initialized first (`python -m pharmashield.storage` in Step 4). The UI opens operational SQLite in strict **read-only** mode (`mode=ro`, `PRAGMA query_only=ON`) and never runs migrations or mutates `events.jsonl` during page loads or reruns.

Launch the read-only investigation and evidence console from the repository root:

~~~powershell
$env:PYTHONPATH = "src"
streamlit run src/pharmashield/app/streamlit_app.py --server.address 127.0.0.1 --server.port 8501
~~~

Verify on Windows that Streamlit is listening exclusively on `127.0.0.1:8501`:

~~~powershell
Get-NetTCPConnection -LocalPort 8501 -State Listen |
    Format-Table LocalAddress, LocalPort, State, OwningProcess
~~~

The Streamlit console renders six sections backed strictly by `AppSettings.from_env()`, read-only `StorageContext`, and PharmaShield's deterministic services:
- **Overview & Cases:** runtime/DB/audit integrity diagnostics (non-mutating SQLite + JSONL verification) and persisted recall cases.
- **Recall Intelligence:** openFDA snapshot warnings, product-level recall metadata, and `POTENTIAL` literal `code_info` lot candidates.
- **Evidence & Traceability:** source documents, raw/normalized evidence summary, separated `CONFIRMED` vs `POTENTIAL` trace edges, conflicts, unresolved/missing edges, and read-only path queries.
- **Inventory & Impact:** verbatim reconciled point-in-time balances and `calculate_impact` totals (`None` unknown quantities kept distinct from `"0"`).
- **Recall Matching:** exact case-sensitive `batch_id` matches with every finding kept `POTENTIAL` and no-hit results flagged as incomplete-snapshot gaps rather than proof of absence.
- **Review & Audit:** investigations, tool invocations, plan schema/hash verification attestations, approval history, containment tasks, and hash-chained audit events.

> **Read-Only Security Boundary:** Human approval decisions and containment task execution remain intentionally disabled in this UI (`Submit Approval`, `Reject`, and `Execute Containment Task` buttons are disabled). Authorized approvals and task creation must occur through `ApprovalGateway` and verified backend transactions.

### 6. Run tests and static checks

~~~powershell
$env:PYTHONPATH = "src"
python -m pytest -v
python -m ruff check .
~~~

### 7. Troubleshooting

- **`ModuleNotFoundError: No module named 'pharmashield'`:** Ensure `$env:PYTHONPATH = "src"` (or run inside the repository `.venv` with `pytest`, which configures `pythonpath = ["src"]` via `pyproject.toml`).
- **Missing Ollama or SAG (`zleap-sag`):** The deterministic inspection UI starts and inspects SQLite/service data normally while showing `DEGRADED_FALLBACK_ACTIVE` / `UNAVAILABLE_NOT_CONFIGURED` notices.
- **Empty database screen:** Run `python -m pharmashield.storage` or ingest a recall/supply-chain fixture; an empty database initializes safely without tracebacks.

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
