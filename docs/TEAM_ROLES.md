# Team Roles and Work Ownership

The project is divided by technical workstreams, not by isolated presentation tasks. Each member owns implementation, tests, integration evidence, and the ability to explain their contribution during judging.

> The role labels below identify the three previously defined study tracks. Confirm the name-to-role mapping with the team before adding personal names to this public repository.

## Member 1 — AI / Data Science (Year 4): Workflow and Agent Orchestration

**Primary ownership**
- LangGraph investigation state and workflow lifecycle.
- Integration of the SAG (`zleap-sag`) retrieval engine into investigation planning and evidence lookup.
- Investigation planning and bounded replanning when evidence is missing or conflicting.
- Integration contract between the orchestrator, SAG retrieval, and deterministic Python tools.
- Local Ollama instruction/embedding model configuration and structured-output handling.
- Model evaluation harness with fixed test cases.

**Deliverables**
- Typed workflow state and graph definition.
- Orchestrator nodes and transition rules.
- Local model adapter with timeout, retry limits, and validation.
- Model comparison report covering extraction, tool calling, JSON validity, replanning, latency, RAM/VRAM.
- Tests for workflow transitions, pause/resume, and model failure behavior.

**Must not own**
- Authoritative quantity calculations or approval enforcement inside prompts. These remain deterministic Python logic and policy code.

## Member 2 — AI / Data Science (Year 3): Document Intelligence and Evidence Analysis

**Primary ownership**
- FDA/public recall ingestion and source metadata.
- PDF/CSV/XLSX parsing and structured extraction.
- SAG source ingestion, event/entity indexing quality, and source-provenance checks.
- Product, manufacturer, recall, and lot/batch identifier normalization.
- Evidence matching, uncertainty classification, retrieval evaluation, and data-quality scenarios.
- Dataset validation and transformation documentation.

**Deliverables**
- Recall ingestion module and parser adapters.
- Pydantic schemas for extracted recall entities and evidence references.
- Evidence reconciliation module or service contract.
- Dataset inventory with source URL, version/date, license, schema, and transformation notes.
- Synthetic test scenarios for exact matches, near matches, missing records, duplicate records, and conflicts.
- Unit tests for parsing, normalization, and reconciliation.

**Must not own**
- Treating fuzzy matches or model-generated fields as confirmed evidence without deterministic validation.

## Member 3 — Software Engineering (Year 4): Application, Storage, Approval, and Integration

**Primary ownership**
- Streamlit user interface and application service layer.
- SQLite operational persistence, schema migrations, transactions, and read-back behavior.
- Keep SAG-managed embedded index storage separate from operational records.
- Human approval gateway and version-bound approval enforcement.
- Controlled local containment action tool and idempotency.
- Append-only JSONL audit log and end-to-end integration.

**Deliverables**
- Application bootstrap and user-facing investigation screens.
- SQLite repository/storage interfaces, schema migrations, and sample JSON scenario loader.
- Approval, rejection, and request-more-evidence flow.
- Controlled executor that creates a local hold/quarantine task only after approval.
- Audit event writer with hash chaining and verification.
- Integration tests for approval, invalidation, execution, duplicate requests, and failures.

**Must not own**
- Hiding evidence uncertainty or treating UI state as proof of authorization. The service layer must revalidate every consequential action.

## Shared responsibilities

All three members must:
- Work through Git branches and reviewed pull requests.
- Agree on Pydantic schemas and tool interfaces before parallel implementation.
- Add tests for every owned module.
- Keep the main branch runnable.
- Never commit secrets, model weights, downloaded bulk datasets, or real personal data.
- Rehearse the same end-to-end scenario on the designated judging laptop.
- Be able to explain the whole system, especially its safety boundary and human approval gate.

## Integration order

1. Agree on domain schemas, IDs, evidence status enum, and JSON file contracts.
2. Member 2 produces representative recall and synthetic operational fixtures and validates SAG ingestion/provenance.
3. Member 3 establishes operational SQLite, audit, approval, and UI skeleton using fixtures.
4. Member 1 integrates the SAG retrieval engine, LangGraph workflow, and local Ollama model adapters.
5. Integrate traceability, reconciliation, impact, verification, approval, and execution.
6. Run end-to-end and adversarial tests on the judging laptop.
7. Freeze the model, dependency versions, and demo scenario only after measured acceptance.

## Definition of done for each workstream

A workstream is not complete because code exists. It is complete when:
- the module has a documented interface;
- positive, negative, and edge-case tests pass;
- errors and uncertainty are explicit;
- the module is integrated on the main branch;
- the owner can demonstrate and explain it.
