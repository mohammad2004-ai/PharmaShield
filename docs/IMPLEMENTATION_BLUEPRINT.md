# PharmaShield AI — Implementation Blueprint

**Target:** Windows 11, RTX 4060 8 GB VRAM, 16 GB RAM. **Runtime:** local-first; Ollama only; no cloud LLM/embedding APIs. This is a build specification, not evidence that code is implemented.

## 1. Delivery strategy
Build an end-to-end vertical slice first and integrate each component as it is built. Do not create a separate technology-evaluation phase. SAG is behind an application-owned retrieval interface so its failure cannot block the demo.

First working slice: load synthetic recall scenario → parse and normalize evidence → retrieve source-linked candidates via SAG/fallback → deterministic batch trace → deterministic impact calculation → response plan → human approval → hash revalidation → persistent local containment task → audit event → Streamlit display.

## 2. Frozen decisions
| Area | Decision |
|---|---|
| Language/UI/workflow | Python 3.11 / Streamlit / LangGraph |
| Retrieval | SAG via `zleap-sag`, encapsulated behind EvidenceRetriever |
| Fallback | Deterministic SQLite lookup behind same interface |
| Models | Local Ollama instruction + embedding models, names configured |
| Operational DB | Built-in Python `sqlite3` |
| SAG index | SAG-managed embedded SQLite + LanceDB; never edit its files |
| Schemas/parsing | Pydantic v2; PyMuPDF, openpyxl, stdlib csv |
| Audit/testing | JSONL SHA-256 chain; pytest; Ruff |

No separate database server is required. Ollama and model weights are installed separately from pip packages.

## 3. System boundaries
- SAG returns candidate evidence, not proof of batch relationships.
- Deterministic Python owns exact matching, graph traversal, arithmetic, certainty, policy, permission, approval, and execution.
- LLM may extract candidate fields, explain evidence, suggest bounded lookups, and draft notifications.
- Fuzzy matches remain POTENTIAL until deterministic corroboration.
- No patient data, live pharmacy integration, external message dispatch, stock release/destruction, or clinical decisions.
- Only consequential demo action: local hold/quarantine task after human approval.

## 4. Repository target
```text
src/pharmashield/
  app/ agents/ domain/ ingestion/ retrieval/ services/
  storage/ audit/ tools/ config.py exceptions.py
tests/{unit,integration,acceptance}/
data/{scenarios,runtime}/
docs/ artifacts/
```

## 5. Build sequence and exit criteria
A. **Foundation:** package, settings, Pydantic models/enums, SQLite migrations/repositories, stable IDs, UTC timestamps, synthetic scenario. Exit: app imports, DB initializes, fixture loads, invalid records rejected.
B. **Ingestion/retrieval:** FDA/local import, PDF/CSV/XLSX parsing with provenance, normalization preserving originals, SAG adapter, SQLite fallback. Exit: source-linked candidates returned; retrieval never confirms a match.
C. **Deterministic investigation:** explicit-edge traversal, point-in-time inventory balance ingestion, latest-snapshot reconciliation per batch/facility, duplicate/conflict detection, trace-linked impact, and independent plan-verifier recomputation. Receipt/transfer quantities are never treated as on-hand stock. Exit: golden scenario matches expected outputs and no containment action passes unless its quantity and evidence references match the independently recomputed confirmed balance.
D. **Workflow:** bounded LangGraph stages, one local instruction model, deterministic tools, persistent snapshots/checkpoint. Exit: versioned plan and durable pause at approval.
E. **Approval/execution/audit:** immutable hashes, stale approval rejection, SQLite transaction, idempotency, JSONL verification. Exit: reject/request-evidence creates no task; approve creates one; replay creates no duplicate.
F. **UI/demo:** dashboard, evidence, trace, impact, plan, approval, audit, reset, startup diagnostics. Exit: judge can run scenario from README offline after setup.

## 6. Team ownership
- Member 1 (AI Year 4): LangGraph state/graph, local model adapter, SAG orchestration, bounded replanning.
- Member 2 (AI Year 3): recall ingestion, parsers, provenance, normalization, SAG indexing, scenarios.
- Member 3 (SE Year 4): Streamlit, SQLite, migrations, approval, executor, idempotency, audit.
- Shared: agree schemas first, PRs with tests, all members rehearse whole demo. Confirm name-to-role mapping; do not infer it.

## 7. Integration rules
1. Agree interfaces before parallel work.
2. UI/agents never access DB directly; use services/repositories.
3. Only retrieval adapter imports SAG.
4. No LLM-generated SQL or unrestricted filesystem/shell tools.
5. Executor unavailable before approval.
6. Every material finding carries evidence IDs.
7. Single-writer audit service.
8. Small PRs; main stays runnable.

## 8. Definition of done
Code exists, tests pass, failure behavior is explicit, integration works, and owner can demonstrate it. Documentation alone is not implementation.
