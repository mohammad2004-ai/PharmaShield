# PharmaShield AI Workflow and Retrieval

## Scope

This module coordinates a read-only recall investigation over evidence already persisted in the operational SQLite store. It does not ingest source files, modify inventory, approve plans, execute containment, dispatch messages, or make patient-level decisions.

## Main components

- `agents/state.py`: typed LangGraph state and constrained model-analysis schemas.
- `agents/workflow.py`: investigation graph and orchestration of existing deterministic services.
- `agents/ollama_adapter.py`: local-loopback-only Ollama chat and embedding client.
- `agents/replanning.py`: query-only bounded replanning policy (maximum two rounds).
- `retrieval/contracts.py`: evidence/retrieval Pydantic contracts and adapter protocol.
- `retrieval/sag_adapter.py`: local SAG SDK adapter with per-case data directories, per-input operation isolation, and source rebinding.
- `retrieval/sqlite_adapter.py`: read-only lexical fallback over persisted repositories.
- `retrieval/fallback.py`: SAG-first retrieval with SQLite fallback.
- `retrieval/factory.py`: default composition helper.

## Runtime construction

Use the existing storage initialization path; do not create a second database or access SQL from the agent layer.

```python
import asyncio

from pharmashield.agents.ollama_adapter import OllamaAdapter, OllamaSettings
from pharmashield.agents.workflow import InvestigationWorkflow
from pharmashield.config import AppSettings
from pharmashield.retrieval.factory import build_evidence_retriever
from pharmashield.storage.repositories import initialize_database

settings = AppSettings.from_env()
storage = initialize_database(settings.storage)

ollama_settings = OllamaSettings.from_env()
retriever = build_evidence_retriever(
    storage,
    ollama_settings=ollama_settings,
)

workflow = InvestigationWorkflow(
    storage=storage,
    retriever=retriever,
    ollama=OllamaAdapter(ollama_settings),
    max_replanning_rounds=2,
)

result = asyncio.run(
    workflow.run(
        case_id="EXISTING_CASE_ID",
        objective="Investigate the source-backed recall evidence for the selected case",
    )
)
print(result.model_dump(mode="json"))
```

For a deterministic fallback-only test or runtime, construct `SQLiteEvidenceRetriever(storage)` directly and pass it to `InvestigationWorkflow` with `ollama=None`. The graph can still run; the resulting snapshot indicates that model analysis was skipped and requires review.

## Environment

The existing `.env.example` is the configuration reference.

- `OLLAMA_BASE_URL` must resolve to loopback (`localhost`, `127.0.0.1`, or `::1`). Remote/cloud endpoints are rejected.
- `OLLAMA_CHAT_MODEL` and `OLLAMA_EMBEDDING_MODEL` must name models already installed in local Ollama.
- `SAG_INDEX_PATH` is the root for local SAG files. The adapter derives a separate SHA-256-named subdirectory per case.
- `SAG_LANGUAGE` and `SAG_RETRIEVAL_STRATEGY` are optional and validated by `SAGSettings`.
- If SAG or the configured local models are unavailable, `FallbackEvidenceRetriever` uses the read-only SQLite lexical backend.

No cloud provider fallback exists. The workflow does not need Ollama to perform deterministic reads.

## Evidence and authority boundaries

1. Only records already present in the requested case's repositories are eligible for indexing.
2. A record without a persisted source document or non-empty source locator is skipped and reported as an evidence gap.
3. Retrieval requests are mandatory case-scoped. Returned evidence is checked again against the case snapshot.
4. SAG hits must be rebound to a persisted evidence record and source document. Unbound hits are discarded.
5. The model only returns `POTENTIAL`, `MISSING`, or `UNRESOLVED` findings and must cite evidence IDs from the supplied candidate set.
6. Trace, inventory reconciliation, recall matching, and impact calculations remain in their existing deterministic services.
7. Recall-candidate hits remain `POTENTIAL`; matching a lot string alone does not prove recalled product identity.
8. Replanning can only suggest a small number of retrieval queries and is capped at two rounds.
9. There are no approval, execution, inventory write, dispatch, alert, or patient-decision nodes in this graph.

## Current limitations

- The workflow writes the final typed snapshot through the existing investigations repository and supports `InvestigationWorkflow.revalidate_snapshot(storage, snapshot)` to re-verify all retrieved evidence and finding bindings against SQLite upon reload. It does not currently configure a LangGraph checkpointer to resume a mid-node crash.
- Every `ParsedEvidenceDocument` and `RetrievedEvidence` carries both `source_sha256` (source document hash) and `content_sha256` (canonical extracted evidence content digest), verified across indexing, retrieval, state rehydration, and UI rendering.
- CI installs `requirements.txt` (including `zleap-sag==0.15.0`, `PyMuPDF`, and `openpyxl`) and verifies the offline test suite, Ruff lint, compilation, and SQLite bootstrap without live Ollama endpoints. Live Ollama chat inference and SAG indexing/retrieval require local Ollama with both a chat model and an embedding model installed.
- `OllamaAdapter` uses `trust_env=False` for loopback endpoints (`127.0.0.1`, `localhost`, `::1`) so system HTTP proxies cannot intercept local model calls.
- In `PharmaShieldApplication.investigate(..., allow_sqlite_fallback=...)`, strict mode requires SAG (`SAGEvidenceRetriever`), while explicit fallback mode records any `SAGUnavailableError` separately and uses `SQLiteEvidenceRetriever` without hiding the SAG failure. Integrity/provenance errors never trigger fallback.

## Tests

Run:

```powershell
python -m pytest -v
python -m ruff check .
```

The unit/integration suite uses mocked Ollama HTTP responses and file-backed temporary SQLite databases. The SAG SDK smoke test uses the real pinned package and embedded storage, but does not require a running local model.

## Release-candidate safety additions

CandidateFinding.authoritative_statement renders fixed status-specific conclusions.
Model statement/summary prose remains non-authoritative and is not presented as verified
fact in the UI. All model findings remain review candidates; only deterministic services
may classify source-backed relationships, under their existing rules.

Evidence is revalidated again after model latency and before finalization. Completed node
history is retained even on failure. Private diagnostics retain available exception chains,
SDK operation/source/data-source/case IDs, stage events and the exact durable result. Hidden
SDK inner exceptions are not invented. The product does not expose containment execution.
