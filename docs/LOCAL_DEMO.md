# Local demonstration and acceptance

Use an operator-opened normal PowerShell under the interactive Windows account, not an
administrator terminal or a Codex-restricted command route. Python 3.11 and dependencies
from requirements.txt must already be installed. No security/ACL change is required or
recommended. Do not reuse historical failed forensic stores.

## Start

```powershell
cd $env:USERPROFILE\Desktop\PharmaShield
& .\scripts\start-demo.ps1
```

Open http://127.0.0.1:8501. The one-process Streamlit frontend calls Python application
services directly; there is no separate HTTP backend, JavaScript frontend build or
Playwright project in this repository. The Streamlit AppTest covers basic intake UI;
native/live acceptance and a visible demonstration are separate checks.

## Synthetic scenario

Create case A and paste: `Synthetic Supplier Cedar delivered synthetic batch SYNTH-A-001
to Synthetic Pharmacy A on 2026-12-01.` Persist the original text, then ask for delivery
evidence for SYNTH-A-001. A persisted source is UNVERIFIED, not proof of a recall or drug
safety. Start the real investigation; source-backed citations must refer to this case.
Model findings are POTENTIAL/MISSING/UNRESOLVED and require qualified review. Their
authoritative text is deterministic, never the model's untrusted statement/summary.

Create case B with Maple/SYNTH-B-002/Pharmacy B and investigate separately. Review History
and source references. Automated native live acceptance additionally attempts cross-case
retrieval and reopens storage. Do not claim this sequence passed unless its actual report
says so. Stop on integration failure; do not change models/dimensions/permissions to force
success. The two-case script uses a new directory on every explicitly authorized invocation.

## Configuration

| Variable | Default / purpose |
|---|---|
| OLLAMA_BASE_URL | http://127.0.0.1:11434; loopback only |
| OLLAMA_CHAT_MODEL | qwen3:4b-instruct in demo script |
| OLLAMA_EMBEDDING_MODEL | bge-m3:latest in demo script |
| OLLAMA_TIMEOUT_SECONDS | 300 in demo/acceptance scripts |
| PHARMASHIELD_APP_DATA | data/runtime/app; operational DB and per-case SAG index |
| PHARMASHIELD_DIAGNOSTICS_PATH | data/runtime/diagnostics; PRIVATE errors and SDK operation events |

The application composes the existing storage, deterministic services, retrieval and
LangGraph nodes. General factory/fallback interfaces remain available, but the product
application deliberately uses SAGEvidenceRetriever directly, making unavailability visible.
The app selects vector strategy for case-scoped source-backed chunk lookup. It does not
claim event/entity relational retrieval evaluation from chunk retrieval alone.

Original UTF-8 text, canonical payload and source SHA256 are stored transactionally in
SQLite; case+content-derived IDs deduplicate repeated intake. Upload paths are never used
for filesystem writes. UTF-8 text uploads are capped at 25 MiB. No PDF/XLSX parser UI is
claimed. Separate source locators and case/source IDs are revalidated at trust transitions,
after model latency and before finalization.

## Tests / troubleshooting

Run verify-native.ps1 -Mode suite for complete pytest, Ruff, compile check and environment-
driven SQLite/WAL bootstrap. Mode live is separate and calls actual installed SAG/Ollama.
There are no configured JS type-check/build or Playwright commands; do not report them as
passing. No static Python type checker is configured. Fake-provider tests are isolated
contract/security checks, not live SAG evidence.

If Ollama is offline or either model missing, start/configure the local service and existing
models; no automatic download occurs. If SDK/vector persistence fails, the workflow records
FAILED with last completed stage and a sanitized diagnostic reference. Private diagnostics
retain available exception cause/context chains and durable result; SDK-hidden inner
exceptions cannot be reconstructed or invented. A null outer cleanup_error is not proof of
successful compensation. Do not upload raw diagnostics, model data, DBs or old PML files.

The prototype provides no prescribing, treatment, substitution or clinical safety decisions,
regulatory certification, automated containment or notification dispatch. Deterministic
data-quality/trace results are not clinical certification. Missing evidence never means safe.
