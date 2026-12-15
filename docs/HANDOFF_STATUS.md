# PharmaShield AI — Handoff status (work-in-progress)

Synthetic, experimental supply-chain recall-support prototype. Not a medical device;
all consequential decisions require explicit human review.

## Done and verified
- Launchers resolve conda-style `.venv\python.exe`; `.cmd` wrappers for restricted ExecutionPolicy.
- Demo credential fix: token printed on its own line, non-secret launcher session ID shown in
  terminal and UI, whitespace stripping, optional TTL, actionable errors (no secret logging).
- Synthetic recall reference dataset (`data/scenarios/synthetic_recall_reference/`) and
  deterministic multi-rule matcher (`domain/recall_reference.py`,
  `services/recall_reference_service.py`) with lifecycle states.
- Provenance digests recomputed on reconstruction; no silent overwrite of approvals;
  atomic recall JSON ingestion; hardened filename handling.
- Streamlit UI additions: reference dataset loader, lifecycle badge, review confirmation.
- Fixes found by live runs:
  - `zleap-sag` loopback calls were captured by an HTTP proxy -> loopback hosts merged into `NO_PROXY`.
  - Model JSON schema allowed empty `evidence_ids` -> `minItems: 1` plus prompt rule.
  - Ollama default 4096 context overflowed -> `num_ctx` (default 16384, `OLLAMA_NUM_CTX`).
- Live acceptance `-Mode live` (real SAG + LanceDB + Ollama, two synthetic cases, isolation,
  reopen): PASS (run `live-8ff05f23-...`, under gitignored `outputs/`).

## NOT done / open
1. `verify-native.ps1 -Mode live-recall` still FAILS (run `live-recall-9ae2e77a-...`):
   "Local model cited an evidence ID outside the supplied candidate set."
   `_analyze_evidence` sends only the first 10 evidence rows (content cut to 1800 chars), but a
   multi-file case has more. Fail-closed behavior is correct; do NOT weaken it. Fix by making the
   candidate set the exact set shown to the model (or prompting by chunking), plus a regression test.
   SAG logs also show "embedding input too long, truncated" and zero-event chunks for structured JSON/CSV.
2. Real-browser UI verification (Gate G12) not performed.
3. `verify-native.ps1 -Mode suite` not run as a native report.
4. README is outdated; operator/testing/security/release/acceptance docs are not written.
5. Gates G12, G15, G16, G17 not satisfied. No claim of production readiness.

## Notes
- Git uses SHA-256 object format; use `git -c http.sslBackend=openssl` for network commands.
- Never push to `main`; never force-push. Do not delete `outputs/final-delivery/*` (evidence).
