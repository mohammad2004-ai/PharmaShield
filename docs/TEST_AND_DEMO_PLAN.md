# PharmaShield AI — Test and Demonstration Plan

## Test layers

### Unit
Identifier normalization; evidence classification; explicit-edge traversal; duplicate/impossible movement detection; quantity/unit arithmetic; canonical hashing; approval invalidation; idempotency; audit chain verification.

### Integration
SHA-256-verified saved openFDA drug/enforcement JSON ingestion; source-cited potential lot extraction; atomic/idempotent recall evidence persistence and SQLite read-back; PDF/CSV/XLSX parsing with provenance; SHA-verified relationship and inventory-balance CSV ingestion; latest-snapshot reconciliation; confirmed/potential/unknown impact; plan-verifier live recomputation; SQLite migrations/repositories; SAG retrieval and SQLite fallback; LangGraph pause/resume; approval-to-executor transaction; audit read-back.

### Acceptance
Golden recall scenario; missing receipt; conflicting batch ID; fuzzy-only potential match; unknown quantity; reject; request-more-evidence; approved plan creates one local task; changed evidence invalidates approval; repeated execution does not duplicate; SAG outage activates labelled fallback.

## Golden synthetic scenario
Create one public-style recall fixture clearly labelled synthetic if generated; two products (recalled and near-match batch); one supplier, central warehouse, two pharmacies; receipt, balance, transfer records; one confirmed path, one fuzzy-only potential path, one missing transfer, one contradictory quantity.

Expected behavior: confirmed only with explicit source-backed edges; near-match POTENTIAL; missing transfer not inferred; conflicting quantities surfaced; confirmed/potential/unknown totals separated; plan contains only traceable targets; no task before approval; approval creates exactly one task; changes invalidate approval; replay creates no duplicate. Write numeric expected values in fixture metadata and assert them; do not invent quantities before fixture records are authored.

## Demo sequence (6–8 min)
1. Show local Ollama/models, DB, SAG/fallback status.
2. Load prepared scenario.
3. Show source and extracted identifiers with provenance.
4. Trace recalled batch.
5. Show confirmed/potential/missing/conflicting evidence.
6. Show quantity breakdown and records.
7. Show proposed containment and notification draft.
8. Attempt pre-approval execution and show block.
9. Approve as demo approver.
10. Execute and show local task plus audit chain.
11. Replay and show idempotency.

Never claim a real pharmacy inventory changed or a real notification was sent.

## Release checklist
- [ ] Clean Windows 11 setup
- [ ] Ollama and configured models available
- [ ] Offline run after setup
- [ ] SAG works or fallback clearly shown
- [ ] Deterministic scenario reset
- [ ] Tests and Ruff pass
- [ ] Approval boundary demonstrated
- [ ] Audit verification passes
- [ ] No runtime data, model weights, secrets or patient data in Git
- [ ] Video and PDF describe verified capabilities only


### Recall-to-supply-chain matching
- Exact same-case batch-ID hits expose their trace and inventory evidence references.
- Case changes, punctuation differences, and substring/near matches do not match.
- Conflicting, unresolved, and extraction-issue rows remain visible without being promoted.
- An exact local batch ID never promotes a recall candidate above POTENTIAL.
- A no-hit result is labelled as a current-evidence gap, not proof of absence.
- Matching is deterministic and read-only over one SQLite snapshot.
