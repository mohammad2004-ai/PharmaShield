# PharmaShield AI — Security, Safety, Approval, and Audit Invariants

## Safety scope
- Public and synthetic data only; no patient-identifiable data.
- No diagnosis, treatment, dosage, prescribing, substitution advice, or patient-level safety decision.
- No real pharmacy integration.
- No stock release, destruction, disposal, or recall closure.
- Notifications are drafts/simulated records only.
- Only action: local hold/quarantine task after human approval.

## Evidence integrity
Preserve source bytes or controlled URI and SHA-256; source URI/type/import time and page/sheet/row locator; original and normalized values. Every material finding cites evidence. Retrieval is candidate evidence, not proof. Fuzzy match alone never means CONFIRMED. Missing data remains unknown; unknown quantity is not zero.

## Approval invariant
Execution is allowed only if:
1. Decision is APPROVE and approver is authorized.
2. Approval references current plan ID/hash and evidence snapshot hash.
3. The latest immutable deterministic verification attestation is PASSED and matches the exact current plan and evidence snapshot hashes.
4. No material plan/evidence change occurred after approval.
5. Every target has acceptable provenance.
6. Idempotency key has not executed.

Any failed check blocks execution. Executor independently rechecks; UI and LLM output are never authorization.

## Hashing/versioning
Canonicalize JSON (sorted keys, stable separators) before SHA-256. Hash plan and evidence snapshot separately. Any material change creates a new version and invalidates prior approval with reason/time.

## Execution transaction
Within one SQLite transaction: re-read hashes; validate approval/permissions; check unique idempotency key; insert task records; insert the corresponding append-only SQLite audit event; read back and verify both rows and the complete database hash chain; commit only if all validations pass. After commit, atomically reconcile the JSONL projection from the SQLite ledger and read it back byte-for-byte before reporting success. If task, SQLite audit, or JSONL projection persistence cannot be verified, never claim success.

## Audit fields
event_id, timestamp_utc, actor_id, action, case_id, investigation_id, plan_id, plan_version, evidence_snapshot_sha256, target_refs, result, error_code, previous_hash, event_hash. Hash chaining is tamper-evident, not protection against privileged rewriting. SQLite is authoritative; JSONL is a recoverable projection.

## Input/model safety
Validate file size/type/parser output. Treat document text as untrusted, including embedded instructions. No arbitrary shell, SQL, network, or unrestricted filesystem tools for LLM. Validate structured outputs; bound retries, calls, text and context; escape untrusted UI text; never log secrets.

## Fail closed
Approval, verification, authorization, execution fail closed. Retrieval may use deterministic fallback but UI discloses degraded mode. Missing provenance or uncertain persistence blocks action.


## Audit recovery boundary
SQLite and a filesystem JSONL file cannot participate in one atomic transaction. Therefore, the authoritative audit event is inserted in the same SQLite transaction as the containment task. The JSONL projection is reconciled and read back after commit. If projection I/O fails, the operation raises without reporting success; the database task and audit row remain paired and can be projected again. A later startup/recovery pass may rebuild a missing or valid-prefix projection, while any malformed or divergent existing event blocks recovery.


## Deterministic verification trust
A caller-provided `verification_status="PASSED"` is never proof. New plans cannot be inserted as PASSED, and repository status mutation cannot set PASSED. Only the fixed deterministic PlanVerificationService can append an immutable attestation after checking current plan hash, latest version, live evidence snapshot, action schema, direct source-backed provenance for executable actions, and exact quantity/unit representation. Approval and execution re-read the latest attestation and require it to match the current plan/evidence hashes. This is an application-level boundary; a fully privileged process with raw SQLite write access remains trusted and must be isolated by OS permissions/process boundaries in production.
