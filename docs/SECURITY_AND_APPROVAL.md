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
3. Deterministic verification passed.
4. No material plan/evidence change occurred after approval.
5. Every target has acceptable provenance.
6. Idempotency key has not executed.

Any failed check blocks execution. Executor independently rechecks; UI and LLM output are never authorization.

## Hashing/versioning
Canonicalize JSON (sorted keys, stable separators) before SHA-256. Hash plan and evidence snapshot separately. Any material change creates a new version and invalidates prior approval with reason/time.

## Execution transaction
Within one SQLite transaction: re-read hashes; validate approval/permissions; check unique idempotency key; insert task records; commit only if all validations pass. Append audit event and verify read-back before reporting success. If task or audit persistence cannot be verified, never claim success.

## Audit fields
event_id, timestamp_utc, actor_id, action, case_id, investigation_id, plan_id, plan_version, evidence_snapshot_sha256, target_refs, result, error_code, previous_hash, event_hash. Hash chaining is tamper-evident, not protection against privileged rewriting.

## Input/model safety
Validate file size/type/parser output. Treat document text as untrusted, including embedded instructions. No arbitrary shell, SQL, network, or unrestricted filesystem tools for LLM. Validate structured outputs; bound retries, calls, text and context; escape untrusted UI text; never log secrets.

## Fail closed
Approval, verification, authorization, execution fail closed. Retrieval may use deterministic fallback but UI discloses degraded mode. Missing provenance or uncertain persistence blocks action.
