# PharmaShield AI — Data Model and SQLite Contract

## Storage boundaries
- `data/runtime/pharmashield.db`: authoritative operational records.
- SAG-managed index: retrieval only; do not query or mutate its internal tables directly.
- `data/scenarios/*.json`: versioned synthetic fixtures.
- `data/runtime/audit/events.jsonl`: append-only hash-chained audit.

Use standard-library `sqlite3`; enable foreign keys on every connection. Use transactions for approval/execution. Store UTC timestamps as ISO-8601. Quantities use decimal strings or integer base units, never binary float for authoritative arithmetic.

## Tables
- **cases:** case_id PK, title, recall_source_id, status, created_at, updated_at.
- **source_documents:** document_id PK, case_id FK, source_type, source_uri, filename, sha256, media_type, imported_at, metadata_json.
- **evidence_records:** evidence_id PK, case_id FK, document_id FK nullable, record_type, original_payload_json, normalized_payload_json, provenance_json, created_at.
- **investigations:** investigation_id PK, case_id FK, status, graph_thread_id UNIQUE, state_version, state_json, created_at, updated_at.
- **plans:** plan_id PK, investigation_id FK, version, plan_json, evidence_snapshot_sha256, plan_sha256, verification_status, created_at, UNIQUE(investigation_id,version).
- **approvals:** approval_id PK, plan_id FK, plan_sha256, evidence_snapshot_sha256, approver_id, decision, reason, decided_at, invalidated_at.
- **containment_tasks:** task_id PK, plan_id FK, action_key UNIQUE, target_batch_id, target_facility_id, quantity_text nullable, unit nullable, status, created_at, created_by.
- **tool_invocations:** invocation_id PK, investigation_id FK, tool_name, input_sha256, output_sha256, status, started_at, finished_at, error_code.
- **schema_migrations:** version PK, applied_at, description.
- **audit_events:** append-only SQLite source-of-truth ledger with a monotonic sequence, immutable event fields, previous_hash, and event_hash; task and event are committed in one transaction.
- **plan_verifications:** append-only deterministic verification attestations bound to plan_id, plan_sha256, evidence_snapshot_sha256, verifier_version, result, report_json, report_sha256, and verified_at.

Indexes: evidence_records(case_id,record_type), plans(investigation_id,version), approvals(plan_id,decided_at), containment_tasks(plan_id), tool_invocations(investigation_id,started_at), audit_events(plan_id,sequence).

## Integrity rules
- `PRAGMA foreign_keys=ON`; configure busy timeout; validate WAL on target Windows laptop.
- Every write is transactional; rollback on validation/audit failure.
- Execution rechecks current plan/evidence hashes, approval, permission, and idempotency.
- Unique action_key prevents duplicate tasks.
- Store file path + SHA, not uploaded binaries, in DB.
- Numbered migrations tested from empty DB and previous version.
- Quantity and unit inseparable; unknown is NULL, not zero; incompatible units never aggregate.

### Executable containment provenance
- Every `HOLD_TASK` or `QUARANTINE_TASK` action must carry one or more typed `EvidenceReference` objects; bare evidence IDs are not accepted.
- A reference must resolve to an evidence row in the same case and bind the exact evidence ID, record type, document ID, source label, locator, and source-document SHA-256.
- For a local containment task, at least one referenced normalized evidence row must directly contain both the target batch/lot (`batch_id` or the existing `lot` field) and the exact `facility_id`. These identifiers must occur together in the same row; separate unrelated records, fuzzy matches, and inferred graph paths do not establish this direct provenance requirement.
- A source-backed reference is required for execution even though `EvidenceReference.document_id` is optional in the general domain contract. Records without a source document remain usable for investigation but cannot authorize a containment task.
- Quantity provenance is not inferred from a generic `quantity_text` field: receipt quantity is not necessarily current on-hand quantity. Any operational quantity used for a task must be established by the separate deterministic impact calculation and remain covered by the approved plan/evidence snapshot.
- Provenance is re-read and validated inside the same SQLite transaction as execution authorization. Any missing, mismatched, cross-case, stale, or unsupported reference fails closed.

## Enums
EvidenceStatus: CONFIRMED, POTENTIAL, CONFLICTING, MISSING, UNRESOLVED.
CaseStatus: NEW, INGESTING, INVESTIGATING, AWAITING_APPROVAL, APPROVED, REJECTED, EXECUTED, BLOCKED, FAILED.
ApprovalDecision: APPROVE, REJECT, REQUEST_MORE_EVIDENCE.
TaskStatus: PENDING, CREATED, FAILED, CANCELLED.
ToolStatus: STARTED, SUCCEEDED, FAILED, TIMED_OUT.

## Pydantic contract minimums
- **EvidenceReference:** evidence_id, document_id?, record_type, source_label, locator (page/sheet/row/URL), content_sha256, excerpt?.
- **EvidenceFinding:** finding_id, subject_type/id, predicate, object_value, status, reason, evidence_refs[], confidence? (signal only; never overrides policy).
- **ImpactContribution:** contribution_id, batch_id, facility_id, status, quantity_text/unit (both present or both NULL), evidence_refs[].
- **ImpactLine:** batch_id, facility_id, exact unit partition, confirmed_quantity_text?, potential_quantity_text?, unknown_quantity flag, unknown contribution count, evidence_refs[], unknown_evidence_refs[].
- **ImpactAssessment:** calculator_version, input SHA-256, assessment SHA-256, contribution count, and deterministic impact lines.

### openFDA Drug Enforcement recall ingestion

The recall adapter consumes a saved UTF-8 JSON response from the openFDA `drug/enforcement` endpoint. The persisted SourceDocumentRecord must use source_type `openfda_drug_enforcement_json` and a JSON media type. The adapter verifies exact response bytes against the source document SHA-256, rejects duplicate JSON keys, malformed envelopes, invalid dates, wrong-case documents, and oversized responses, then persists one `recall_product` EvidenceRecord per result inside one SQLite transaction.

A product-level result requires `event_id` and `product_description`; `recall_number` is optional. FDA fields such as `classification`, `status`, `recalling_firm`, `reason_for_recall`, `product_quantity`, `recall_initiation_date`, `report_date`, `distribution_pattern`, and `code_info` are preserved as reported values. FDA dates are normalized to ISO-8601 dates in the normalized payload; the original product result is retained in original_payload_json. Product quantity remains a descriptive recall-field string and is never converted into local inventory.

Only explicit Lot/Lots/Batch/Batches labels in `code_info` are used to extract literal lot candidate tokens. Tokens and ranges are preserved exactly; ranges are not expanded and no fuzzy matching is performed. Each resulting `RecallLotCandidate` remains `POTENTIAL`, carries an excerpt and source SHA-256 reference, and is not eligible to confirm an inventory trace. A human/source review and independent same-batch trace evidence are required before any candidate can be treated as a confirmed investigation match.

The service is idempotent for an exact replay of the same source document and result records. A partial or conflicting replay is rejected rather than filling missing rows silently. It can rebuild candidate views from persisted SQLite evidence and validates that the persisted normalized projection matches deterministic reconstruction.

**Source limitations:** The official [openFDA Drug Enforcement API](https://open.fda.gov/apis/drug/enforcement/) is derived from FDA's Recall Enterprise System and is updated weekly. FDA states that the reported status is not updated after classification and warns against using this dataset alone for public alerts or recall lifecycle tracking. PharmaShield therefore treats `status` as a reported snapshot only; it is not a live lifecycle signal. This import adapter does not fetch the endpoint over HTTP and does not issue alerts.

### Canonical inventory-balance CSV ingestion

The inventory adapter accepts UTF-8 CSV with exactly these columns: balance_id, batch_id, facility_id, observed_at, status, quantity_text, unit. The source document SHA-256 is verified before parsing. The parser is all-or-nothing and records each row as a same-case inventory_balance EvidenceRecord with the original row, normalized UTC observation time, exact source filename, and row locator. Quantity and unit may both be blank to represent an unknown amount; a partial pair is rejected.

Inventory balances represent point-in-time on-hand observations only. For each exact batch/facility pair, reconciliation selects the latest observation time. Equally recent quantity/unit disagreement, conflicting duplicate balance IDs, missing/unresolved status, or absent source-to-facility trace support never becomes a confirmed quantity. Older snapshots are superseded, not added. Receipt, transfer, and distribution quantities are never interpreted as current inventory and are never summed into stock-on-hand.

A balance is linked to trace evidence only when the same batch has an explicit source-backed path from a SUPPLIER node to the target FACILITY. Confirmed and potential paths remain separate; a potential path produces only potential impact. Reconciled impact contributions carry both inventory-row and trace-path EvidenceReferences. Conflicts, unknown values, and unsupported paths remain unknown.

### Impact-bound plan schema

New containment plans use schema_version 2 and an impact_binding object containing reconciliation_version, reconciliation_sha256, evidence_snapshot_sha256, calculator_version, impact_input_sha256, and impact_assessment_sha256. Producers should create it with PlanImpactBinding.from_assessment rather than hand-copying individual hashes. These are fingerprints only, not trusted caller-supplied results. PlanVerificationService independently reloads the case evidence, reruns inventory reconciliation and deterministic impact calculation, checks every fingerprint, and requires each HOLD/QUARANTINE action quantity/unit to exactly match one confirmed reconciled balance while retaining all corresponding inventory and trace references.

Schema version 1 remains readable for compatibility with existing historical tests/data. It does not provide inventory-impact recomputation and must not be used for new containment plans. New application-generated plans must emit schema version 2. The version 2 verifier fails closed when inventory records are missing or malformed, impact fingerprints differ, trace support is not confirmed, or an action quantity does not match the live confirmed balance.

### Canonical relationship CSV ingestion

The first deterministic import adapter accepts UTF-8 CSV with these required headers: relationship_id, relationship_type, batch_id, from_node_type, from_node_id, to_node_type, to_node_id, status. The optional quantity_text and unit columns must appear together. Unknown columns, duplicate headers, malformed rows, unsupported relationship types/statuses, invalid endpoint direction, partial quantity/unit pairs, and cross-case metadata are rejected.

The parser verifies the exact byte content against the persisted source document SHA-256 before decoding. Every accepted row becomes an EvidenceRecord with a deterministic row-based ID, original row payload, normalized relationship payload, source filename, logical row locator, and document binding. Parsing is all-or-nothing: callers receive no partial record list if any row is invalid. The parser itself does not write to SQLite; the application persists returned records through EvidenceRecordRepository and then invokes TraceService.

### Deterministic supply-chain graph and trace

Normalized evidence rows may represent a graph edge only when they carry this explicit contract:
- relationship_id: stable business-event ID shared by duplicate/corroborating source rows.
- relationship_type: RECEIPT, TRANSFER, or DISTRIBUTION.
- batch_id, from_node_type, from_node_id, to_node_type, to_node_id, and status.
- Optional quantity_text and unit, either both present or both null.
- The evidence row must have a same-case source document and provenance containing the exact source filename and row/page locator; the document SHA-256 is attached to the generated EvidenceReference.

Record type mapping is exact: receipt -> RECEIPT, transfer/stock_movement -> TRANSFER, and distribution -> DISTRIBUTION. RECEIPT is SUPPLIER -> FACILITY. TRANSFER and DISTRIBUTION are FACILITY -> FACILITY; pharmacy sites are represented as FACILITY nodes with their own stable IDs.

The trace engine uses only these source-backed explicit edges. It does not infer missing edges, use fuzzy similarity as proof, or traverse another batch's edges. CONFIRMED paths contain only CONFIRMED relationships; any path containing a POTENTIAL edge is returned separately as POTENTIAL. CONFLICTING, MISSING, UNRESOLVED, malformed, unreferenced, or cross-case relationships are excluded from traversal and reported as conflicts, unresolved relationships, or extraction issues.

Rows sharing one relationship_id are merged only when their batch, relationship, endpoints, and quantity/unit signature agree. Contradictory representations block that relationship ID. Repeated corroborating rows retain all source references. Traversal is cycle-safe, depth-bounded, path-count-bounded, and deterministic. Quantities on successive edges are not summed: the same stock may appear at multiple stages, so impact quantities must come from a separate inventory/reconciliation stage.

### Deterministic impact calculation
- `calculate_impact` consumes typed contributions emitted by deterministic trace/reconciliation; SAG retrieval and LLM output are not accepted as proof or as authoritative quantity calculations.
- Only a known quantity with status `CONFIRMED` contributes to the confirmed total; only a known quantity with status `POTENTIAL` contributes to the potential total.
- `CONFLICTING`, `MISSING`, `UNRESOLVED`, and any contribution with an unknown quantity remain in the unknown bucket and are never added numerically.
- Aggregation partitions by exact batch, facility, and unit. No unit conversion or cross-unit sum is attempted.
- A known numeric zero remains `"0"`; an unknown amount remains `null`, not zero. Evidence references are retained for every output line and separately for unknown contributions.
- The assessment stores canonical SHA-256 fingerprints of its ordered input and result. This calculator does not establish trace relationships; its contribution inputs must come from the deterministic trace stage.
- **ResponseAction:** action_id, action_type (HOLD_TASK/QUARANTINE_TASK/NOTIFICATION_DRAFT/REQUEST_EVIDENCE), target IDs?, quantity/unit?, rationale, evidence_refs[].
- **ApprovalRequest:** approval_id, plan_id, plan_sha256, evidence_snapshot_sha256, approver_id, decision, reason?.

Trust-boundary models forbid unknown fields and preserve original values.


## Audit persistence and JSONL projection
- A successful local containment task and its `audit_events` row are inserted and read back inside the same SQLite transaction. Failure to insert/read back the audit event rolls back task creation.
- The SQLite audit ledger is authoritative and append-only; database triggers reject UPDATE and DELETE.
- Each audit event is canonicalized and SHA-256 chained to the preceding event. The first event uses a 64-character zero genesis hash.
- `data/runtime/audit/events.jsonl` is a durable projection of the SQLite ledger, not a second transactional database. The projection is checked against the authoritative ledger and read back after atomic replacement.
- A missing or valid shorter JSONL prefix can be reconstructed from SQLite after interruption. A malformed, reordered, extra, or divergent existing event is treated as tampering and blocks success; it is not silently overwritten.
- If the SQLite transaction commits but JSONL projection persistence/read-back fails, the API raises and does not report task creation as successful. The committed SQLite event remains available for recovery.
- When a caller supplies an outer SQLite transaction, JSONL projection is deferred until that transaction is committed; the task and audit row remain in the caller's transaction boundary.


## Deterministic verification attestation
- Plans are created with a non-PASSED status. `PlanRepository.create` rejects caller-supplied `PASSED`.
- Only `StorageContext.verification.verify_plan(plan_id)` runs the fixed deterministic verifier and may persist a `PASSED` result.
- The verifier validates the persisted plan hash, latest plan version, live evidence snapshot, action schema, executable-action source provenance, and exact decimal quantity/unit representation.
- Each verification attempt appends an immutable `plan_verifications` record with a verifier version and canonical report hash. The latest attestation must be `PASSED` and match the exact current plan/evidence hashes before approval or execution.
- A string status update, a forged `PlanRecord`, or a stale verification attestation cannot authorize approval or execution. Direct SQL access by a fully privileged process remains outside an in-process Python security boundary.


### Recall-to-supply-chain candidate matching

`RecallSupplyChainMatchingService.assess_case` reads recall products, source documents,
relationship evidence, and inventory evidence inside one SQLite read transaction. It builds
the recall view, deterministic trace graph, and latest-balance reconciliation from that same
case snapshot, then compares each literal `code_info` candidate with local `batch_id`
values using case-sensitive exact string equality only.

The result distinguishes:
- `EXACT_BATCH_ID_PRESENT`: the exact identifier appears in a same-case trace edge,
  trace conflict/unresolved record, trace extraction issue, reconciled balance, or inventory
  extraction issue. Matched records retain their source references and their own certainty.
- `NO_EXACT_BATCH_ID_EVIDENCE`: no exact identifier was found in the current local evidence
  snapshot. This is not proof that the batch is absent; source coverage may be incomplete.

Case folding, punctuation stripping, substring/fuzzy matching, and lot-range expansion are
not performed. Every recall-candidate finding remains `POTENTIAL`, even where a local
inventory balance or trace edge is individually `CONFIRMED`. Exact batch identity alone does
not establish product identity: a matching product code/NDC, manufacturer, or equivalent
independent product-level corroboration is not yet available in the current normalized data
contract. This stage is read-only and cannot create inventory changes, containment tasks,
notifications, or public alerts.
