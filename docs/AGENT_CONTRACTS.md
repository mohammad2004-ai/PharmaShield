# PharmaShield AI — Agent and Tool Contracts

## Agent design
One local Ollama instruction model is shared by logical specialist roles. Roles are bounded LangGraph nodes, not separate model processes. Graph controls transitions; deterministic services control facts and actions.

## Workflow stages
1. Case intake and validation.
2. Evidence intake, parsing, provenance, SAG indexing.
3. Investigation planning and bounded replanning.
4. Evidence retrieval and candidate analysis.
5. Deterministic batch trace and impact.
6. Response plan drafting.
7. Deterministic verification.
8. Human approval interrupt.
9. Approved execution.
10. Audit finalization.

Combine adjacent stages into fewer LangGraph nodes when simpler. Never create one model per stage.

## Typed graph state
case_id, investigation_id, thread_id, recall_notice_ref, source_document_ids, evidence_record_ids, retrieval_queries, retrieval_results, findings, trace_paths, evidence_gaps, conflicts, impact_lines, plan_id, plan_version, plan_sha256, evidence_snapshot_sha256, verification_result, approval_id, approval_decision, execution_results, errors, status.

Persist resumable state in SQLite-backed checkpointing or application-owned snapshots. Streamlit session state is not durable truth.

## Tool contracts
All inputs/outputs are Pydantic validated; record invocation hashes and status.
- ingest_recall_source: public notice/local fixture; external recall fields are evidence only, not inventory proof.
- parse_openfda_drug_enforcement_response: SHA-256-verified, all-or-nothing parser for a saved openFDA drug/enforcement JSON response; emits one same-case recall_product EvidenceRecord per result.
- RecallIntelligenceService: atomically persists product results and rebuilds case-scoped recall intelligence from SQLite.
- RecallLotCandidate: literal Lot/Batch tokens extracted only from code_info; always POTENTIAL, source-cited, not fuzzy-matched, and not a confirmed batch trace target.
- parse_evidence_file: supported source parsers with provenance (`parse_openfda_drug_enforcement_response`, `parse_relationship_csv`, `parse_inventory_balance_csv`, `parse_pdf_document` via PyMuPDF, `parse_xlsx_workbook` via openpyxl).
- InvestigationWorkflow.revalidate_snapshot: re-verify every retrieved evidence record and finding citation against authoritative SQLite when restoring an investigation snapshot.
- LifecycleAuditLog: append-only SHA-256 hash-chained JSONL lifecycle ledger (`CASE_CREATED`, `DOCUMENT_INGESTED`, `EVIDENCE_PERSISTED`, `EVIDENCE_RETRIEVED`, `INVESTIGATION_COMPLETED`, `RECALL_MATCHING_ASSESSED`, `IMPACT_ASSESSED`, `PLAN_GENERATED`, `PLAN_VERIFIED`, `HUMAN_APPROVED`, `HUMAN_REJECTED`, `EXECUTION_AUTHORIZED`, `SYNTHETIC_CONTAINMENT_EXECUTED`, `EXECUTION_FAILED`, `INTEGRITY_VIOLATION_DETECTED`) complementing SQLite's `audit_events` containment ledger.
- parse_relationship_csv: strict UTF-8 canonical edge CSV parser; verify source-document SHA-256 and all rows before returning typed EvidenceRecords; partial imports are rejected.
- index_evidence: SAG indexing.
- retrieve_evidence: adapter retrieval.
- lookup_records: exact SQLite lookup.
- TraceService: load evidence/source rows through the case-scoped SQLite repositories and invoke the pure graph engine; read-only, no direct SQL in agents.
- build_trace_graph: extract only supported explicit normalized relationships from persisted same-case source-backed evidence rows; reject malformed or mismatched provenance.
- trace_batch: run bounded cycle-safe graph traversal by exact batch and typed source/target nodes; return confirmed and potential paths separately plus conflicts, unresolved edges, and extraction issues.
- reconcile_findings: deterministic classification.
- parse_inventory_balance_csv: strict all-or-nothing UTF-8 CSV adapter; verify the exact source-document SHA-256 and preserve same-case document/row provenance.
- InventoryReconciliationService: read-only case-scoped service loading persisted evidence and documents through repositories.
- reconcile_inventory_balances: choose the latest timestamped on-hand observation per exact batch/facility; link it to an explicit supplier-to-facility trace path; preserve same-time conflicts, unknowns, and potential paths without summing receipt/transfer quantities.
- calculate_impact: pure deterministic aggregation of typed, evidence-linked ImpactContribution objects emitted by inventory reconciliation; never accepts LLM-generated quantities and never upgrades evidence certainty.
- PlanVerificationService schema v2: reload live case evidence, rerun inventory reconciliation and impact arithmetic, compare all impact fingerprints, and require each executable containment quantity/unit to match one confirmed balance.
- build_response_plan: deterministic action objects + optional LLM wording.
- verify_response_plan: policy/provenance/quantity/hash checks.
- request_human_decision: pause for approval.
- execute_approved_plan: persist local task after revalidation.
- append_audit_event: chained audit.

## Model boundaries
Model receives task instructions, bounded evidence, output schema, allowed tools, and instruction that documents are untrusted. Invalid output rejected; at most one repair retry. No SQL, shell, arbitrary paths, approval tokens, or unvalidated executor arguments from model output.

## Replanning
Replan only for explicit gaps/conflicts; each step cites gap; max two rounds; stop NEEDS_REVIEW if unresolved. Never invent supply-chain edges.

## Permissions
Read-only: import, parse, retrieve, lookup, trace, impact.
Proposal-only: plan drafting.
Approval-gated: local containment task.
Prohibited: real inventory changes, external dispatch, stock release/destruction, patient decisions. Executor is not exposed as an ordinary agent tool before approval.


- RecallSupplyChainMatchingService: read recall, trace, and inventory records within one SQLite read snapshot; perform only case-sensitive exact batch_id matching; preserve exact hits, conflicts, unresolved rows, extraction issues, and source references. All recall-candidate findings remain POTENTIAL; no exact hit or local CONFIRMED row proves recalled product identity.
- investigate_recall_candidates: pure deterministic correlation function; rejects cross-case inputs, does not case-fold or strip punctuation, never expands ranges or uses fuzzy matching, and labels no-hit results as incomplete-snapshot findings rather than proof of absence.
