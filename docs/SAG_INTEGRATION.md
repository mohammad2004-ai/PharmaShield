# PharmaShield AI — SAG Integration Contract

## Purpose and encapsulation
SAG retrieves connected events/entities across recall notices and synthetic supply-chain records. It complements, not replaces, deterministic domain traversal. Only `retrieval/sag_adapter.py` imports the SAG SDK. All callers use the app-owned EvidenceRetriever interface:
- index_document(ParsedDocument) -> IndexingResult
- retrieve(RetrievalQuery) -> list[RetrievedEvidence]
- delete_case_index(case_id) -> None
- healthcheck() -> RetrievalHealth

Implement SAGEvidenceRetriever and SQLiteEvidenceRetriever (fallback) behind the same protocol.

## Indexed unit
Each source-backed indexed record carries `case_id`, `evidence_id`, `document_id`, `record_type`, `source_label`, `locator` (page/sheet/row/text), `source_sha256` (source document digest), `content_sha256` (canonical extracted evidence content digest), and canonical `content`. Mark synthetic records explicitly. Never mix case scopes.

## Query/result
Query includes mandatory case_id, investigation_id, question, entity IDs/types, allowed record types, max results, optional time range. Result includes evidence_id, document_id, locator, excerpt, related entity refs, retrieval method, score/rank?. Missing provenance means discard.

## Local model config
Configure SAG chat and embedding clients for local Ollama endpoints. Endpoint, model and timeout live in settings. No silent cloud fallback. If local model unavailable, activate deterministic fallback and show degraded mode. Model names remain config values until selected on judging laptop.

## Failure behavior
- SAG unavailable: SQLite fallback; disclose degraded mode.
- Embedding unavailable: no semantic-retrieval claim; exact/normalized lookup only.
- One document indexing fails: mark INDEX_FAILED, preserve original and parse output; continue only if safe fallback covers required evidence.
- Missing provenance: reject result.
- Suggested relation absent from source-backed records: POTENTIAL/UNRESOLVED, never confirmed.
- Idempotent indexing key: (case_id, document_id, source_sha256, ingestion_version).

## Acceptance checks
Index a synthetic notice and two records; retrieve batch/supplier relationship with source locators; isolate case scopes; repeat indexing without duplicates; disable SAG and prove fallback; reject provenance-free result; run offline after dependencies/models installed.
