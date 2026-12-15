"""Local application composition over the existing workflow and repositories."""
from __future__ import annotations

import hashlib
import uuid
from pathlib import Path

from pharmashield.agents.ollama_adapter import OllamaAdapter, OllamaSettings
from pharmashield.agents.workflow import InvestigationWorkflow
from pharmashield.config import StorageConfig
from pharmashield.domain import CaseRecord, EvidenceRecord, SourceDocumentRecord, utc_now_iso
from pharmashield.exceptions import DataValidationError
from pharmashield.retrieval.sag_adapter import SAGEvidenceRetriever, SAGSettings
from pharmashield.storage import initialize_database

MAX_SOURCE_BYTES = 25 * 1024 * 1024


class PharmaShieldApplication:
    """The product path requires real SAG: it never silently selects lexical fallback."""

    def __init__(self, root: Path, settings: OllamaSettings | None = None):
        self.root = root
        self.storage = initialize_database(StorageConfig(db_path=root / "pharmashield.db"))
        self.settings = settings or OllamaSettings.from_env()
        self.ollama = OllamaAdapter(self.settings)
        self.retriever = SAGEvidenceRetriever(
            storage=self.storage, ollama_settings=self.settings,
            settings=SAGSettings(index_path=root / "sag-index", strategy="vector"),
        )
        self.workflow = InvestigationWorkflow(
            storage=self.storage, retriever=self.retriever, ollama=self.ollama,
            max_replanning_rounds=0,
        )

    def create_case(self, title: str) -> CaseRecord:
        if not title.strip() or len(title) > 200:
            raise DataValidationError("Case title must contain 1–200 characters.")
        now = utc_now_iso()
        return self.storage.cases.create(CaseRecord(
            case_id=str(uuid.uuid4()), title=title.strip(), created_at=now, updated_at=now,
        ))

    def submit_text(self, case_id: str, text: str, filename: str = "synthetic-source.txt"):
        """Atomically bind original source and evidence; case+content identity deduplicates."""
        if self.storage.cases.get_by_id(case_id) is None:
            raise DataValidationError("Select an existing case before submitting evidence.")
        if not isinstance(text, str) or not text.strip():
            raise DataValidationError("Source text is required.")
        raw = text.encode("utf-8")
        if len(raw) > MAX_SOURCE_BYTES:
            raise DataValidationError("Source exceeds the 25 MiB limit.")
        label = Path(filename.replace("\\", "/")).name
        if not label or len(label) > 200:
            raise DataValidationError("Source filename is invalid.")
        digest = hashlib.sha256(raw).hexdigest()
        document_id = str(uuid.uuid5(uuid.NAMESPACE_URL, f"{case_id}:document:{digest}"))
        evidence_id = str(uuid.uuid5(uuid.NAMESPACE_URL, f"{case_id}:evidence:{digest}"))
        now = utc_now_iso()
        # Original text is durably retained in SQLite, not in an arbitrary upload path.
        with self.storage.db.transaction() as conn:
            existing = self.storage.evidence_records.get_by_id(evidence_id, conn=conn)
            if existing is not None:
                return existing
            document = self.storage.source_documents.create(SourceDocumentRecord(
                document_id=document_id, case_id=case_id, source_type="synthetic_text",
                source_uri=f"sha256:{digest}", filename=label, sha256=digest,
                media_type="text/plain", imported_at=now,
            ), conn=conn)
            return self.storage.evidence_records.create(EvidenceRecord(
                evidence_id=evidence_id, case_id=case_id, document_id=document.document_id,
                record_type="document_text", original_payload_json={"text": text},
                normalized_payload_json={"text": text},
                provenance_json={"source_label": label, "locator": "text:entire-source"},
                created_at=now,
            ), conn=conn)

    async def investigate(self, case_id: str, objective: str):
        if not self.storage.evidence_records.list_by_case(case_id):
            raise DataValidationError("Submit source evidence before starting analysis.")
        health = await self.ollama.healthcheck()
        if not (health.available and health.configured_chat_model
                and health.configured_embedding_model):
            raise DataValidationError(
                "Analysis unavailable: start local Ollama and install/configure both models."
            )
        return await self.workflow.run(case_id=case_id, objective=objective)
