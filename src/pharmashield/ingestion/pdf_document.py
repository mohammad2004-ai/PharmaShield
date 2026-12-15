"""Strict SHA-verified PDF evidence extraction using PyMuPDF."""

from __future__ import annotations

import hashlib
import json

import pymupdf

from pharmashield.domain.models import EvidenceRecord, SourceDocumentRecord
from pharmashield.exceptions import DataValidationError

MAX_PDF_BYTES = 25 * 1024 * 1024


def parse_pdf_document(
    content: bytes,
    *,
    document: SourceDocumentRecord,
    case_id: str,
    max_bytes: int = MAX_PDF_BYTES,
) -> list[EvidenceRecord]:
    """Extract per-page UTF-8 text from a SHA-256-verified PDF into EvidenceRecords."""
    if not isinstance(content, bytes) or not content:
        raise DataValidationError("PDF content must be non-empty bytes.")
    if not isinstance(max_bytes, int) or isinstance(max_bytes, bool) or max_bytes < 1:
        raise DataValidationError("max_bytes must be a positive integer.")
    if len(content) > max_bytes:
        raise DataValidationError(f"PDF exceeds the configured {max_bytes}-byte limit.")
    if document.case_id != case_id:
        raise DataValidationError("Source document case_id does not match the requested case.")
    if hashlib.sha256(content).hexdigest() != document.sha256:
        raise DataValidationError("PDF bytes do not match the persisted source document SHA-256.")

    records: list[EvidenceRecord] = []
    try:
        pdf = pymupdf.open(stream=content, filetype="pdf")
    except Exception as exc:
        raise DataValidationError(f"Unreadable or malformed PDF document: {exc}") from exc

    try:
        if getattr(pdf, "needs_pass", False):
            raise DataValidationError("Encrypted password-protected PDF files are unsupported.")
        for page_index in range(len(pdf)):
            page = pdf.load_page(page_index)
            text = (page.get_text("text") or "").strip()
            if not text:
                continue
            page_number = page_index + 1
            locator = f"page:{page_number}"
            evidence_id = f"{document.document_id}:page:{page_number}"
            original_payload = {"page": page_number, "text": text}
            normalized_payload = {"page": page_number, "text": text}
            canonical_content = json.dumps(
                {"normalized": normalized_payload, "original": original_payload},
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
            )
            content_sha256 = hashlib.sha256(canonical_content.encode("utf-8")).hexdigest()
            records.append(
                EvidenceRecord(
                    evidence_id=evidence_id,
                    case_id=case_id,
                    document_id=document.document_id,
                    record_type="document_text",
                    original_payload_json=original_payload,
                    normalized_payload_json=normalized_payload,
                    provenance_json={
                        "source_label": document.filename,
                        "locator": locator,
                        "source_document_sha256": document.sha256,
                        "evidence_content_sha256": content_sha256,
                    },
                    created_at=document.imported_at,
                )
            )
    finally:
        pdf.close()

    if not records:
        raise DataValidationError("PDF document contains no extractable text pages.")
    return records
