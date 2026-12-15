"""Deterministic multi-rule recall reference catalog and explainable matching engine.

Complements exact batch-ID matching (`recall_matching.py`) with product/manufacturer
corroboration, normalized near-match detection, ambiguity detection, missing-identifier
handling, conflict surfacing, and expired/terminated notice filtering.

Safety invariant: CONFIRMED_DATA_MATCH means deterministic data-record corroboration only.
It never declares clinical unsafety or bypasses mandatory human review.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from pharmashield.domain.enums import EvidenceStatus
from pharmashield.domain.inventory import InventoryReconciliationAssessment
from pharmashield.domain.models import (
    EvidenceRecord,
    EvidenceReference,
    SourceDocumentRecord,
)
from pharmashield.domain.recall import RecallIntelligenceAssessment, RecallProductIntelligence
from pharmashield.domain.trace import TraceGraph
from pharmashield.domain.utils import sha256_canonical_json, validate_sha256_hex
from pharmashield.exceptions import DataValidationError

RECALL_REFERENCE_MATCHING_VERSION = "pharmashield-recall-reference-matching/1.0"
PRODUCT_CATALOG_SOURCE_TYPE = "synthetic_product_catalog_json"
PRODUCT_CATALOG_RECORD_TYPE = "product_catalog_entry"
MAX_CATALOG_BYTES = 5 * 1024 * 1024

_ALNUM_RE = re.compile(r"[^A-Z0-9]+")
_NDC_RE = re.compile(r"\b\d{4,5}-\d{3,4}-\d{1,2}\b")

MatchClassification = Literal[
    "NO_MATCH",
    "POTENTIAL_MATCH",
    "CONFIRMED_DATA_MATCH",
    "INSUFFICIENT_EVIDENCE",
    "NEEDS_HUMAN_REVIEW",
    "EXPIRED_OR_IRRELEVANT_REFERENCE",
]

MatchConfidence = Literal[
    "HIGH_CORROBORATED_DATA",
    "MEDIUM_EXACT_LOT_ONLY",
    "MEDIUM_NORMALIZED_LOT_AND_FIRM",
    "LOW_PARTIAL_VARIANT",
    "AMBIGUOUS_MULTI_NOTICE",
    "CONFLICTING_RECORDS",
    "INSUFFICIENT_IDENTIFIERS",
    "EXPIRED_OR_TERMINATED",
    "NONE",
]

WorkflowLifecycleState = Literal[
    "NO_MATCH",
    "POTENTIAL_MATCH",
    "CONFIRMED_DATA_MATCH",
    "INSUFFICIENT_EVIDENCE",
    "NEEDS_HUMAN_REVIEW",
    "REJECTED_PLAN",
    "APPROVED_PLAN",
    "CONTAINMENT_TASK_CREATED",
    "CONTAINMENT_COMPLETED",
]


def _norm_lot(value: str) -> str:
    return _ALNUM_RE.sub("", value.strip().upper())


def _extract_ndcs(text: str | None) -> set[str]:
    if not text:
        return set()
    return set(_NDC_RE.findall(text))


class CatalogBatchEntry(BaseModel):
    """One synthetic batch registration in a product reference catalog."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    batch_id: str
    manufactured_date: str | None = None
    expiration_date: str | None = None

    @field_validator("batch_id")
    @classmethod
    def _non_empty_batch(cls, value: str) -> str:
        if not value or not value.strip():
            raise DataValidationError("Catalog batch_id must be non-empty.")
        return value.strip()


class ProductCatalogEntry(BaseModel):
    """Synthetic product and authorized supplier reference record."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    product_id: str
    synthetic_ndc: str | None = None
    product_name: str
    dosage_form: str | None = None
    strength: str | None = None
    manufacturer_id: str
    manufacturer_name: str
    authorized_supplier_ids: list[str] = Field(default_factory=list)
    active_batches: list[CatalogBatchEntry] = Field(default_factory=list)
    evidence_ref: EvidenceReference | None = None

    @field_validator("product_id", "product_name", "manufacturer_id", "manufacturer_name")
    @classmethod
    def _required_str(cls, value: str, info: Any) -> str:
        if not isinstance(value, str) or not value.strip():
            raise DataValidationError(f"Catalog {info.field_name} must be non-empty.")
        return value.strip()


class AffectedFacilityStock(BaseModel):
    """Traceable facility-level stock summary for one recall evaluation finding."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    facility_id: str
    batch_id: str
    quantity_text: str | None = None
    unit: str | None = None
    inventory_status: str
    trace_status: str
    observed_at: str


class RecallReferenceFinding(BaseModel):
    """Explainable deterministic evaluation of a recall candidate or local batch."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    finding_id: str
    subject_type: Literal["RECALL_LOT_CANDIDATE", "RECALL_PRODUCT_WITHOUT_LOT", "LOCAL_BATCH"]
    recall_number: str | None = None
    event_id: str | None = None
    product_description: str | None = None
    recalling_firm: str | None = None
    recall_classification: str | None = None
    reported_status: str | None = None
    lot_or_batch_id: str | None = None
    matched_local_batch_ids: list[str] = Field(default_factory=list)
    matched_catalog_product_id: str | None = None
    classification: MatchClassification
    confidence: MatchConfidence
    rule_id: str
    eligible_for_containment_plan: bool = False
    confirmed_quantity_by_unit: dict[str, str] = Field(default_factory=dict)
    potential_quantity_by_unit: dict[str, str] = Field(default_factory=dict)
    unknown_quantity_present: bool = False
    affected_facilities: list[AffectedFacilityStock] = Field(default_factory=list)
    rationale: str
    safety_notice: str = (
        "Data-level supply-chain correlation only; not a clinical safety conclusion. "
        "Qualified human review is mandatory before any containment action."
    )
    supporting_evidence_refs: list[EvidenceReference] = Field(default_factory=list)


class RecallReferenceAssessment(BaseModel):
    """Complete deterministic multi-rule recall matching assessment for a case."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    case_id: str
    engine_version: str = RECALL_REFERENCE_MATCHING_VERSION
    reference_date: str = "2026-12-15"
    evidence_snapshot_sha256: str
    findings: list[RecallReferenceFinding] = Field(default_factory=list)
    summary_counts: dict[str, int] = Field(default_factory=dict)
    assessment_sha256: str

    @field_validator("evidence_snapshot_sha256", "assessment_sha256")
    @classmethod
    def _validate_sha(cls, value: str, info: Any) -> str:
        return validate_sha256_hex(value, field_name=info.field_name)

    @model_validator(mode="after")
    def _check_digest(self) -> RecallReferenceAssessment:
        expected = sha256_canonical_json(
            {
                "case_id": self.case_id,
                "engine_version": self.engine_version,
                "reference_date": self.reference_date,
                "evidence_snapshot_sha256": self.evidence_snapshot_sha256,
                "findings": [f.model_dump(mode="json") for f in self.findings],
                "summary_counts": self.summary_counts,
            }
        )
        if expected != self.assessment_sha256:
            raise DataValidationError("RecallReferenceAssessment SHA-256 mismatch.")
        return self


def parse_product_catalog_json(
    content: bytes,
    *,
    document: SourceDocumentRecord,
    case_id: str,
) -> list[EvidenceRecord]:
    """Parse a SHA-256-verified synthetic product catalog JSON into EvidenceRecords."""
    if not isinstance(content, bytes) or not content:
        raise DataValidationError("Product catalog content must be non-empty bytes.")
    if len(content) > MAX_CATALOG_BYTES:
        raise DataValidationError("Product catalog exceeds maximum byte limit.")
    if document.case_id != case_id:
        raise DataValidationError("Catalog document case_id mismatch.")
    if hashlib.sha256(content).hexdigest() != document.sha256:
        raise DataValidationError("Catalog bytes do not match source document SHA-256.")

    try:
        payload = json.loads(content.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise DataValidationError(f"Invalid UTF-8 product catalog JSON: {exc}") from exc

    if not isinstance(payload, dict) or payload.get("synthetic_data_only") is not True:
        raise DataValidationError(
            "Product catalog must be a JSON object with synthetic_data_only=true."
        )
    raw_products = payload.get("products")
    if not isinstance(raw_products, list) or not raw_products:
        raise DataValidationError("Product catalog must contain a non-empty products list.")

    records: list[EvidenceRecord] = []
    seen_ids: set[str] = set()
    for idx, raw_item in enumerate(raw_products):
        if not isinstance(raw_item, dict):
            raise DataValidationError(f"Catalog products[{idx}] must be an object.")
        entry = ProductCatalogEntry.model_validate(raw_item)
        if entry.product_id in seen_ids:
            raise DataValidationError(f"Duplicate catalog product_id {entry.product_id!r}.")
        seen_ids.add(entry.product_id)

        evidence_id = f"{document.document_id}:catalog:{idx + 1:04d}"
        locator = f"products[{idx}]"
        normalized = entry.model_dump(mode="json", exclude={"evidence_ref"})
        canonical = json.dumps(
            {"normalized": normalized, "original": raw_item},
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        )
        content_sha = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        records.append(
            EvidenceRecord(
                evidence_id=evidence_id,
                case_id=case_id,
                document_id=document.document_id,
                record_type=PRODUCT_CATALOG_RECORD_TYPE,
                original_payload_json=raw_item,
                normalized_payload_json=normalized,
                provenance_json={
                    "source_label": document.filename,
                    "locator": locator,
                    "source_document_sha256": document.sha256,
                    "evidence_content_sha256": content_sha,
                    "reference_date": str(payload.get("reference_date") or "2026-12-15"),
                },
                created_at=document.imported_at,
            )
        )
    return records


def load_catalog_entries(
    evidence_records: list[EvidenceRecord],
    documents_by_id: dict[str, SourceDocumentRecord],
) -> tuple[list[ProductCatalogEntry], str]:
    """Reconstruct validated ProductCatalogEntry objects from case evidence rows."""
    entries: list[ProductCatalogEntry] = []
    ref_date = "2026-12-15"
    for row in evidence_records:
        if row.record_type != PRODUCT_CATALOG_RECORD_TYPE or row.document_id is None:
            continue
        doc = documents_by_id.get(row.document_id)
        if doc is None:
            continue
        prov = json.loads(row.provenance_json)
        if isinstance(prov.get("reference_date"), str):
            ref_date = prov["reference_date"]
        norm = json.loads(row.normalized_payload_json)
        ref = EvidenceReference(
            evidence_id=row.evidence_id,
            document_id=doc.document_id,
            record_type=row.record_type,
            source_label=doc.filename,
            locator=str(prov.get("locator") or "products"),
            content_sha256=doc.sha256,
        )
        entries.append(ProductCatalogEntry.model_validate({**norm, "evidence_ref": ref}))
    return entries, ref_date


def is_recall_notice_expired_or_terminated(
    product: RecallProductIntelligence,
    *,
    reference_date: str = "2026-12-15",
) -> bool:
    """Return True when a recall notice is explicitly Terminated/Completed or past termination."""
    status_norm = (product.reported_status or "").strip().lower()
    if status_norm in {"terminated", "completed", "closed"}:
        return True
    if product.termination_date and product.termination_date <= reference_date:
        return True
    return False


def _match_catalog_product(
    product: RecallProductIntelligence,
    catalog: list[ProductCatalogEntry],
) -> ProductCatalogEntry | None:
    ndcs = _extract_ndcs(product.product_description)
    for entry in catalog:
        if entry.synthetic_ndc and entry.synthetic_ndc in ndcs:
            return entry
    desc_lower = product.product_description.lower()
    firm_lower = (product.recalling_firm or "").strip().lower()
    matches = [
        entry
        for entry in catalog
        if entry.product_name.lower() in desc_lower
        and (not firm_lower or entry.manufacturer_name.lower() == firm_lower)
    ]
    return matches[0] if len(matches) == 1 else None


def _dedup_refs(refs: list[EvidenceReference]) -> list[EvidenceReference]:
    seen: dict[str, EvidenceReference] = {}
    for ref in refs:
        key = f"{ref.evidence_id}:{ref.document_id}:{ref.locator}"
        seen[key] = ref
    return [seen[k] for k in sorted(seen)]


def evaluate_recall_reference_matches(
    *,
    recall_assessment: RecallIntelligenceAssessment,
    inventory_assessment: InventoryReconciliationAssessment,
    trace_graph: TraceGraph,
    catalog_entries: list[ProductCatalogEntry] | None = None,
    reference_date: str = "2026-12-15",
) -> RecallReferenceAssessment:
    """Run deterministic multi-rule recall matching with explainable confidence semantics."""
    from decimal import Decimal

    from pharmashield.domain.quantities import format_decimal_canonical, parse_decimal_quantity

    case_id = recall_assessment.case_id
    catalog = catalog_entries or []
    balances_by_batch: dict[str, list[Any]] = {}
    for bal in inventory_assessment.balances:
        balances_by_batch.setdefault(bal.batch_id, []).append(bal)

    all_local_batches = sorted(
        set(balances_by_batch)
        | {edge.batch_id for edge in trace_graph.edges}
        | {b for c in trace_graph.conflicts for b in c.batch_ids}
        | {u.batch_id for u in trace_graph.unresolved_relationships}
    )

    # Detect exact lot strings claimed by multiple distinct recall notices/products
    products_by_exact_lot: dict[str, list[RecallProductIntelligence]] = {}
    for prod in recall_assessment.products:
        for cand in prod.candidate_lots:
            products_by_exact_lot.setdefault(cand.lot_value, []).append(prod)

    catalog_by_batch: dict[str, tuple[ProductCatalogEntry, CatalogBatchEntry]] = {}
    for entry in catalog:
        for b_entry in entry.active_batches:
            catalog_by_batch[b_entry.batch_id] = (entry, b_entry)

    suppliers_by_batch: dict[str, set[str]] = {}
    for edge in trace_graph.edges:
        if edge.from_node.node_type == "SUPPLIER":
            suppliers_by_batch.setdefault(edge.batch_id, set()).add(edge.from_node.node_id)

    findings: list[RecallReferenceFinding] = []
    touched_local_batches: set[str] = set()

    def _quantify(batch_ids: list[str]) -> tuple[
        dict[str, str], dict[str, str], bool, list[AffectedFacilityStock], list[EvidenceReference]
    ]:
        conf_totals: dict[str, Decimal] = {}
        pot_totals: dict[str, Decimal] = {}
        unknown = False
        stocks: list[AffectedFacilityStock] = []
        refs: list[EvidenceReference] = []
        for bid in batch_ids:
            for edge in trace_graph.edges:
                if edge.batch_id == bid:
                    refs.extend(edge.evidence_refs)
            for conflict in trace_graph.conflicts:
                if bid in conflict.batch_ids:
                    refs.extend(conflict.evidence_refs)
                    unknown = True
            for bal in balances_by_batch.get(bid, []):
                refs.extend(bal.evidence_refs)
                stocks.append(
                    AffectedFacilityStock(
                        facility_id=bal.facility_id,
                        batch_id=bal.batch_id,
                        quantity_text=bal.quantity_text,
                        unit=bal.unit,
                        inventory_status=bal.status.value,
                        trace_status=bal.trace_status,
                        observed_at=bal.observed_at,
                    )
                )
                if bal.status == EvidenceStatus.CONFIRMED and bal.quantity_text and bal.unit:
                    conf_totals[bal.unit] = conf_totals.get(bal.unit, Decimal("0")) + (
                        parse_decimal_quantity(bal.quantity_text)
                    )
                elif bal.status == EvidenceStatus.POTENTIAL and bal.quantity_text and bal.unit:
                    pot_totals[bal.unit] = pot_totals.get(bal.unit, Decimal("0")) + (
                        parse_decimal_quantity(bal.quantity_text)
                    )
                else:
                    unknown = True
        return (
            {u: format_decimal_canonical(v) for u, v in sorted(conf_totals.items())},
            {u: format_decimal_canonical(v) for u, v in sorted(pot_totals.items())},
            unknown,
            stocks,
            refs,
        )

    for prod in recall_assessment.products:
        cat_prod = _match_catalog_product(prod, catalog)
        notice_expired = is_recall_notice_expired_or_terminated(
            prod, reference_date=reference_date
        )

        if not prod.candidate_lots:
            # Missing lot identifier in recall notice
            same_firm_batches: list[str] = []
            if cat_prod is not None:
                for bid in all_local_batches:
                    if suppliers_by_batch.get(bid, set()) & set(cat_prod.authorized_supplier_ids):
                        same_firm_batches.append(bid)
            refs = [prod.source_ref]
            if cat_prod and cat_prod.evidence_ref:
                refs.append(cat_prod.evidence_ref)
            findings.append(
                RecallReferenceFinding(
                    finding_id=f"{prod.evidence_id}:missing-lot",
                    subject_type="RECALL_PRODUCT_WITHOUT_LOT",
                    recall_number=prod.recall_number,
                    event_id=prod.event_id,
                    product_description=prod.product_description,
                    recalling_firm=prod.recalling_firm,
                    recall_classification=prod.classification,
                    reported_status=prod.reported_status,
                    lot_or_batch_id=None,
                    matched_local_batch_ids=same_firm_batches,
                    matched_catalog_product_id=cat_prod.product_id if cat_prod else None,
                    classification=(
                        "EXPIRED_OR_IRRELEVANT_REFERENCE"
                        if notice_expired
                        else "INSUFFICIENT_EVIDENCE"
                    ),
                    confidence=(
                        "EXPIRED_OR_TERMINATED" if notice_expired else "INSUFFICIENT_IDENTIFIERS"
                    ),
                    rule_id="R-MISSING-LOT-01",
                    eligible_for_containment_plan=False,
                    rationale=(
                        "Recall notice code_info does not specify an actionable lot/batch ID. "
                        "No batch match may be guessed; manual supplier/product review is required."
                    ),
                    supporting_evidence_refs=_dedup_refs(refs),
                )
            )
            continue

        for cand in prod.candidate_lots:
            lot = cand.lot_value
            exact_present = lot in all_local_batches
            claiming_products = products_by_exact_lot.get(lot, [])
            distinct_events = {p.event_id for p in claiming_products}
            has_trace_conflict = any(lot in c.batch_ids for c in trace_graph.conflicts)
            lot_balances = balances_by_batch.get(lot, [])
            has_inv_conflict = any(
                b.status in {EvidenceStatus.CONFLICTING, EvidenceStatus.UNRESOLVED}
                or b.trace_status in {"CONFLICTED", "UNRESOLVED"}
                for b in lot_balances
            )
            batch_cat_pair = catalog_by_batch.get(lot)
            batch_expired = bool(
                batch_cat_pair
                and batch_cat_pair[1].expiration_date
                and batch_cat_pair[1].expiration_date < reference_date
            )

            base_refs = [cand.evidence_ref]
            if cat_prod and cat_prod.evidence_ref:
                base_refs.append(cat_prod.evidence_ref)

            if notice_expired or batch_expired:
                if exact_present:
                    touched_local_batches.add(lot)
                conf_q, pot_q, unk, stocks, extra_refs = _quantify([lot] if exact_present else [])
                findings.append(
                    RecallReferenceFinding(
                        finding_id=f"{cand.candidate_id}:expired",
                        subject_type="RECALL_LOT_CANDIDATE",
                        recall_number=prod.recall_number,
                        event_id=prod.event_id,
                        product_description=prod.product_description,
                        recalling_firm=prod.recalling_firm,
                        recall_classification=prod.classification,
                        reported_status=prod.reported_status,
                        lot_or_batch_id=lot,
                        matched_local_batch_ids=[lot] if exact_present else [],
                        matched_catalog_product_id=cat_prod.product_id if cat_prod else None,
                        classification="EXPIRED_OR_IRRELEVANT_REFERENCE",
                        confidence="EXPIRED_OR_TERMINATED",
                        rule_id="R-EXPIRED-REF-01",
                        eligible_for_containment_plan=False,
                        confirmed_quantity_by_unit=conf_q,
                        potential_quantity_by_unit=pot_q,
                        unknown_quantity_present=unk,
                        affected_facilities=stocks,
                        rationale=(
                            "Recall notice is Terminated/closed or the referenced batch has "
                            "expired prior to the reference date; retained for audit history "
                            "and excluded from active containment planning."
                        ),
                        supporting_evidence_refs=_dedup_refs([*base_refs, *extra_refs]),
                    )
                )
                continue

            if exact_present:
                touched_local_batches.add(lot)
                conf_q, pot_q, unk, stocks, extra_refs = _quantify([lot])
                if len(distinct_events) > 1:
                    findings.append(
                        RecallReferenceFinding(
                            finding_id=f"{cand.candidate_id}:ambiguous",
                            subject_type="RECALL_LOT_CANDIDATE",
                            recall_number=prod.recall_number,
                            event_id=prod.event_id,
                            product_description=prod.product_description,
                            recalling_firm=prod.recalling_firm,
                            recall_classification=prod.classification,
                            reported_status=prod.reported_status,
                            lot_or_batch_id=lot,
                            matched_local_batch_ids=[lot],
                            matched_catalog_product_id=cat_prod.product_id if cat_prod else None,
                            classification="NEEDS_HUMAN_REVIEW",
                            confidence="AMBIGUOUS_MULTI_NOTICE",
                            rule_id="R-AMBIGUOUS-LOT-01",
                            eligible_for_containment_plan=False,
                            confirmed_quantity_by_unit=conf_q,
                            potential_quantity_by_unit=pot_q,
                            unknown_quantity_present=unk,
                            affected_facilities=stocks,
                            rationale=(
                                f"Exact lot {lot!r} is claimed by {len(distinct_events)} distinct "
                                "recall notices/products. Automatic hold generation is blocked "
                                "until a human reviewer resolves product/NDC identity."
                            ),
                            supporting_evidence_refs=_dedup_refs([*base_refs, *extra_refs]),
                        )
                    )
                    continue

                if has_trace_conflict or has_inv_conflict or unk:
                    findings.append(
                        RecallReferenceFinding(
                            finding_id=f"{cand.candidate_id}:conflict",
                            subject_type="RECALL_LOT_CANDIDATE",
                            recall_number=prod.recall_number,
                            event_id=prod.event_id,
                            product_description=prod.product_description,
                            recalling_firm=prod.recalling_firm,
                            recall_classification=prod.classification,
                            reported_status=prod.reported_status,
                            lot_or_batch_id=lot,
                            matched_local_batch_ids=[lot],
                            matched_catalog_product_id=cat_prod.product_id if cat_prod else None,
                            classification="NEEDS_HUMAN_REVIEW",
                            confidence="CONFLICTING_RECORDS",
                            rule_id="R-CONFLICT-01",
                            eligible_for_containment_plan=False,
                            confirmed_quantity_by_unit=conf_q,
                            potential_quantity_by_unit=pot_q,
                            unknown_quantity_present=True,
                            affected_facilities=stocks,
                            rationale=(
                                f"Exact lot {lot!r} has conflicting or unresolved trace/inventory "
                                "records; human reconciliation is required before containment."
                            ),
                            supporting_evidence_refs=_dedup_refs([*base_refs, *extra_refs]),
                        )
                    )
                    continue

                # Check catalog product + supplier corroboration when catalog is loaded
                supplier_corroborated = bool(
                    cat_prod is not None
                    and batch_cat_pair is not None
                    and batch_cat_pair[0].product_id == cat_prod.product_id
                    and (
                        suppliers_by_batch.get(lot, set())
                        & set(cat_prod.authorized_supplier_ids)
                    )
                )
                has_confirmed_stock = bool(conf_q) and not pot_q and not unk

                if supplier_corroborated and has_confirmed_stock:
                    findings.append(
                        RecallReferenceFinding(
                            finding_id=f"{cand.candidate_id}:confirmed-data",
                            subject_type="RECALL_LOT_CANDIDATE",
                            recall_number=prod.recall_number,
                            event_id=prod.event_id,
                            product_description=prod.product_description,
                            recalling_firm=prod.recalling_firm,
                            recall_classification=prod.classification,
                            reported_status=prod.reported_status,
                            lot_or_batch_id=lot,
                            matched_local_batch_ids=[lot],
                            matched_catalog_product_id=cat_prod.product_id if cat_prod else None,
                            classification="CONFIRMED_DATA_MATCH",
                            confidence="HIGH_CORROBORATED_DATA",
                            rule_id="R-EXACT-CORROBORATED-01",
                            eligible_for_containment_plan=True,
                            confirmed_quantity_by_unit=conf_q,
                            potential_quantity_by_unit=pot_q,
                            unknown_quantity_present=False,
                            affected_facilities=stocks,
                            rationale=(
                                f"Exact lot {lot!r} matches active recall notice, synthetic NDC "
                                "product catalog, authorized supplier receipt path, and confirmed "
                                "on-hand pharmacy inventory. Data match only — human review is "
                                "still mandatory before creating any hold."
                            ),
                            supporting_evidence_refs=_dedup_refs([*base_refs, *extra_refs]),
                        )
                    )
                else:
                    findings.append(
                        RecallReferenceFinding(
                            finding_id=f"{cand.candidate_id}:exact-lot-potential",
                            subject_type="RECALL_LOT_CANDIDATE",
                            recall_number=prod.recall_number,
                            event_id=prod.event_id,
                            product_description=prod.product_description,
                            recalling_firm=prod.recalling_firm,
                            recall_classification=prod.classification,
                            reported_status=prod.reported_status,
                            lot_or_batch_id=lot,
                            matched_local_batch_ids=[lot],
                            matched_catalog_product_id=cat_prod.product_id if cat_prod else None,
                            classification="POTENTIAL_MATCH",
                            confidence="MEDIUM_EXACT_LOT_ONLY",
                            rule_id="R-EXACT-LOT-ONLY-01",
                            eligible_for_containment_plan=has_confirmed_stock,
                            confirmed_quantity_by_unit=conf_q,
                            potential_quantity_by_unit=pot_q,
                            unknown_quantity_present=unk,
                            affected_facilities=stocks,
                            rationale=(
                                f"Exact lot {lot!r} appears in local supply-chain records without "
                                "independent NDC/catalog product corroboration; remains POTENTIAL "
                                "pending human product-identity verification."
                            ),
                            supporting_evidence_refs=_dedup_refs([*base_refs, *extra_refs]),
                        )
                    )
                continue

            # No exact match: check deterministic normalized / prefix near-matches
            norm_target = _norm_lot(lot)
            near_exact = [
                bid for bid in all_local_batches if bid != lot and _norm_lot(bid) == norm_target
            ]
            near_prefix = [
                bid
                for bid in all_local_batches
                if bid != lot
                and bid not in near_exact
                and len(norm_target) >= 5
                and (
                    _norm_lot(bid).startswith(norm_target)
                    or norm_target.startswith(_norm_lot(bid))
                )
            ]
            near_all = sorted(set(near_exact + near_prefix))
            if near_all:
                touched_local_batches.update(near_all)
                conf_q, pot_q, unk, stocks, extra_refs = _quantify(near_all)
                firm_corroborated = bool(
                    cat_prod
                    and any(
                        suppliers_by_batch.get(bid, set())
                        & set(cat_prod.authorized_supplier_ids)
                        for bid in near_all
                    )
                )
                findings.append(
                    RecallReferenceFinding(
                        finding_id=f"{cand.candidate_id}:partial",
                        subject_type="RECALL_LOT_CANDIDATE",
                        recall_number=prod.recall_number,
                        event_id=prod.event_id,
                        product_description=prod.product_description,
                        recalling_firm=prod.recalling_firm,
                        recall_classification=prod.classification,
                        reported_status=prod.reported_status,
                        lot_or_batch_id=lot,
                        matched_local_batch_ids=near_all,
                        matched_catalog_product_id=cat_prod.product_id if cat_prod else None,
                        classification="POTENTIAL_MATCH",
                        confidence=(
                            "MEDIUM_NORMALIZED_LOT_AND_FIRM"
                            if near_exact and firm_corroborated
                            else "LOW_PARTIAL_VARIANT"
                        ),
                        rule_id=(
                            "R-PARTIAL-CASE-DELIM-01" if near_exact else "R-PARTIAL-PREFIX-02"
                        ),
                        eligible_for_containment_plan=False,
                        confirmed_quantity_by_unit=conf_q,
                        potential_quantity_by_unit=pot_q,
                        unknown_quantity_present=unk,
                        affected_facilities=stocks,
                        rationale=(
                            f"No exact batch_id equals {lot!r}, but normalized/prefix variant(s) "
                            f"{near_all} exist in local records. Kept as POTENTIAL lead only and "
                            "excluded from automatic hold tasks without human verification."
                        ),
                        supporting_evidence_refs=_dedup_refs([*base_refs, *extra_refs]),
                    )
                )
            else:
                findings.append(
                    RecallReferenceFinding(
                        finding_id=f"{cand.candidate_id}:no-match",
                        subject_type="RECALL_LOT_CANDIDATE",
                        recall_number=prod.recall_number,
                        event_id=prod.event_id,
                        product_description=prod.product_description,
                        recalling_firm=prod.recalling_firm,
                        recall_classification=prod.classification,
                        reported_status=prod.reported_status,
                        lot_or_batch_id=lot,
                        matched_local_batch_ids=[],
                        matched_catalog_product_id=cat_prod.product_id if cat_prod else None,
                        classification="NO_MATCH",
                        confidence="NONE",
                        rule_id="R-NO-LOCAL-EVIDENCE-01",
                        eligible_for_containment_plan=False,
                        rationale=(
                            f"Recalled lot {lot!r} has no exact or partial match in the current "
                            "case snapshot. Absence of local records is not proof of global "
                            "absence or clinical safety."
                        ),
                        supporting_evidence_refs=_dedup_refs(base_refs),
                    )
                )

    # Also classify local inventory batches untouched by any recall candidate as NO_MATCH
    for bid in all_local_batches:
        if bid in touched_local_batches:
            continue
        conf_q, pot_q, unk, stocks, extra_refs = _quantify([bid])
        cat_pair = catalog_by_batch.get(bid)
        if cat_pair and cat_pair[0].evidence_ref:
            extra_refs.append(cat_pair[0].evidence_ref)
        findings.append(
            RecallReferenceFinding(
                finding_id=f"local-batch:{bid}:no-match",
                subject_type="LOCAL_BATCH",
                product_description=cat_pair[0].product_name if cat_pair else None,
                recalling_firm=cat_pair[0].manufacturer_name if cat_pair else None,
                lot_or_batch_id=bid,
                matched_local_batch_ids=[bid],
                matched_catalog_product_id=cat_pair[0].product_id if cat_pair else None,
                classification="NO_MATCH",
                confidence="NONE",
                rule_id="R-UNRELATED-LOCAL-STOCK-01",
                eligible_for_containment_plan=False,
                confirmed_quantity_by_unit=conf_q,
                potential_quantity_by_unit=pot_q,
                unknown_quantity_present=unk,
                affected_facilities=stocks,
                rationale=(
                    f"Local batch {bid!r} does not match any active or historical recall notice "
                    "in this case; excluded from containment planning."
                ),
                supporting_evidence_refs=_dedup_refs(extra_refs),
            )
        )

    counts: dict[str, int] = {}
    for item in findings:
        counts[item.classification] = counts.get(item.classification, 0) + 1

    payload = {
        "case_id": case_id,
        "engine_version": RECALL_REFERENCE_MATCHING_VERSION,
        "reference_date": reference_date,
        "evidence_snapshot_sha256": inventory_assessment.input_snapshot_sha256,
        "findings": [f.model_dump(mode="json") for f in findings],
        "summary_counts": dict(sorted(counts.items())),
    }
    return RecallReferenceAssessment(
        **payload,
        assessment_sha256=sha256_canonical_json(payload),
    )
