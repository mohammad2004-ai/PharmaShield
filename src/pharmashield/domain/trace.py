"""Evidence-backed deterministic supply-chain relationship extraction and traversal.

Only explicit normalized relationships are accepted. Retrieval candidates, fuzzy matches,
and model-generated edges must never be passed off as confirmed supply-chain paths.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from pharmashield.domain.enums import EvidenceStatus
from pharmashield.domain.models import EvidenceRecord, EvidenceReference, SourceDocumentRecord
from pharmashield.domain.quantities import to_storage_quantity_pair
from pharmashield.domain.utils import canonical_json_dumps, parse_json_object_or_array
from pharmashield.exceptions import DataValidationError

TRACE_ENGINE_VERSION = "pharmashield-explicit-edge-trace/1.0"

NodeType = Literal["SUPPLIER", "FACILITY"]
RelationshipType = Literal["RECEIPT", "TRANSFER", "DISTRIBUTION"]
PathStatus = Literal["CONFIRMED", "POTENTIAL"]
TraceStatus = Literal["CONFIRMED", "POTENTIAL", "CONFLICTED", "UNRESOLVED", "NOT_FOUND"]

_RECORD_TYPE_TO_RELATIONSHIP: dict[str, RelationshipType] = {
    "receipt": "RECEIPT",
    "transfer": "TRANSFER",
    "stock_movement": "TRANSFER",
    "distribution": "DISTRIBUTION",
}


def _clean_identifier(value: object, *, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise DataValidationError(f"{field_name} must be a non-empty string.")
    return value.strip()


def _reference_sort_key(reference: EvidenceReference) -> tuple[str, ...]:
    return (
        reference.evidence_id,
        reference.document_id or "",
        reference.record_type,
        reference.source_label,
        reference.locator,
        reference.content_sha256,
    )


def _unique_references(
    references: Iterable[EvidenceReference],
) -> list[EvidenceReference]:
    unique = {
        canonical_json_dumps(reference.model_dump(mode="json")): reference
        for reference in references
    }
    return sorted(unique.values(), key=_reference_sort_key)


class TraceNode(BaseModel):
    """A typed supply-chain node. Pharmacy sites use FACILITY with their facility ID."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    node_type: NodeType
    node_id: str

    @field_validator("node_id")
    @classmethod
    def _non_empty_node_id(cls, value: str) -> str:
        return _clean_identifier(value, field_name="node_id")


class TraceEdge(BaseModel):
    """One source-backed explicit relationship for one batch/lot."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    relationship_id: str
    relationship_type: RelationshipType
    batch_id: str
    from_node: TraceNode
    to_node: TraceNode
    status: EvidenceStatus
    quantity_text: str | None = None
    unit: str | None = None
    evidence_refs: list[EvidenceReference] = Field(min_length=1)

    @field_validator("relationship_id", "batch_id")
    @classmethod
    def _non_empty_ids(cls, value: str, info: Any) -> str:
        return _clean_identifier(value, field_name=info.field_name)

    @model_validator(mode="before")
    @classmethod
    def _normalize_quantity_pair(cls, data: Any) -> Any:
        if isinstance(data, dict):
            quantity_text, unit = to_storage_quantity_pair(
                data.get("quantity_text"),
                data.get("unit"),
            )
            normalized = dict(data)
            normalized["quantity_text"] = quantity_text
            normalized["unit"] = unit
            return normalized
        return data

    @model_validator(mode="after")
    def _validate_relationship_endpoints(self) -> TraceEdge:
        if self.from_node == self.to_node:
            raise DataValidationError("A supply-chain relationship cannot point to itself.")
        if self.relationship_type == "RECEIPT":
            valid_direction = (
                self.from_node.node_type == "SUPPLIER"
                and self.to_node.node_type == "FACILITY"
            )
        else:
            valid_direction = (
                self.from_node.node_type == "FACILITY"
                and self.to_node.node_type == "FACILITY"
            )
        if not valid_direction:
            raise DataValidationError(
                f"Invalid endpoints for relationship_type={self.relationship_type}: "
                f"{self.from_node.node_type} -> {self.to_node.node_type}."
            )
        return self


class TraceExtractionIssue(BaseModel):
    """An explicit relationship candidate rejected during source-backed extraction."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    evidence_id: str
    batch_id: str | None = None
    relationship_id: str | None = None
    reason: str


class TraceConflict(BaseModel):
    """Multiple source records with the same relationship ID disagree."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    relationship_id: str
    batch_ids: list[str]
    evidence_refs: list[EvidenceReference] = Field(min_length=1)
    reason: str


class TraceUnresolvedRelationship(BaseModel):
    """A relationship exists in a source record but is not confirmed or potential."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    relationship_id: str
    batch_id: str
    status: Literal["MISSING", "UNRESOLVED"]
    evidence_refs: list[EvidenceReference] = Field(min_length=1)


class TraceGraph(BaseModel):
    """Validated graph projection derived from persisted, source-backed evidence rows."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    case_id: str
    engine_version: str = TRACE_ENGINE_VERSION

    @field_validator("case_id")
    @classmethod
    def _non_empty_case_id(cls, value: str) -> str:
        return _clean_identifier(value, field_name="case_id")
    edges: list[TraceEdge] = Field(default_factory=list)
    conflicts: list[TraceConflict] = Field(default_factory=list)
    unresolved_relationships: list[TraceUnresolvedRelationship] = Field(default_factory=list)
    extraction_issues: list[TraceExtractionIssue] = Field(default_factory=list)


class TracePath(BaseModel):
    """One simple path between the requested source and destination nodes."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    status: PathStatus
    nodes: list[TraceNode] = Field(min_length=2)
    edges: list[TraceEdge] = Field(min_length=1)
    evidence_refs: list[EvidenceReference] = Field(min_length=1)

    @model_validator(mode="after")
    def _validate_path_shape(self) -> TracePath:
        if len(self.nodes) != len(self.edges) + 1:
            raise DataValidationError("A trace path must contain exactly one more node than edge.")
        for index, edge in enumerate(self.edges):
            if edge.from_node != self.nodes[index] or edge.to_node != self.nodes[index + 1]:
                raise DataValidationError("Trace path edge endpoints do not match ordered nodes.")
        expected_status = (
            "CONFIRMED"
            if all(edge.status == EvidenceStatus.CONFIRMED for edge in self.edges)
            else "POTENTIAL"
        )
        if self.status != expected_status:
            raise DataValidationError("Trace path status does not match its edge certainty.")
        return self


class TraceResult(BaseModel):
    """Trace query result with certainty-separated paths and explicit gaps."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    case_id: str
    engine_version: str = TRACE_ENGINE_VERSION
    batch_id: str
    source_node: TraceNode
    target_node: TraceNode
    status: TraceStatus
    confirmed_paths: list[TracePath] = Field(default_factory=list)
    potential_paths: list[TracePath] = Field(default_factory=list)
    conflicts: list[TraceConflict] = Field(default_factory=list)
    unresolved_relationships: list[TraceUnresolvedRelationship] = Field(default_factory=list)
    extraction_issues: list[TraceExtractionIssue] = Field(default_factory=list)
    truncated: bool = False


def _edge_signature(edge: TraceEdge) -> tuple[str, ...]:
    return (
        edge.relationship_type,
        edge.batch_id,
        edge.from_node.node_type,
        edge.from_node.node_id,
        edge.to_node.node_type,
        edge.to_node.node_id,
        edge.quantity_text or "",
        edge.unit or "",
    )


def build_trace_graph(
    evidence_records: Iterable[EvidenceRecord],
    source_documents: Iterable[SourceDocumentRecord],
    *,
    case_id: str,
) -> TraceGraph:
    """Extract explicit relationships from persisted source-backed evidence records.

    Normalized payload contract:
      relationship_id, relationship_type, batch_id,
      from_node_type, from_node_id, to_node_type, to_node_id, status,
      optional quantity_text + unit.

    receipt records must describe SUPPLIER -> FACILITY relationships.
    transfer/stock_movement and distribution records must describe
    FACILITY -> FACILITY relationships. Every accepted row must bind to a same-case
    source document and its exact filename, locator, and SHA-256.
    """
    cleaned_case_id = _clean_identifier(case_id, field_name="case_id")
    documents = list(source_documents)
    records = list(evidence_records)
    documents_by_id: dict[str, SourceDocumentRecord] = {}
    evidence_ids: set[str] = set()

    for document in documents:
        if document.case_id != cleaned_case_id:
            raise DataValidationError(
                f"Source document {document.document_id!r} does not belong to "
                f"requested case {cleaned_case_id!r}."
            )
        if document.document_id in documents_by_id:
            raise DataValidationError(
                f"Duplicate source document ID in trace input: {document.document_id!r}."
            )
        documents_by_id[document.document_id] = document

    raw_edges: list[TraceEdge] = []
    issues: list[TraceExtractionIssue] = []

    for evidence in records:
        if evidence.case_id != cleaned_case_id:
            raise DataValidationError(
                f"Evidence record {evidence.evidence_id!r} does not belong to "
                f"requested case {cleaned_case_id!r}."
            )
        if evidence.evidence_id in evidence_ids:
            raise DataValidationError(
                f"Duplicate evidence ID in trace input: {evidence.evidence_id!r}."
            )
        evidence_ids.add(evidence.evidence_id)

        expected_type = _RECORD_TYPE_TO_RELATIONSHIP.get(evidence.record_type.strip().lower())
        if expected_type is None:
            continue

        normalized: dict[str, Any] = {}
        relationship_id: str | None = None
        batch_id: str | None = None
        try:
            raw_payload = parse_json_object_or_array(
                evidence.normalized_payload_json,
                field_name=f"evidence[{evidence.evidence_id}].normalized_payload_json",
            )
            if not isinstance(raw_payload, dict):
                raise DataValidationError("Normalized relationship payload must be a JSON object.")
            normalized = raw_payload
            relationship_id = _clean_identifier(
                normalized.get("relationship_id"), field_name="relationship_id"
            )
            batch_id = _clean_identifier(normalized.get("batch_id"), field_name="batch_id")

            relationship_type = normalized.get("relationship_type")
            if relationship_type != expected_type:
                raise DataValidationError(
                    f"record_type={evidence.record_type!r} requires "
                    f"relationship_type={expected_type!r}."
                )

            if evidence.document_id is None:
                raise DataValidationError(
                    "Relationship evidence is not bound to a source document."
                )
            document = documents_by_id.get(evidence.document_id)
            if document is None or document.case_id != evidence.case_id:
                raise DataValidationError(
                    "Relationship source document is missing or belongs to another case."
                )

            provenance = parse_json_object_or_array(
                evidence.provenance_json,
                field_name=f"evidence[{evidence.evidence_id}].provenance_json",
            )
            if not isinstance(provenance, dict):
                raise DataValidationError("Relationship provenance must be a JSON object.")
            source_label = _clean_identifier(
                provenance.get("source_label"),
                field_name="provenance.source_label",
            )
            locator = _clean_identifier(
                provenance.get("locator"),
                field_name="provenance.locator",
            )
            if source_label != document.filename:
                raise DataValidationError(
                    "Relationship source_label does not match source document filename."
                )

            reference = EvidenceReference(
                evidence_id=evidence.evidence_id,
                document_id=document.document_id,
                record_type=evidence.record_type,
                source_label=source_label,
                locator=locator,
                content_sha256=document.sha256,
            )
            edge = TraceEdge(
                relationship_id=relationship_id,
                relationship_type=relationship_type,
                batch_id=batch_id,
                from_node={
                    "node_type": normalized.get("from_node_type"),
                    "node_id": normalized.get("from_node_id"),
                },
                to_node={
                    "node_type": normalized.get("to_node_type"),
                    "node_id": normalized.get("to_node_id"),
                },
                status=normalized.get("status"),
                quantity_text=normalized.get("quantity_text"),
                unit=normalized.get("unit"),
                evidence_refs=[reference],
            )
            raw_edges.append(edge)
        except (DataValidationError, ValidationError, ValueError, TypeError) as exc:
            issues.append(
                TraceExtractionIssue(
                    evidence_id=evidence.evidence_id,
                    batch_id=batch_id,
                    relationship_id=relationship_id,
                    reason=str(exc),
                )
            )

    grouped: dict[str, list[TraceEdge]] = defaultdict(list)
    for edge in raw_edges:
        grouped[edge.relationship_id].append(edge)

    accepted_edges: list[TraceEdge] = []
    conflicts: list[TraceConflict] = []
    unresolved: list[TraceUnresolvedRelationship] = []

    for relationship_id, members in sorted(grouped.items()):
        signatures = {_edge_signature(edge) for edge in members}
        all_refs = _unique_references(
            reference for edge in members for reference in edge.evidence_refs
        )
        batch_ids = sorted({edge.batch_id for edge in members})

        if len(signatures) != 1:
            conflicts.append(
                TraceConflict(
                    relationship_id=relationship_id,
                    batch_ids=batch_ids,
                    evidence_refs=all_refs,
                    reason=(
                        "Source records sharing this relationship_id disagree on batch, "
                        "relationship, endpoints, or quantity/unit."
                    ),
                )
            )
            continue

        statuses = {edge.status for edge in members}
        representative = members[0]
        if EvidenceStatus.CONFLICTING in statuses:
            conflicts.append(
                TraceConflict(
                    relationship_id=relationship_id,
                    batch_ids=batch_ids,
                    evidence_refs=all_refs,
                    reason=(
                        "At least one source record classifies this relationship as CONFLICTING."
                    ),
                )
            )
            continue

        if EvidenceStatus.MISSING in statuses or EvidenceStatus.UNRESOLVED in statuses:
            unresolved_status: Literal["MISSING", "UNRESOLVED"] = (
                "MISSING"
                if EvidenceStatus.MISSING in statuses
                else "UNRESOLVED"
            )
            unresolved.append(
                TraceUnresolvedRelationship(
                    relationship_id=relationship_id,
                    batch_id=representative.batch_id,
                    status=unresolved_status,
                    evidence_refs=all_refs,
                )
            )
            continue

        combined_status = (
            EvidenceStatus.POTENTIAL
            if EvidenceStatus.POTENTIAL in statuses
            else EvidenceStatus.CONFIRMED
        )
        accepted_edges.append(
            representative.model_copy(
                update={
                    "status": combined_status,
                    "evidence_refs": all_refs,
                }
            )
        )

    accepted_edges.sort(
        key=lambda edge: (
            edge.batch_id,
            edge.from_node.node_type,
            edge.from_node.node_id,
            edge.to_node.node_type,
            edge.to_node.node_id,
            edge.relationship_id,
        )
    )
    return TraceGraph(
        case_id=cleaned_case_id,
        edges=accepted_edges,
        conflicts=conflicts,
        unresolved_relationships=unresolved,
        extraction_issues=issues,
    )


def trace_batch(
    graph: TraceGraph,
    *,
    batch_id: str,
    source_node: TraceNode,
    target_node: TraceNode,
    max_depth: int = 16,
    max_paths: int = 100,
) -> TraceResult:
    """Find deterministic simple paths for one batch using only accepted explicit edges.

    CONFIRMED paths contain only CONFIRMED edges. Paths containing any POTENTIAL edge
    are returned separately and are never promoted to confirmed. Conflicting, missing,
    unresolved, malformed, cross-case, or unreferenced records are never traversed.
    """
    cleaned_batch_id = _clean_identifier(batch_id, field_name="batch_id")
    if source_node == target_node:
        raise DataValidationError("source_node and target_node must be different.")
    if max_depth < 1 or max_depth > 128:
        raise DataValidationError("max_depth must be between 1 and 128.")
    if max_paths < 1 or max_paths > 10_000:
        raise DataValidationError("max_paths must be between 1 and 10000.")

    adjacency: dict[TraceNode, list[TraceEdge]] = defaultdict(list)
    for edge in graph.edges:
        if edge.batch_id == cleaned_batch_id and edge.status in {
            EvidenceStatus.CONFIRMED,
            EvidenceStatus.POTENTIAL,
        }:
            adjacency[edge.from_node].append(edge)

    for edges in adjacency.values():
        edges.sort(
            key=lambda edge: (
                edge.to_node.node_type,
                edge.to_node.node_id,
                edge.relationship_id,
            )
        )

    confirmed_paths: list[TracePath] = []
    potential_paths: list[TracePath] = []
    truncated = False

    def record_path(nodes: list[TraceNode], path_edges: list[TraceEdge]) -> None:
        nonlocal truncated
        is_confirmed = all(
            edge.status == EvidenceStatus.CONFIRMED for edge in path_edges
        )
        destination = confirmed_paths if is_confirmed else potential_paths
        if len(confirmed_paths) + len(potential_paths) >= max_paths:
            truncated = True
            return
        destination.append(
            TracePath(
                status="CONFIRMED" if is_confirmed else "POTENTIAL",
                nodes=list(nodes),
                edges=list(path_edges),
                evidence_refs=_unique_references(
                    reference
                    for edge in path_edges
                    for reference in edge.evidence_refs
                ),
            )
        )

    def walk(
        current: TraceNode,
        nodes: list[TraceNode],
        path_edges: list[TraceEdge],
        visited: set[TraceNode],
    ) -> None:
        nonlocal truncated
        if truncated:
            return
        if len(path_edges) >= max_depth:
            if any(edge.to_node not in visited for edge in adjacency.get(current, [])):
                truncated = True
            return

        for edge in adjacency.get(current, []):
            next_node = edge.to_node
            if next_node in visited:
                continue
            next_nodes = [*nodes, next_node]
            next_edges = [*path_edges, edge]
            if next_node == target_node:
                record_path(next_nodes, next_edges)
                if truncated:
                    return
                continue
            walk(next_node, next_nodes, next_edges, visited | {next_node})
            if truncated:
                return

    walk(source_node, [source_node], [], {source_node})

    confirmed_paths.sort(
        key=lambda path: tuple(edge.relationship_id for edge in path.edges)
    )
    potential_paths.sort(
        key=lambda path: tuple(edge.relationship_id for edge in path.edges)
    )

    relevant_conflicts = [
        conflict
        for conflict in graph.conflicts
        if cleaned_batch_id in conflict.batch_ids
    ]
    relevant_unresolved = [
        relationship
        for relationship in graph.unresolved_relationships
        if relationship.batch_id == cleaned_batch_id
    ]
    relevant_issues = [
        issue
        for issue in graph.extraction_issues
        if issue.batch_id in (None, cleaned_batch_id)
    ]

    if confirmed_paths:
        status: TraceStatus = "CONFIRMED"
    elif potential_paths:
        status = "POTENTIAL"
    elif relevant_conflicts:
        status = "CONFLICTED"
    elif relevant_unresolved or relevant_issues:
        status = "UNRESOLVED"
    else:
        status = "NOT_FOUND"

    return TraceResult(
        case_id=graph.case_id,
        batch_id=cleaned_batch_id,
        source_node=source_node,
        target_node=target_node,
        status=status,
        confirmed_paths=confirmed_paths,
        potential_paths=potential_paths,
        conflicts=relevant_conflicts,
        unresolved_relationships=relevant_unresolved,
        extraction_issues=relevant_issues,
        truncated=truncated,
    )
