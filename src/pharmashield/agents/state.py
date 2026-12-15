"""Typed workflow state and constrained model-output contracts."""

from __future__ import annotations

from typing import Any, Literal, TypedDict

from pydantic import BaseModel, ConfigDict, Field, field_validator

from pharmashield.retrieval.contracts import RetrievedEvidence


class CandidateFinding(BaseModel):
    """A model-suggested finding that can never claim deterministic confirmation."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    statement: str
    status: Literal["POTENTIAL", "MISSING", "UNRESOLVED"]
    evidence_ids: list[str] = Field(
        ...,
        description=(
            "Non-empty list of evidence_id strings from evidence_candidates supporting "
            "this finding. Put observations without an evidence_id in evidence_gaps."
        ),
        json_schema_extra={"minItems": 1},
    )

    @property
    def authoritative_statement(self) -> str:
        """Render status, never model prose, as the authoritative conclusion."""
        return {
            "POTENTIAL": "Potential finding. Qualified human review is required.",
            "MISSING": "Evidence gap. Missing information does not establish safety.",
            "UNRESOLVED": "Unresolved finding. Further evidence and human review are required.",
        }[self.status]

    @field_validator("statement")
    @classmethod
    def _statement_required(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("finding statement must not be empty.")
        return value.strip()

    @field_validator("evidence_ids")
    @classmethod
    def _unique_evidence_ids(cls, value: list[str]) -> list[str]:
        cleaned = [item.strip() for item in value if item.strip()]
        if not cleaned:
            raise ValueError("each candidate finding must cite at least one evidence ID.")
        if len(cleaned) != len(set(cleaned)):
            raise ValueError("finding evidence_ids must be unique.")
        return cleaned


class AgentAnalysis(BaseModel):
    """Strict, non-authoritative analysis returned by the local language model."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    summary: str
    findings: list[CandidateFinding] = Field(default_factory=list)
    evidence_gaps: list[str] = Field(default_factory=list)
    conflicts_to_review: list[str] = Field(default_factory=list)

    @field_validator("summary")
    @classmethod
    def _summary_required(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("analysis summary must not be empty.")
        return value.strip()


class InvestigationState(TypedDict, total=False):
    """LangGraph state schema; only plain JSON-compatible values cross node boundaries."""

    case_id: str
    investigation_id: str
    thread_id: str
    objective: str
    status: str
    source_document_ids: list[str]
    evidence_record_ids: list[str]
    current_queries: list[str]
    retrieval_queries: list[str]
    retrieved_evidence: list[dict[str, Any]]
    replan_round: int
    max_replanning_rounds: int
    agent_analysis: dict[str, Any] | None
    deterministic_assessments: dict[str, Any]
    evidence_gaps: list[str]
    conflicts: list[str]
    replan_queries: list[str]
    errors: list[str]
    stage_history: list[str]


class InvestigationSnapshot(BaseModel):
    """Validated JSON snapshot persisted through the existing investigations repository."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    case_id: str
    investigation_id: str
    thread_id: str
    objective: str
    status: Literal[
        "INITIALIZED",
        "INVESTIGATING",
        "NEEDS_REVIEW",
        "COMPLETED",
        "FAILED",
    ]
    source_document_ids: list[str] = Field(default_factory=list)
    evidence_record_ids: list[str] = Field(default_factory=list)
    current_queries: list[str] = Field(default_factory=list)
    retrieval_queries: list[str] = Field(default_factory=list)
    retrieved_evidence: list[RetrievedEvidence] = Field(default_factory=list)
    replan_round: int = Field(default=0, ge=0, le=2)
    max_replanning_rounds: int = Field(default=2, ge=0, le=2)
    agent_analysis: AgentAnalysis | None = None
    deterministic_assessments: dict[str, Any] = Field(default_factory=dict)
    evidence_gaps: list[str] = Field(default_factory=list)
    conflicts: list[str] = Field(default_factory=list)
    replan_queries: list[str] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
    stage_history: list[str] = Field(default_factory=list)
