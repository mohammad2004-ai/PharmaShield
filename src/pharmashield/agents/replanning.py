"""Bounded, query-only replanning policy for investigation workflows."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field, field_validator


class ReplanSuggestion(BaseModel):
    """Model output limited to new retrieval queries, never operational actions."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    reason: str
    queries: list[str] = Field(default_factory=list, max_length=3)

    @field_validator("reason")
    @classmethod
    def _reason_required(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("replanning reason must not be empty.")
        return value.strip()

    @field_validator("queries")
    @classmethod
    def _normalize_queries(cls, value: list[str]) -> list[str]:
        cleaned = [item.strip() for item in value if item.strip()]
        if len(cleaned) != len(set(cleaned)):
            raise ValueError("replanning queries must be unique.")
        return cleaned


class ReplanningPolicy:
    """Pure policy that caps rounds and accepted query count."""

    def __init__(self, *, max_rounds: int = 2, max_queries_per_round: int = 3) -> None:
        if isinstance(max_rounds, bool) or not 0 <= max_rounds <= 2:
            raise ValueError("max_rounds must be between 0 and 2.")
        if isinstance(max_queries_per_round, bool) or not 1 <= max_queries_per_round <= 3:
            raise ValueError("max_queries_per_round must be between 1 and 3.")
        self.max_rounds = max_rounds
        self.max_queries_per_round = max_queries_per_round

    def should_replan(self, *, round_number: int, evidence_gaps: list[str]) -> bool:
        """Return true only while a concrete gap exists and the round budget remains."""
        return (
            0 <= round_number < self.max_rounds
            and any(isinstance(gap, str) and gap.strip() for gap in evidence_gaps)
        )

    def accept_queries(
        self,
        *,
        current_queries: list[str],
        suggested_queries: list[str],
    ) -> list[str]:
        """Deduplicate and bound query text; no suggestion is treated as a fact or action."""
        seen = {item.strip().casefold() for item in current_queries if item.strip()}
        accepted: list[str] = []
        for query in suggested_queries:
            candidate = query.strip()
            normalized = candidate.casefold()
            if not candidate or normalized in seen:
                continue
            seen.add(normalized)
            accepted.append(candidate)
            if len(accepted) >= self.max_queries_per_round:
                break
        return accepted
