"""Tests for the bounded query-only replanning policy."""

import pytest

from pharmashield.agents.replanning import ReplanningPolicy, ReplanSuggestion
from pharmashield.agents.state import AgentAnalysis, CandidateFinding


def test_replanning_never_exceeds_two_rounds() -> None:
    policy = ReplanningPolicy(max_rounds=2)
    assert policy.should_replan(round_number=0, evidence_gaps=["missing receipt"])
    assert policy.should_replan(round_number=1, evidence_gaps=["missing receipt"])
    assert not policy.should_replan(round_number=2, evidence_gaps=["missing receipt"])
    assert not policy.should_replan(round_number=0, evidence_gaps=[])


def test_replanning_queries_are_deduplicated_and_bounded() -> None:
    policy = ReplanningPolicy(max_rounds=2, max_queries_per_round=2)
    accepted = policy.accept_queries(
        current_queries=["Original query"],
        suggested_queries=[
            "original QUERY",
            "Find receipt for batch LOT-1",
            "Find inventory for facility A",
            "Another query",
        ],
    )
    assert accepted == ["Find receipt for batch LOT-1", "Find inventory for facility A"]


def test_model_cannot_suggest_more_than_three_queries() -> None:
    with pytest.raises(ValueError):
        ReplanSuggestion(
            reason="Need more source evidence",
            queries=["one", "two", "three", "four"],
        )

def test_model_findings_require_evidence_and_cannot_be_confirmed() -> None:
    with pytest.raises(ValueError, match="must cite"):
        CandidateFinding(
            statement="A potential relationship needs review",
            status="POTENTIAL",
            evidence_ids=[],
        )
    with pytest.raises(ValueError):
        CandidateFinding(
            statement="A relationship was confirmed",
            status="CONFIRMED",
            evidence_ids=["ev-1"],
        )


def test_agent_analysis_json_schema_enforces_required_non_empty_evidence_ids() -> None:
    schema = AgentAnalysis.model_json_schema()
    finding_schema = schema["$defs"]["CandidateFinding"]
    assert "evidence_ids" in finding_schema["required"]
    assert finding_schema["properties"]["evidence_ids"]["minItems"] == 1

