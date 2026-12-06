"""Tests for the bounded query-only replanning policy."""

import pytest

from pharmashield.agents.replanning import ReplanningPolicy, ReplanSuggestion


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
