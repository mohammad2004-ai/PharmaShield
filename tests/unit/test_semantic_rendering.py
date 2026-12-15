"""Model prose never becomes an authoritative pharmaceutical conclusion."""
import pytest
from pydantic import ValidationError

from pharmashield.agents.state import CandidateFinding


@pytest.mark.parametrize("statement", [
    "The supplier receipt is confirmed.", "This is NOT confirmed.",
    "CONFIRMED SAFE", "The batch has unquestionably been verified as harmless.",
    "لم يتم تأكيد سلامة الدواء", "Confirmed despite status POTENTIAL",
    "<script>alert('confirmed')</script>",
])
@pytest.mark.parametrize("status", ["POTENTIAL", "MISSING", "UNRESOLVED"])
def test_untrusted_wording_cannot_override_typed_status(statement, status):
    finding = CandidateFinding(statement=statement, status=status, evidence_ids=["trusted-id"])
    rendered = finding.authoritative_statement
    assert statement not in rendered
    assert "confirmed" not in rendered.lower()
    assert finding.status == status
    assert finding.evidence_ids == ["trusted-id"]
    assert "review" in rendered.lower() or "gap" in rendered.lower()


@pytest.mark.parametrize("payload", [
    {"statement": "x", "status": "CONFIRMED", "evidence_ids": ["id"]},
    {"statement": "x", "status": "potential", "evidence_ids": ["id"]},
    {"statement": "x", "status": "POTENTIAL", "evidence_ids": []},
    {"statement": "x", "status": "POTENTIAL", "evidence_ids": ["id", "id"]},
    {"statement": " ", "status": "POTENTIAL", "evidence_ids": ["id"]},
    {"statement": "x", "status": "POTENTIAL", "evidence_ids": ["id"], "confirmed": True},
])
def test_malformed_or_privilege_promoting_findings_rejected(payload):
    with pytest.raises(ValidationError):
        CandidateFinding.model_validate(payload)
