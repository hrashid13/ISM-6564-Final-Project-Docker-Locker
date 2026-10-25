import pytest
from pydantic import ValidationError

from docker_locker.models import Category, Decision, Finding, Ticket, make_issue_id


def test_issue_id_is_stable_and_path_normalised():
    a = make_issue_id("src/Orders.cs", 42, "csharp.hardcoded-secret")
    assert a == make_issue_id("src\\Orders.cs", 42, "csharp.hardcoded-secret")
    assert a != make_issue_id("src/Orders.cs", 43, "csharp.hardcoded-secret")
    assert len(a) == 10


def test_finding_issue_id_matches_helper():
    f = Finding(file_path="a.cs", line_number=3, semgrep_rule_id="r1",
                code_snippet="var x = 1;", triage_reason="real")
    assert f.issue_id == make_issue_id("a.cs", 3, "r1")


def _draft(**over):
    base = dict(issue_id="abc", file_path="a.cs", line_number=1, category=Category.SECURITY,
                triage_decision=Decision.DRAFT_TICKET, guideline_citation="SEC-001",
                citation_quote="never hardcode secrets", ticket_description="Hardcoded key.")
    base.update(over)
    return Ticket(**base)


def test_valid_draft_ticket():
    assert _draft().guideline_citation == "SEC-001"


@pytest.mark.parametrize("missing", ["category", "guideline_citation", "citation_quote"])
def test_draft_without_grounding_is_rejected(missing):
    with pytest.raises(ValidationError):
        _draft(**{missing: None if missing == "category" else ""})


def test_ignore_needs_no_citation_or_category():
    t = Ticket(issue_id="abc", file_path="a.cs", line_number=1,
               triage_decision=Decision.IGNORE_FALSE_POSITIVE,
               ticket_description="Mock secret in a test file.")
    assert t.category is None


def test_extra_fields_are_rejected():
    with pytest.raises(ValidationError):
        _draft(approved=True)


def test_bad_line_number_rejected():
    with pytest.raises(ValidationError):
        _draft(line_number=0)
