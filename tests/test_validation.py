import json

from docker_locker.audit import AuditLog
from docker_locker.validation import check_citation, get_valid_ticket, parse_ticket, ContractError

import pytest

RULES = {"SEC-001": "Never hardcode credentials.\nSecrets must come from configuration or a vault."}


def ticket_json(**over):
    base = dict(issue_id="abc", file_path="a.cs", line_number=7, category="SECURITY",
                triage_decision="DRAFT_TICKET", guideline_citation="SEC-001",
                citation_quote="Never hardcode credentials.", ticket_description="Hardcoded key.")
    base.update(over)
    return json.dumps(base)


def scripted(*answers):
    seen = []

    def ask(error):
        seen.append(error)
        return answers[min(len(seen) - 1, len(answers) - 1)]

    ask.seen = seen
    return ask


def test_valid_answer_passes_first_time():
    audit = AuditLog()
    ask = scripted(ticket_json())
    t = get_valid_ticket(ask, RULES, audit)
    assert t is not None and ask.seen == [None]
    assert audit.of_type("contract_ok")


def test_markdown_fenced_json_is_accepted():
    assert parse_ticket("```json\n" + ticket_json() + "\n```").line_number == 7


def test_bad_json_retries_once_then_succeeds():
    audit = AuditLog()
    ask = scripted("not json at all", ticket_json())
    assert get_valid_ticket(ask, RULES, audit) is not None
    assert len(ask.seen) == 2 and "not valid JSON" in ask.seen[1]  # retry carries the error


def test_bad_json_twice_fails_closed_and_logs():
    audit = AuditLog()
    ask = scripted("nope", "still nope")
    assert get_valid_ticket(ask, RULES, audit, issue_id="abc") is None
    assert len(ask.seen) == 2  # exactly one retry, never a loop
    assert len(audit.of_type("contract_invalid")) == 2
    assert audit.of_type("fail_closed")[0]["issue_id"] == "abc"


def test_schema_violation_fails_closed():
    audit = AuditLog()
    ask = scripted(ticket_json(line_number=-1))
    assert get_valid_ticket(ask, RULES, audit) is None


def test_citation_to_unretrieved_rule_is_rejected():
    with pytest.raises(ContractError, match="not among the retrieved"):
        check_citation(parse_ticket(ticket_json(guideline_citation="SEC-999")), RULES)


def test_fabricated_quote_is_rejected():
    t = parse_ticket(ticket_json(citation_quote="Always ship secrets in source control."))
    with pytest.raises(ContractError, match="does not appear"):
        check_citation(t, RULES)


def test_quote_survives_whitespace_and_case_differences():
    t = parse_ticket(ticket_json(citation_quote="secrets must come from   configuration or a vault"))
    check_citation(t, RULES)


def test_ignore_skips_citation_check():
    t = parse_ticket(json.dumps(dict(issue_id="abc", file_path="a.cs", line_number=1,
                                     triage_decision="IGNORE_FALSE_POSITIVE",
                                     ticket_description="No matching rule.")))
    check_citation(t, {})
