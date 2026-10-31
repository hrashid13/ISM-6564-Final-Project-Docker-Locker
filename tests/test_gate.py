"""The human gate: fails closed, signs exactly what it showed, and is the only writer."""
from pathlib import Path

import pytest

from docker_locker.approval import verify
from docker_locker.audit import AuditLog
from docker_locker.gate import ApprovalGate, render_approval_screen
from docker_locker.models import Category, Decision, Finding, Ticket, make_issue_id
from docker_locker.toolguard import AllowListedToolClient

ROOT = Path(__file__).resolve().parent.parent
FILE = "contoso-sample-C#-files/UserRepository.cs"


class FakeWrite:
    def __init__(self, reply=None):
        self.calls = []
        self.reply = reply or {"status": "written", "path": "simulated_tickets/x.md"}

    def list_tools(self):
        return [{"name": "write_issue", "description": "", "input_schema": {}}]

    def call_tool(self, name, arguments):
        self.calls.append((name, arguments))
        return self.reply


def ticket(**kw):
    base = dict(issue_id=make_issue_id(FILE, 11, "SEC-002-SQL-INJECTION"), file_path=FILE, line_number=11,
                category=Category.SECURITY, triage_decision=Decision.DRAFT_TICKET,
                guideline_citation="SEC-002", citation_quote="String concatenation ... is strictly forbidden.",
                ticket_description="userId concatenated into SQL.", proposed_csharp_fix="cmd.Parameters.Add(...);")
    base.update(kw)
    return Ticket(**base)


def gate_with(answers, backend=None):
    answers = list(answers)
    out = []

    def fake_input(prompt):
        if not answers:
            raise EOFError
        return answers.pop(0)

    audit = AuditLog()
    backend = backend or FakeWrite()
    g = ApprovalGate(AllowListedToolClient("approval_gate", backend, ["write_issue"], audit),
                     secret="s3cret", reviewer="hesham", audit=audit, workspace=ROOT,
                     input_fn=fake_input, output_fn=out.append)
    return g, audit, backend, out


def test_yes_signs_exactly_the_shown_ticket_and_writes():
    g, audit, backend, _ = gate_with(["y"])
    res = g.review(ticket())
    assert res.decision == "approved" and res.write_status == "written"
    name, args = backend.calls[0]
    assert name == "write_issue"
    fields = {k: args[k] for k in args if k not in ("approved_by", "approval_token")}
    assert verify("s3cret", fields, "hesham", args["approval_token"])
    assert [e["type"] for e in audit.events if e["type"].startswith("approval")] == \
        ["approval_requested", "approval_granted"]


@pytest.mark.parametrize("answer", ["n", "", "maybe", "yes please", "Y!"])
def test_anything_but_a_clear_yes_is_a_no(answer):
    g, audit, backend, _ = gate_with([answer, "reason"])
    assert g.review(ticket()).decision == "rejected"
    assert backend.calls == []


def test_no_with_reason_is_logged():
    g, audit, _, _ = gate_with(["n", "duplicate of last sprint's ticket"])
    res = g.review(ticket())
    assert res.reason == "duplicate of last sprint's ticket"
    assert audit.of_type("approval_rejected")[0]["reason"] == "duplicate of last sprint's ticket"


def test_no_input_fails_closed():
    g, audit, backend, _ = gate_with([])
    assert g.review(ticket()).decision == "rejected"
    assert audit.of_type("approval_rejected")[0]["no_input"] is True
    assert backend.calls == []


def test_server_refusal_is_reported_not_hidden():
    g, _, _, out = gate_with(["y"], FakeWrite({"status": "refused", "reasons": ["bad quote"]}))
    res = g.review(ticket())
    assert res.write_status == "refused"
    assert any("refused" in line and "bad quote" in line for line in out)


def test_gate_refuses_a_client_with_more_than_write_issue():
    audit = AuditLog()
    with pytest.raises(ValueError):
        ApprovalGate(AllowListedToolClient("gate", FakeWrite(), ["write_issue", "query_policies"], audit),
                     secret="s", reviewer="r", audit=audit)


def test_ignore_tickets_never_reach_the_gate():
    g, _, _, _ = gate_with(["y"])
    with pytest.raises(ValueError):
        g.review(ticket(triage_decision=Decision.IGNORE_FALSE_POSITIVE, category=None,
                        guideline_citation="", citation_quote=""))


def test_screen_shows_the_real_source_line_from_disk():
    f = Finding(file_path=FILE, line_number=11, semgrep_rule_id="SEC-002-SQL-INJECTION",
                code_snippet="(model text)", triage_reason="user input in SQL")
    screen = render_approval_screen(ticket(), f, ROOT, 1, 3)
    real_line = (ROOT / FILE).read_text(encoding="utf-8").splitlines()[10].strip()
    assert real_line in screen and ">>   11 |" in screen
    assert "Draft ticket 1 of 3" in screen and "SEC-002" in screen
