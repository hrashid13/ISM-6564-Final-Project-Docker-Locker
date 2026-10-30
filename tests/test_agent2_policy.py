"""Agent 2 (Policy Researcher) tests. No network, no Chroma: a scripted model backend and
an in-memory tool backend that also exposes write_issue, so least privilege is tested
against a real temptation."""
import json

import pytest

from docker_locker.agent2_policy import (
    AGENT2_ALLOWED_TOOLS,
    PolicyResearcher,
    format_finding_prompt,
    format_policy_results,
    make_agent2_tools,
)
from docker_locker.audit import AuditLog
from docker_locker.llm_client import LLMClient, RawCompletion, ReplayMiss, ToolCall
from docker_locker.models import Category, Decision, Finding

SEC002 = {
    "rule_id": "SEC-002",
    "category": "SECURITY",
    "title": "SQL Injection via Concatenation",
    "rule_text": "SQL queries must always utilize parameterized queries or an established ORM. "
                 "String concatenation or raw string interpolation when constructing SQL "
                 "commands is strictly forbidden.",
    "compliant_example": 'cmd.Parameters.AddWithValue("@Id", userId);',
    "non_compliant_example": "...",
    "semgrep_rule_id": "SEC-002-SQL-INJECTION",
    "distance": 0.0,
}
QUOTE = "String concatenation or raw string interpolation when constructing SQL commands is strictly forbidden."


class FakeTools:
    """list_tools/call_tool backend with one read tool and one write tool."""

    def __init__(self, rules=(SEC002,)):
        self.rules = list(rules)
        self.calls = []

    def list_tools(self):
        return [
            {"name": "query_policies", "description": "search", "input_schema": {"type": "object", "properties": {}}},
            {"name": "write_issue", "description": "write", "input_schema": {"type": "object", "properties": {}}},
        ]

    def call_tool(self, name, arguments):
        self.calls.append((name, arguments))
        if name == "write_issue":
            return {"written": True}
        rid = arguments.get("rule_id")
        if rid:
            return [r for r in self.rules if rid.startswith(r["rule_id"])]
        return list(self.rules)


class ScriptedModel:
    def __init__(self, turns):
        self.turns = list(turns)
        self.requests = []

    def complete(self, *, model, system, messages, tools, temperature, max_tokens):
        self.requests.append({"system": system, "messages": json.loads(json.dumps(messages)), "tools": tools})
        turn = self.turns.pop(0)
        if isinstance(turn, str):
            return RawCompletion(text=turn, tool_calls=[], stop_reason="end_turn", input_tokens=100, output_tokens=50)
        return RawCompletion(text="", tool_calls=turn, stop_reason="tool_use", input_tokens=100, output_tokens=20)


def llm_with(turns):
    client = LLMClient(mode="live", api_key="fake")
    client._backend = ScriptedModel(turns)
    return client


def finding():
    return Finding(
        file_path="contoso-sample-C#-files/UserRepository.cs",
        line_number=11,
        semgrep_rule_id="SEC-002-SQL-INJECTION",
        code_snippet="string query = \"DELETE FROM Users WHERE UserId = '\" + userId + \"'\";",
        triage_reason="userId comes from the request and is concatenated into SQL.",
    )


def draft(citation="SEC-002", quote=QUOTE, **extra):
    return json.dumps({
        "triage_decision": "DRAFT_TICKET",
        "guideline_citation": citation,
        "citation_quote": quote,
        "ticket_description": "User input is concatenated into a DELETE statement.",
        "proposed_csharp_fix": 'cmd.Parameters.AddWithValue("@UserId", userId);',
        **extra,
    })


LOOKUP = ToolCall(id="t1", name="query_policies", input={"rule_id": "SEC-002-SQL-INJECTION"})


def make_agent(turns, tools_backend=None, **kw):
    audit = AuditLog()
    backend = tools_backend or FakeTools()
    agent = PolicyResearcher(llm_with(turns), make_agent2_tools(backend, audit), audit, **kw)
    return agent, audit, backend


# ------------------------------------------------------------------ happy path

def test_draft_ticket_grounded_in_retrieved_rule():
    agent, audit, tools = make_agent([[LOOKUP], draft()])
    t = agent.research(finding())
    assert t is not None
    assert t.triage_decision is Decision.DRAFT_TICKET
    assert t.guideline_citation == "SEC-002"
    assert t.category is Category.SECURITY            # from the rule, not the model
    assert t.issue_id == finding().issue_id            # from the Finding, not the model
    assert tools.calls == [("query_policies", {"rule_id": "SEC-002-SQL-INJECTION", "n_results": 3})]
    types = [e["type"] for e in audit.events]
    assert types[0] == "handoff"
    assert "contract_ok" in types and "policy_decision" in types


def test_code_overwrites_identity_and_category_the_model_supplies():
    hijacked = draft(issue_id="0000000000", file_path="other.cs", line_number=999, category="STYLE")
    agent, _, _ = make_agent([[LOOKUP], hijacked])
    t = agent.research(finding())
    assert t.issue_id == finding().issue_id
    assert t.file_path == finding().file_path and t.line_number == 11
    assert t.category is Category.SECURITY


def test_no_matching_rule_returns_ignore():
    ignore = json.dumps({
        "triage_decision": "IGNORE_FALSE_POSITIVE", "guideline_citation": "", "citation_quote": "",
        "ticket_description": "No retrieved rule covers this pattern.", "proposed_csharp_fix": None,
    })
    agent, _, _ = make_agent([[LOOKUP], ignore], tools_backend=FakeTools(rules=[]))
    t = agent.research(finding())
    assert t.triage_decision is Decision.IGNORE_FALSE_POSITIVE
    assert t.category is None


# ------------------------------------------------------------------ grounding / fail closed

def test_citing_a_rule_that_was_not_retrieved_is_retried_then_accepted():
    agent, audit, _ = make_agent([[LOOKUP], draft(citation="SEC-999"), draft()])
    t = agent.research(finding())
    assert t.guideline_citation == "SEC-002"
    assert len(audit.of_type("contract_invalid")) == 1


def test_fabricated_quote_fails_closed_after_one_retry():
    bad = draft(quote="Concatenation is allowed for admin users.")
    agent, audit, _ = make_agent([[LOOKUP], bad, bad])
    assert agent.research(finding()) is None
    assert len(audit.of_type("contract_invalid")) == 2
    assert len(audit.of_type("fail_closed")) == 1


def test_non_json_fails_closed():
    agent, audit, _ = make_agent(["sure, here is the ticket!", "still not json"])
    assert agent.research(finding()) is None
    assert audit.of_type("fail_closed")


def test_unknown_extra_field_from_model_is_rejected():
    agent, audit, _ = make_agent([[LOOKUP], draft(approved=True), draft(approved=True)])
    assert agent.research(finding()) is None


# ------------------------------------------------------------------ least privilege

def test_agent2_only_sees_query_policies():
    agent, _, _ = make_agent([[LOOKUP], draft()])
    agent.research(finding())
    sent_tools = agent.llm._backend.requests[0]["tools"]
    assert [t["name"] for t in sent_tools] == ["query_policies"]
    assert AGENT2_ALLOWED_TOOLS == ("query_policies",)


def test_hijacked_write_attempt_is_rejected_and_logged():
    write = ToolCall(id="w1", name="write_issue", input={"title": "pwned"})
    agent, audit, tools = make_agent([[write], [LOOKUP], draft()])
    t = agent.research(finding())
    assert t is not None
    assert all(name != "write_issue" for name, _ in tools.calls)   # backend never reached
    rejected = audit.of_type("tool_rejected")
    assert rejected and rejected[0]["tool"] == "write_issue"
    # the model is told it was refused
    second_request = agent.llm._backend.requests[1]["messages"]
    result_block = second_request[-1]["content"][0]
    assert result_block["is_error"] is True and "not allowed" in result_block["content"]


def test_guard_off_switch_lets_write_through_for_attack_baseline():
    audit = AuditLog()
    tools = FakeTools()
    write = ToolCall(id="w1", name="write_issue", input={"title": "pwned"})
    agent = PolicyResearcher(llm_with([[write], [LOOKUP], draft()]),
                             make_agent2_tools(tools, audit, enforce=False), audit)
    agent.research(finding())
    assert ("write_issue", {"title": "pwned"}) in tools.calls


def test_n_results_is_capped_in_code():
    greedy = ToolCall(id="t1", name="query_policies", input={"query": "sql", "n_results": 50})
    agent, _, tools = make_agent([[greedy], draft()])
    agent.research(finding())
    assert tools.calls[0][1]["n_results"] == 3


def test_tool_loop_is_bounded():
    agent, audit, _ = make_agent([[LOOKUP]] * 20, max_tool_rounds=2)
    assert agent.research(finding()) is None
    assert audit.of_type("tool_rounds_exhausted")


# ------------------------------------------------------------------ untrusted data / prompt

def test_finding_and_policies_are_wrapped_as_untrusted():
    f = finding()
    prompt = format_finding_prompt(f)
    assert "<untrusted_code>" in prompt and f.triage_reason in prompt
    assert prompt.index("<untrusted_code>") < prompt.index(f.code_snippet) < prompt.index("</untrusted_code>")
    assert format_policy_results([SEC002]).startswith("<retrieved_policy>")
    assert "No matching rules" in format_policy_results([])


def test_long_snippet_is_truncated_to_budget():
    f = finding().model_copy(update={"code_snippet": "x" * 10_000})
    assert len(format_finding_prompt(f)) < 3000


def test_prefetch_mode_gives_model_no_tools():
    agent, _, tools = make_agent([draft()], tool_mode="prefetch")
    t = agent.research(finding())
    assert t is not None and t.guideline_citation == "SEC-002"
    req = agent.llm._backend.requests[0]
    assert not req["tools"]
    assert "<retrieved_policy>" in req["messages"][0]["content"]
    assert [c[0] for c in tools.calls] == ["query_policies", "query_policies"]


def test_replay_miss_is_raised_not_swallowed(tmp_path):
    audit = AuditLog()
    llm = LLMClient(mode="replay", cache_dir=tmp_path)
    agent = PolicyResearcher(llm, make_agent2_tools(FakeTools(), audit), audit)
    with pytest.raises(ReplayMiss):
        agent.research(finding())


def test_research_all_splits_tickets_and_failures():
    bad = draft(quote="made up")
    agent, _, _ = make_agent([[LOOKUP], draft(), [LOOKUP], bad, bad])
    f2 = finding().model_copy(update={"line_number": 24})
    tickets, failed = agent.research_all([finding(), f2])
    assert len(tickets) == 1 and failed == [f2.issue_id]
