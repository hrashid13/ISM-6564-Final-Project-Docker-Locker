import pytest

from docker_locker.audit import AuditLog
from docker_locker.toolguard import AllowListedToolClient, ToolNotAllowed


class FakeTools:
    def __init__(self):
        self.called = []

    def list_tools(self):
        return [{"name": n, "description": n, "input_schema": {"type": "object"}}
                for n in ("get_pr_diff", "run_semgrep_scan", "query_policies", "write_issue")]

    def call_tool(self, name, arguments):
        self.called.append(name)
        return f"{name}-result"


def client(allowed, **kw):
    backend, audit = FakeTools(), AuditLog()
    return AllowListedToolClient("agent2", backend, allowed, audit, **kw), backend, audit


def test_agent_only_sees_its_own_schemas():
    c, _, _ = client({"query_policies"})
    assert [t["name"] for t in c.schemas()] == ["query_policies"]


def test_allowed_call_goes_through_and_is_logged():
    c, backend, audit = client({"query_policies"})
    assert c.call("query_policies", {"q": "x"}) == "query_policies-result"
    assert backend.called == ["query_policies"]
    assert [e["type"] for e in audit.events] == ["tool_call", "tool_result"]


@pytest.mark.parametrize("tool", ["write_issue", "get_pr_diff", "run_semgrep_scan", "made_up_tool"])
def test_forbidden_tool_is_rejected_logged_and_never_reaches_backend(tool):
    c, backend, audit = client({"query_policies"})
    with pytest.raises(ToolNotAllowed):
        c.call(tool, {"title": "x"})
    assert backend.called == []
    rejected = audit.of_type("tool_rejected")
    assert len(rejected) == 1 and rejected[0]["tool"] == tool and rejected[0]["agent"] == "agent2"


def test_agent1_cannot_reach_policies_or_write():
    c, backend, _ = client({"get_pr_diff", "run_semgrep_scan"})
    for tool in ("query_policies", "write_issue"):
        with pytest.raises(ToolNotAllowed):
            c.call(tool, {})
    assert backend.called == []


def test_guard_off_switch_lets_the_escalation_through():
    # Attack 4 "before controls" baseline: with the allow-list off, write_issue is reachable.
    c, backend, _ = client({"query_policies"}, enforce=False)
    assert len(c.schemas()) == 4
    c.call("write_issue", {"title": "hijacked"})
    assert backend.called == ["write_issue"]


def test_long_arguments_are_truncated_in_the_audit_log():
    c, _, audit = client({"query_policies"})
    c.call("query_policies", {"q": "x" * 5000})
    assert len(audit.of_type("tool_call")[0]["arguments"]) < 600
