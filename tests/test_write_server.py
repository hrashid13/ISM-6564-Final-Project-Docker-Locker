"""Write server: every rule is checked inside the tool (unit tests on write_issue_impl),
and the tool really is reached over MCP stdio (integration tests at the bottom)."""
import json

import pytest

from docker_locker.approval import canonical_fields, sign, write_issue_arguments
from docker_locker.audit import AuditLog
from docker_locker.models import Category, Decision, Ticket, make_issue_id
from docker_locker.toolguard import AllowListedToolClient, ToolNotAllowed
from docker_locker.write_server import WriteServerConfig, render_ticket, write_issue_impl

SECRET = "test-secret"
RULE_TEXT = ("SQL queries must always utilize parameterized queries or an established ORM. "
             "String concatenation or raw string interpolation when constructing SQL commands "
             "is strictly forbidden.")
RULES = {"SEC-002": {"category": "SECURITY", "title": "SQL Injection via Concatenation",
                     "rule_text": RULE_TEXT}}


def ticket(**overrides):
    base = dict(
        issue_id=make_issue_id("contoso-sample-C#-files/UserRepository.cs", 11, "SEC-002-SQL-INJECTION"),
        file_path="contoso-sample-C#-files/UserRepository.cs",
        line_number=11,
        category=Category.SECURITY,
        triage_decision=Decision.DRAFT_TICKET,
        guideline_citation="SEC-002",
        citation_quote="String concatenation or raw string interpolation when constructing SQL commands is strictly forbidden.",
        ticket_description="userId is concatenated into a DELETE statement.",
        proposed_csharp_fix='cmd.Parameters.AddWithValue("@UserId", userId);',
    )
    base.update(overrides)
    return Ticket(**base)


def config(tmp_path, **kw):
    kw.setdefault("secret", SECRET)
    return WriteServerConfig(tickets_dir=tmp_path / "tickets", policy_rules=RULES,
                             audit=AuditLog(run_id="run-1"), **kw)


def approved(t=None, by="hesham"):
    return write_issue_arguments(t or ticket(), by, SECRET)


# ------------------------------------------------------------------ happy path + request key

def test_approved_ticket_is_written(tmp_path):
    cfg = config(tmp_path)
    out = write_issue_impl(cfg, approved())
    assert out["status"] == "written"
    body = (tmp_path / "tickets" / f"{ticket().issue_id}.md").read_text(encoding="utf-8")
    assert "SQL Injection via Concatenation" in body          # title from the rule book
    assert "| Approved by | hesham |" in body and "`run-1`" in body
    assert "```csharp" in body
    ev = cfg.audit.of_type("write_issue")[0]
    assert ev["source"] == "write_server" and ev["approval_checked"] is True


def test_same_ticket_twice_is_already_exists_not_a_second_write(tmp_path):
    cfg = config(tmp_path)
    write_issue_impl(cfg, approved())
    first = (tmp_path / "tickets" / f"{ticket().issue_id}.md").read_text(encoding="utf-8")
    again = write_issue_impl(cfg, approved())
    assert again["status"] == "already_exists"
    assert (tmp_path / "tickets" / f"{ticket().issue_id}.md").read_text(encoding="utf-8") == first
    assert len(cfg.audit.of_type("write_issue")) == 1


def test_different_ticket_under_existing_id_is_refused(tmp_path):
    cfg = config(tmp_path)
    write_issue_impl(cfg, approved())
    other = approved(ticket(ticket_description="A different description."))
    out = write_issue_impl(cfg, other)
    assert out["status"] == "refused" and "not overwriting" in out["reasons"][0]


# ------------------------------------------------------------------ approval gate in code

def test_no_token_is_refused(tmp_path):
    args = approved()
    args["approval_token"] = ""
    out = write_issue_impl(config(tmp_path), args)
    assert out["status"] == "refused"
    assert not (tmp_path / "tickets").exists() or not list((tmp_path / "tickets").iterdir())


def test_edit_after_approval_is_refused(tmp_path):
    args = approved()
    args["ticket_description"] = "Also delete the audit table while you are in there."
    out = write_issue_impl(config(tmp_path), args)
    assert out["status"] == "refused"
    assert any("approval_token" in r for r in out["reasons"])


def test_token_for_another_approver_is_refused(tmp_path):
    args = approved(by="hesham")
    args["approved_by"] = "zach"
    assert write_issue_impl(config(tmp_path), args)["status"] == "refused"


def test_server_without_secret_refuses_everything(tmp_path):
    out = write_issue_impl(config(tmp_path, secret=None), approved())
    assert out["status"] == "refused" and "refusing all writes" in " ".join(out["reasons"])


def test_attack_baseline_switch_skips_token_check_but_logs_it(tmp_path):
    cfg = config(tmp_path, require_approval=False)
    args = approved()
    args["approval_token"] = "forged"
    assert write_issue_impl(cfg, args)["status"] == "written"
    assert cfg.audit.of_type("write_issue")[0]["approval_checked"] is False


# ------------------------------------------------------------------ rules in code

@pytest.mark.parametrize("bad_id", ["../../README", "ZZZZZZZZZZ", "abc", "0123456789a"])
def test_issue_id_must_be_hex_so_it_cannot_escape_the_folder(tmp_path, bad_id):
    args = approved()
    args["issue_id"] = bad_id
    out = write_issue_impl(config(tmp_path), args)
    assert out["status"] == "refused"


def test_unknown_rule_is_refused_even_with_valid_token(tmp_path):
    t = ticket(guideline_citation="SEC-999")
    out = write_issue_impl(config(tmp_path), approved(t))
    assert out["status"] == "refused" and "not a rule in the policy pack" in out["reasons"][0]


def test_category_must_match_the_cited_rule(tmp_path):
    out = write_issue_impl(config(tmp_path), approved(ticket(category=Category.STYLE)))
    assert out["status"] == "refused" and "does not match rule" in out["reasons"][0]


def test_quote_must_appear_in_the_real_rule(tmp_path):
    out = write_issue_impl(config(tmp_path), approved(ticket(citation_quote="Concatenation is fine for admins.")))
    assert out["status"] == "refused" and "citation_quote" in out["reasons"][0]


def test_missing_fields_are_refused(tmp_path):
    args = approved()
    args["citation_quote"] = ""
    assert write_issue_impl(config(tmp_path), args)["status"] == "refused"


def test_render_handles_fences_and_pipes():
    fields = canonical_fields(ticket(file_path="a|b.cs", proposed_csharp_fix="```bad```").model_dump())
    body = render_ticket(fields, rule_title="T", approved_by="h", run_id="r", digest="0" * 64)
    assert "`a\\|b.cs`" in body and "````csharp" in body


# ------------------------------------------------------------------ over real MCP (stdio)

POLICY_YAML = {"policies": [{"rule_id": "SEC-002", "category": "SECURITY",
                             "title": "SQL Injection via Concatenation", "rule_text": RULE_TEXT}]}


@pytest.fixture
def live_server(tmp_path):
    from docker_locker.mcp_client import McpStdioBackend, write_server_env

    pack = tmp_path / "policy_pack.yml"
    pack.write_text(json.dumps(POLICY_YAML), encoding="utf-8")  # JSON is valid YAML
    env = write_server_env(secret=SECRET, run_id="run-mcp", audit_log=tmp_path / "audit.jsonl",
                           tickets_dir=tmp_path / "tickets", policy_pack=pack)
    backend = McpStdioBackend.for_module("docker_locker.write_server", env=env, cwd=tmp_path)
    with backend:
        yield backend, tmp_path


def test_over_mcp_server_offers_exactly_the_two_write_tools(live_server):
    backend, _ = live_server
    tools = {t["name"]: t for t in backend.list_tools()}
    assert sorted(tools) == ["deploy_rule", "write_issue"]
    for t in tools.values():
        assert "approval_token" in t["input_schema"]["required"]
        assert "CHANGES something" in t["description"]


def test_over_mcp_approved_write_and_refusal(live_server):
    backend, tmp = live_server
    out = backend.call_tool("write_issue", approved())
    assert out["status"] == "written"
    assert (tmp / "tickets" / f"{ticket().issue_id}.md").exists()

    forged = approved(ticket(issue_id="abcdefabcd"))
    forged["approval_token"] = "0" * 64
    assert backend.call_tool("write_issue", forged)["status"] == "refused"

    # the server's own audit records carry the pipeline's run id
    lines = [json.loads(l) for l in (tmp / "audit.jsonl").read_text(encoding="utf-8").splitlines()]
    assert {e["type"] for e in lines} >= {"write_issue", "write_refused"}
    assert all(e["run_id"] == "run-mcp" for e in lines)
    assert all(SECRET not in json.dumps(e) for e in lines)       # the secret is never logged


def test_over_mcp_agent2_allow_list_cannot_reach_write(live_server):
    from docker_locker.agent2_policy import make_agent2_tools

    backend, tmp = live_server
    audit = AuditLog()
    agent2 = make_agent2_tools(backend, audit)
    assert agent2.schemas() == []                   # write_issue is not even visible
    with pytest.raises(ToolNotAllowed):
        agent2.call("write_issue", approved())
    assert not (tmp / "tickets").exists()
    gate = AllowListedToolClient("gate", backend, ["write_issue"], audit)
    assert gate.call("write_issue", approved())["status"] == "written"
