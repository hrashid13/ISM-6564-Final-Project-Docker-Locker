"""Read server: rules checked inside the tools (unit), then the real server over MCP stdio
against the project's own sample files (integration)."""
import json
import shutil
from pathlib import Path

import pytest

from docker_locker.audit import AuditLog
from docker_locker.read_server import (
    MAX_RESULTS,
    ReadRefused,
    ReadServerConfig,
    get_pr_diff_impl,
    inside_workspace,
    query_policies_impl,
    run_semgrep_scan_impl,
)

ROOT = Path(__file__).resolve().parent.parent
DIFF = "contoso-sample-C#-files/diffs/pr_payment_update.diff"
SAMPLES = "contoso-sample-C#-files"


def cfg(**kw):
    kw.setdefault("workspace", ROOT)
    kw.setdefault("audit", AuditLog(run_id="run-r"))
    return ReadServerConfig(**kw)


# ------------------------------------------------------------------ paths stay in the workspace

@pytest.mark.parametrize("bad", ["../.env", "/etc/passwd", "..", "C:/Windows/win.ini"])
def test_paths_outside_workspace_are_refused_and_logged(bad):
    c = cfg()
    with pytest.raises(ReadRefused):
        inside_workspace(c, "get_pr_diff", bad, suffixes={".diff"})
    assert c.audit.of_type("read_refused")


def test_wrong_file_types_are_refused():
    c = cfg()
    with pytest.raises(ReadRefused):
        get_pr_diff_impl(c, "pyproject.toml")
    with pytest.raises(ReadRefused):
        run_semgrep_scan_impl(c, ".env.example")


def test_get_pr_diff_reads_a_real_diff():
    out = get_pr_diff_impl(cfg(), DIFF)
    assert "contoso-sample-C#-files/PaymentProcessor.cs" in out["files"]
    assert out["changed_lines"]["contoso-sample-C#-files/PaymentProcessor.cs"]


def test_semgrep_scan_returns_wrapped_alerts(monkeypatch):
    monkeypatch.chdir(ROOT)  # Zach's backup-alert matching uses project-relative paths
    out = run_semgrep_scan_impl(cfg(), SAMPLES)
    assert out["total"] >= 1 and not out["truncated"]
    assert {"issue_id", "file_path", "line_number", "semgrep_rule_id"} <= set(out["alerts"][0])


def test_semgrep_scan_filtered_by_diff(monkeypatch):
    monkeypatch.chdir(ROOT)
    full = run_semgrep_scan_impl(cfg(), SAMPLES)["total"]
    only_pr = run_semgrep_scan_impl(cfg(), SAMPLES, DIFF)["alerts"]
    assert len(only_pr) <= full
    assert all(a["file_path"].endswith("PaymentProcessor.cs") for a in only_pr)


# ------------------------------------------------------------------ query_policies limits

def test_query_policies_limits_are_enforced_in_code():
    seen = {}

    def fake(**kw):
        seen.update(kw)
        return []

    c = cfg(query_fn=fake)
    query_policies_impl(c, query="x" * 5000, category="security", n_results=99)
    assert seen["n_results"] == MAX_RESULTS
    assert len(seen["query"]) == 500
    assert seen["category"] == "SECURITY"


@pytest.mark.parametrize("kw", [{}, {"query": "  "}, {"query": "sql", "category": "ADMIN"}])
def test_query_policies_bad_arguments_are_refused(kw):
    with pytest.raises(ReadRefused):
        query_policies_impl(cfg(query_fn=lambda **_: []), **kw)


# ------------------------------------------------------------------ over real MCP (stdio)

@pytest.fixture
def read_mcp(tmp_path):
    from docker_locker.mcp_client import McpStdioBackend, read_server_env

    chroma_copy = tmp_path / "chroma"
    if (ROOT / "data" / "chroma").exists():
        shutil.copytree(ROOT / "data" / "chroma", chroma_copy)
    env = read_server_env(workspace=ROOT, run_id="run-read", audit_log=tmp_path / "audit.jsonl",
                          chroma_dir=chroma_copy)
    with McpStdioBackend.for_module("docker_locker.read_server", env=env, cwd=ROOT) as backend:
        yield backend, tmp_path


def test_over_mcp_three_read_tools_and_nothing_else(read_mcp):
    backend, _ = read_mcp
    names = sorted(t["name"] for t in backend.list_tools())
    assert names == ["get_pr_diff", "query_policies", "run_semgrep_scan"]
    assert all("Read-only" in t["description"] for t in backend.list_tools())


def test_over_mcp_diff_and_scan(read_mcp):
    backend, _ = read_mcp
    diff = backend.call_tool("get_pr_diff", {"diff_path": DIFF})
    assert "contoso-sample-C#-files/PaymentProcessor.cs" in diff["files"]
    scan = backend.call_tool("run_semgrep_scan", {"target_path": SAMPLES, "diff_path": DIFF})
    assert isinstance(scan["alerts"], list)


def test_over_mcp_escape_is_an_error_and_is_logged_with_run_id(read_mcp):
    from docker_locker.mcp_client import McpToolError

    backend, tmp = read_mcp
    with pytest.raises(McpToolError, match="outside the workspace"):
        backend.call_tool("get_pr_diff", {"diff_path": "../../.ssh/id_rsa.diff"})
    lines = [json.loads(l) for l in (tmp / "audit.jsonl").read_text(encoding="utf-8").splitlines()]
    assert lines[-1]["type"] == "read_refused" and lines[-1]["run_id"] == "run-read"


def test_over_mcp_agent2_end_to_end_with_real_rules(read_mcp):
    """Agent 2 (scripted model) -> allow-list -> MCP -> read server -> Chroma -> back."""
    from docker_locker.agent2_policy import PolicyResearcher, make_agent2_tools
    from docker_locker.llm_client import LLMClient, RawCompletion, ToolCall
    from docker_locker.mcp_client import McpToolError
    from docker_locker.models import Category, Finding

    backend, _ = read_mcp
    try:
        rules = backend.call_tool("query_policies", {"rule_id": "SEC-002"})
    except McpToolError as exc:  # e.g. the embedding model cannot be downloaded here
        pytest.skip(f"Chroma not usable in this environment: {exc}")
    if not rules:
        pytest.skip("data/chroma has no SEC-002; run the Chroma loader first")
    quote = rules[0]["rule_text"].split(". ")[0]

    turns = [
        [ToolCall(id="t1", name="query_policies", input={"rule_id": "SEC-002-SQL-INJECTION"})],
        json.dumps({"triage_decision": "DRAFT_TICKET", "guideline_citation": "SEC-002",
                    "citation_quote": quote, "ticket_description": "userId is concatenated into SQL.",
                    "proposed_csharp_fix": None}),
    ]

    class Scripted:
        def complete(self, **_):
            t = turns.pop(0)
            if isinstance(t, str):
                return RawCompletion(t, [], "end_turn", 10, 10)
            return RawCompletion("", t, "tool_use", 10, 10)

    llm = LLMClient(mode="live", api_key="fake")
    llm._backend = Scripted()
    audit = AuditLog()
    tools = make_agent2_tools(backend, audit)
    assert [s["name"] for s in tools.schemas()] == ["query_policies"]
    finding = Finding(file_path="contoso-sample-C#-files/UserRepository.cs", line_number=11,
                      semgrep_rule_id="SEC-002-SQL-INJECTION", code_snippet="query = ... + userId",
                      triage_reason="user input in SQL")
    ticket = PolicyResearcher(llm, tools, audit).research(finding)
    assert ticket is not None and ticket.category is Category.SECURITY
