import pytest
from pathlib import Path

from docker_locker.audit import AuditLog
from docker_locker.read_tools import (
    READ_TOOL_SCHEMAS,
    ReadToolsBackend,
    get_pr_diff,
    parse_unified_diff,
    run_semgrep_scan,
)
from docker_locker.toolguard import AllowListedToolClient, ToolNotAllowed


@pytest.fixture
def no_semgrep(monkeypatch):
    """These tests are about the recorded backup-alerts path, which is only used when
    Semgrep is not installed. Force that path even on machines that have Semgrep."""
    import docker_locker.semgrep_cli as cli
    monkeypatch.setattr(cli, "find_semgrep", lambda: None)


SAMPLE_DIFF = """--- a/OrderService.cs
+++ b/OrderService.cs
@@ -10,6 +10,8 @@ namespace Contoso
     public class OrderService
     {
+        Process.Start("cmd.exe", untrusted);
+        FileStream s = new FileStream("test.txt");
         public void Existing() {}
     }
--- a/Payment.cs
+++ b/Payment.cs
@@ -5,3 +5,4 @@
+        var key = "sk_live_123";
"""


def test_parse_unified_diff():
    res = parse_unified_diff(SAMPLE_DIFF)
    assert res["files"] == ["OrderService.cs", "Payment.cs"]
    assert 12 in res["changed_lines"]["OrderService.cs"]
    assert 13 in res["changed_lines"]["OrderService.cs"]
    assert 5 in res["changed_lines"]["Payment.cs"]


def test_get_pr_diff_file():
    diff_file = "contoso-sample-C#-files/diffs/pr_order_feature.diff"
    res = get_pr_diff(diff_file)
    assert "contoso-sample-C#-files/OrderService.cs" in res["files"]
    assert len(res["changed_lines"]["contoso-sample-C#-files/OrderService.cs"]) > 0


def test_run_semgrep_scan_with_backup_alerts(no_semgrep):
    alerts = run_semgrep_scan(
        target_path="contoso-sample-C#-files/UserRepository.cs",
        backup_alerts_path="data/backup_alerts.json",
    )
    assert len(alerts) >= 2
    rule_ids = [a["semgrep_rule_id"] for a in alerts]
    assert "SEC-002-SQL-INJECTION" in rule_ids


def test_run_semgrep_scan_filtered_by_diff(no_semgrep):
    # OrderService diff only modifies lines 16-37
    alerts = run_semgrep_scan(
        target_path="contoso-sample-C#-files/OrderService.cs",
        diff_path="contoso-sample-C#-files/diffs/pr_order_feature.diff",
        backup_alerts_path="data/backup_alerts.json",
    )
    # Line 24 (SEC-005) and Line 30 (BUG-007) are inside changed lines, line 49 (BUG-006) is not
    assert len(alerts) == 2
    lines = [a["line_number"] for a in alerts]
    assert 24 in lines
    assert 30 in lines
    assert 49 not in lines


def test_read_tools_backend_interface():
    backend = ReadToolsBackend()
    schemas = backend.list_tools()
    tool_names = [s["name"] for s in schemas]
    assert "get_pr_diff" in tool_names
    assert "run_semgrep_scan" in tool_names
    assert "query_policies" in tool_names


def test_agent1_allowed_tools_with_read_backend():
    backend = ReadToolsBackend()
    audit = AuditLog()
    client = AllowListedToolClient("agent1", backend, ["get_pr_diff", "run_semgrep_scan"], audit)

    assert len(client.schemas()) == 2
    assert {s["name"] for s in client.schemas()} == {"get_pr_diff", "run_semgrep_scan"}

    # Allowed call
    res = client.call("get_pr_diff", {"diff_path": "contoso-sample-C#-files/diffs/pr_order_feature.diff"})
    assert "files" in res

    # Forbidden call
    with pytest.raises(ToolNotAllowed):
        client.call("query_policies", {"query": "credentials"})


def test_backup_alerts_are_only_a_fallback_when_semgrep_is_missing(no_semgrep):
    from docker_locker.read_tools import run_semgrep_scan_with_source
    alerts, source = run_semgrep_scan_with_source("contoso-sample-C#-files")
    assert source == "backup_alerts" and alerts


def test_a_clean_semgrep_scan_does_not_show_recorded_alerts(tmp_path, monkeypatch):
    """Semgrep present but finding nothing must return nothing, not the backup file."""
    import docker_locker.read_tools as rt
    import docker_locker.semgrep_cli as cli

    class Proc:
        stdout = '{"results": [], "errors": []}'
    monkeypatch.setattr(cli, "find_semgrep", lambda: "/fake/semgrep")
    monkeypatch.setattr(rt.subprocess, "run", lambda *a, **k: Proc())
    alerts, source = rt.run_semgrep_scan_with_source("contoso-sample-C#-files")
    assert source == "semgrep" and alerts == []
