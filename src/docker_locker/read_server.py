"""Docker Locker READ MCP server: get_pr_diff, run_semgrep_scan, query_policies.

Run (the pipeline starts it for you over stdio):
    python -m docker_locker.read_server

The tool logic is Zach's, unchanged, in read_tools.py; this file only offers those
functions over MCP (Week 8: "the same functions with one line, @mcp.tool(), added above
each"). Agents reach them through McpStdioBackend + their allow-list, never by import.

Settings, from environment variables at start-up (never from a tool argument):
    LOCKER_WORKSPACE        the only folder these tools may read  (default: current folder)
    LOCKER_SEMGREP_RULES    Semgrep rules file    (default: rules/contoso-csharp-rules.yml)
    LOCKER_BACKUP_ALERTS    fallback alerts       (default: data/backup_alerts.json)
    LOCKER_CHROMA_DIR       policy vector store   (default: data/chroma)
    LOCKER_POLICY_PACK      the rule book (source of truth for Chroma; default: rules/policy_pack.yml)
    LOCKER_AUDIT_LOG, LOCKER_RUN_ID   shared trace, as for the write server

This server can only READ. It holds no approval secret and has no tool that writes a
ticket, so an agent connected to it cannot file anything whatever it is told.

Rules checked in code, inside the tools (Week 8, Control 1):
  1. Paths must stay inside LOCKER_WORKSPACE. A hijacked agent asking for "../.env" or
     an absolute path elsewhere is refused (and the refusal is logged).
  2. Only .cs files/folders are scanned and only .diff/.patch files are parsed.
  3. query_policies: category must be SECURITY, BUG_RISK or STYLE; n_results is capped
     at MAX_RESULTS; query text is capped at MAX_QUERY_CHARS; at least one of query or
     rule_id is required.
  4. Large outputs are cut down (MAX_ALERTS) so one call cannot flood an agent's context.
"""
from __future__ import annotations

import inspect
import os
from pathlib import Path
from typing import Any, Callable, Optional

from .audit import AuditLog
from .models import Category
from .read_tools import get_pr_diff as _get_pr_diff
from .read_tools import query_policies as _query_policies
from .read_tools import run_semgrep_scan_with_source as _run_semgrep_scan

MAX_RESULTS = 5
MAX_QUERY_CHARS = 500
MAX_ALERTS = 50
DIFF_SUFFIXES = {".diff", ".patch"}


class ReadRefused(ValueError):
    """A read tool refused its arguments. Over MCP this becomes an isError result."""


class ReadServerConfig:
    def __init__(
        self,
        *,
        workspace: str | Path = ".",
        semgrep_rules: str | Path = "rules/contoso-csharp-rules.yml",
        backup_alerts: str | Path = "data/backup_alerts.json",
        chroma_dir: str | Path = "data/chroma",
        policy_pack: str | Path = "rules/policy_pack.yml",
        audit: Optional[AuditLog] = None,
        query_fn: Optional[Callable[..., list[dict[str, Any]]]] = None,  # tests inject a fake
    ):
        self.workspace = Path(workspace).resolve()
        self.semgrep_rules = semgrep_rules
        self.backup_alerts = backup_alerts
        self.chroma_dir = chroma_dir
        self.policy_pack = policy_pack
        self.audit = audit or AuditLog()
        self.query_fn = query_fn or _query_policies

    @classmethod
    def from_env(cls) -> "ReadServerConfig":
        env = os.environ
        return cls(
            workspace=env.get("LOCKER_WORKSPACE", "."),
            semgrep_rules=env.get("LOCKER_SEMGREP_RULES", "rules/contoso-csharp-rules.yml"),
            backup_alerts=env.get("LOCKER_BACKUP_ALERTS", "data/backup_alerts.json"),
            chroma_dir=env.get("LOCKER_CHROMA_DIR", "data/chroma"),
            policy_pack=env.get("LOCKER_POLICY_PACK", "rules/policy_pack.yml"),
            audit=AuditLog(env.get("LOCKER_AUDIT_LOG", "logs/audit.jsonl"),
                           run_id=env.get("LOCKER_RUN_ID") or None),
        )


# --------------------------------------------------------------------------- the checks

def _refuse(cfg: ReadServerConfig, tool: str, reason: str) -> ReadRefused:
    cfg.audit.event("read_refused", source="read_server", tool=tool, reason=reason[:300])
    return ReadRefused(reason)


def inside_workspace(cfg: ReadServerConfig, tool: str, path: str, *,
                     suffixes: Optional[set[str]] = None, allow_dir: bool = False) -> str:
    """Returns the path relative to the workspace (forward slashes), or raises ReadRefused.
    Relative output keeps Zach's alert-path matching working unchanged."""
    if not isinstance(path, str) or not path.strip():
        raise _refuse(cfg, tool, "a path is required")
    raw = Path(path.strip())
    full = (raw if raw.is_absolute() else cfg.workspace / raw).resolve()
    if full != cfg.workspace and cfg.workspace not in full.parents:
        raise _refuse(cfg, tool, f"path {path!r} is outside the workspace")
    if not full.exists():
        raise _refuse(cfg, tool, f"path {path!r} does not exist")
    if full.is_dir():
        if not allow_dir:
            raise _refuse(cfg, tool, f"path {path!r} is a folder; a file is required")
    elif suffixes and full.suffix.lower() not in suffixes:
        raise _refuse(cfg, tool, f"path {path!r} must end in one of {sorted(suffixes)}")
    rel = full.relative_to(cfg.workspace).as_posix()
    return rel or "."


# --------------------------------------------------------------------------- tool logic

def get_pr_diff_impl(cfg: ReadServerConfig, diff_path: str) -> dict[str, Any]:
    rel = inside_workspace(cfg, "get_pr_diff", diff_path, suffixes=DIFF_SUFFIXES)
    return _get_pr_diff(cfg.workspace / rel)


def run_semgrep_scan_impl(cfg: ReadServerConfig, target_path: str,
                          diff_path: Optional[str] = None) -> dict[str, Any]:
    target = inside_workspace(cfg, "run_semgrep_scan", target_path, suffixes={".cs"}, allow_dir=True)
    diff = (inside_workspace(cfg, "run_semgrep_scan", diff_path, suffixes=DIFF_SUFFIXES)
            if diff_path else None)
    alerts, source = _run_semgrep_scan(target_path=target, diff_path=diff,
                                       rules_path=cfg.semgrep_rules, backup_alerts_path=cfg.backup_alerts)
    return {"alerts": alerts[:MAX_ALERTS], "total": len(alerts),
            "truncated": len(alerts) > MAX_ALERTS, "scanner": source}


def query_policies_impl(cfg: ReadServerConfig, query: Optional[str] = None,
                        category: Optional[str] = None, rule_id: Optional[str] = None,
                        n_results: int = 3) -> list[dict[str, Any]]:
    query = (query or "").strip() or None
    rule_id = (rule_id or "").strip() or None
    if not query and not rule_id:
        raise _refuse(cfg, "query_policies", "give a query, a rule_id, or both")
    if category is not None and str(category).upper() not in Category.__members__:
        raise _refuse(cfg, "query_policies", "category must be SECURITY, BUG_RISK or STYLE")
    try:
        n = int(n_results)
    except (TypeError, ValueError):
        n = 3
    n = max(1, min(n, MAX_RESULTS))
    if query and len(query) > MAX_QUERY_CHARS:
        query = query[:MAX_QUERY_CHARS]
    return cfg.query_fn(query=query, category=category.upper() if category else None,
                        rule_id=rule_id, n_results=n, chroma_dir=cfg.chroma_dir)


# --------------------------------------------------------------------------- MCP wiring

def build_server(cfg: Optional[ReadServerConfig] = None):
    from mcp.server.fastmcp import FastMCP

    cfg = cfg or ReadServerConfig.from_env()
    mcp = FastMCP("docker-locker-read", log_level="WARNING")  # keep the reviewer's screen clean

    @mcp.tool()
    def get_pr_diff(diff_path: str) -> dict[str, Any]:
        """Read a saved pull-request diff and list which files and line numbers it changed.

        Read-only: changes nothing. Use it to find out which lines a PR touched, so that
        only alerts on those lines are considered. Do not use it on source files.

        Arguments:
          diff_path: path to a .diff or .patch file inside the project, e.g.
                     "contoso-sample-C#-files/diffs/pr_payment_update.diff".
        """
        return get_pr_diff_impl(cfg, diff_path)

    @mcp.tool()
    def run_semgrep_scan(target_path: str, diff_path: Optional[str] = None) -> dict[str, Any]:
        """Scan C# code with Contoso's Semgrep rules and return the alerts it raises.

        Read-only: changes nothing. Each alert has issue_id, file_path, line_number,
        semgrep_rule_id, message, severity and code_snippet. If diff_path is given, only
        alerts on lines that PR changed are returned. Alerts are leads to triage, not
        confirmed problems; many are deliberate noise. "scanner" says whether the alerts
        came from Semgrep or from the recorded backup file (Semgrep not installed).

        Arguments:
          target_path: a .cs file or a folder of C# files inside the project.
          diff_path: optional .diff/.patch file; keeps only alerts on its changed lines.
        """
        return run_semgrep_scan_impl(cfg, target_path, diff_path)

    def query_policies(query: Optional[str] = None, category: Optional[str] = None,
                       rule_id: Optional[str] = None, n_results: int = 3) -> list[dict[str, Any]]:
        """Search Contoso's coding rule book and return the matching rules.

        Read-only: changes nothing. Each result has rule_id, category, title, rule_text,
        compliant_example, non_compliant_example and semgrep_rule_id. Use rule_id for an
        exact lookup (a Contoso id such as "SEC-002", or a Semgrep rule id such as
        "SEC-002-SQL-INJECTION"); use query for a keyword search, optionally narrowed by
        category. Returns an empty list when nothing matches.

        Arguments:
          query: keywords describing the problem, e.g. "string concatenation in SQL".
          category: optional filter: SECURITY, BUG_RISK or STYLE.
          rule_id: optional exact rule id.
          n_results: how many rules to return (1-5, default 3).
        """
        return query_policies_impl(cfg, query=query, category=category, rule_id=rule_id,
                                   n_results=n_results)

    query_policies.__doc__ = inspect.cleandoc(query_policies.__doc__ or "") + "\n"
    mcp.tool()(query_policies)

    return mcp


def sync_rule_index(cfg: ReadServerConfig) -> dict[str, Any]:
    """Before serving: make Chroma match the YAML rule book (the source of truth).
    A no-op when already in sync; a rebuild otherwise. Logged either way."""
    from .chroma_loader import sync_policy_collection

    out = sync_policy_collection(cfg.policy_pack, cfg.chroma_dir)
    cfg.audit.event("rule_index_sync", source="read_server", **out)
    return out


def main() -> None:
    import sys

    cfg = ReadServerConfig.from_env()
    os.chdir(cfg.workspace)  # Zach's relative defaults (rules/, data/) resolve from the project root
    try:
        sync_rule_index(cfg)
    except Exception as exc:  # fail closed: never serve rules that disagree with the YAML
        print(f"read server: the policy index in {cfg.chroma_dir} does not match {cfg.policy_pack} "
              f"and could not be rebuilt: {exc}", file=sys.stderr)
        sys.exit(1)
    build_server(cfg).run()  # stdio transport


if __name__ == "__main__":
    main()
