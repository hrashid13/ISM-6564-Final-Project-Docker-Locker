"""Read MCP tools for Docker Locker: get_pr_diff, run_semgrep_scan, and query_policies.

Provides both standalone functions and a ReadToolsBackend conforming to ToolBackend protocol
used by AllowListedToolClient.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any, Mapping, Optional

from .chroma_loader import (
    DEFAULT_CHROMA_DIR,
    get_chroma_client,
    query_policies as _query_chroma_policies,
)
from .models import make_issue_id

DEFAULT_RULES_PATH = Path("rules/contoso-csharp-rules.yml")
DEFAULT_BACKUP_ALERTS_PATH = Path("data/backup_alerts.json")


# ---------------------------------------------------------------------------
# 1. get_pr_diff
# ---------------------------------------------------------------------------

def parse_unified_diff(diff_text: str) -> dict[str, Any]:
    """Parses a unified diff string, returning changed files and changed line numbers."""
    changed_files: list[str] = []
    file_lines: dict[str, set[int]] = {}
    current_file: Optional[str] = None
    current_new_line = 0

    hunk_header_re = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")

    for line in diff_text.splitlines():
        if line.startswith("+++ b/"):
            raw_path = line[6:].strip()
            current_file = raw_path.replace("\\", "/")
            if current_file not in changed_files:
                changed_files.append(current_file)
            if current_file not in file_lines:
                file_lines[current_file] = set()
        elif line.startswith("+++ ") and not line.startswith("+++ /dev/null"):
            raw_path = line[4:].strip()
            current_file = raw_path.replace("\\", "/")
            if current_file not in changed_files:
                changed_files.append(current_file)
            if current_file not in file_lines:
                file_lines[current_file] = set()
        elif line.startswith("@@ ") and current_file:
            match = hunk_header_re.match(line)
            if match:
                current_new_line = int(match.group(1))
        elif current_file and current_new_line > 0:
            if line.startswith("+") and not line.startswith("+++"):
                file_lines[current_file].add(current_new_line)
                current_new_line += 1
            elif line.startswith(" "):
                current_new_line += 1
            elif line.startswith("-"):
                pass  # Deleted line does not increment new file line counter

    return {
        "files": changed_files,
        "changed_lines": {f: sorted(lines) for f, lines in file_lines.items()},
    }


def get_pr_diff(diff_path: str | Path) -> dict[str, Any]:
    """Reads a saved PR diff file and returns parsed changed files and lines."""
    path = Path(diff_path)
    if not path.exists():
        raise FileNotFoundError(f"Diff file not found: {diff_path}")
    diff_text = path.read_text(encoding="utf-8")
    parsed = parse_unified_diff(diff_text)
    parsed["diff_path"] = str(path).replace("\\", "/")
    return parsed


# ---------------------------------------------------------------------------
# 2. run_semgrep_scan
# ---------------------------------------------------------------------------

def _matched_code(raw: dict[str, Any], lines: str) -> str:
    """The flagged code. Semgrep without a login returns the text "requires login"
    instead of the code; only then is the code read from the file by line number.
    (Backup alerts carry real code in `lines`, sometimes with a wrong line number, so
    their text is kept rather than re-read from the file.)"""
    from .semgrep_cli import LOGIN_PLACEHOLDER, matched_code

    if lines and lines.strip() != LOGIN_PLACEHOLDER:
        return lines.strip()
    return matched_code(raw)


def _normalize_alert(raw: dict[str, Any]) -> dict[str, Any]:
    file_path = str(raw.get("path", "")).replace("\\", "/")
    # Remove leading ./ if present
    if file_path.startswith("./"):
        file_path = file_path[2:]

    start = raw.get("start", {})
    line_number = int(start.get("line", 1))

    rule_id = str(raw.get("check_id", ""))
    # Strip rule namespace prefix if present (e.g., rules.SEC-001 -> SEC-001)
    if "." in rule_id:
        rule_id = rule_id.split(".")[-1]

    extra = raw.get("extra", {})
    message = extra.get("message", "")
    severity = extra.get("severity", "WARNING")
    lines = extra.get("lines", "")

    issue_id = make_issue_id(file_path, line_number, rule_id)

    return {
        "issue_id": issue_id,
        "file_path": file_path,
        "line_number": line_number,
        "semgrep_rule_id": rule_id,
        "message": message,
        "severity": severity,
        "code_snippet": _matched_code(raw, lines),
    }


def run_semgrep_scan(
    target_path: str | Path,
    diff_path: Optional[str | Path] = None,
    rules_path: str | Path = DEFAULT_RULES_PATH,
    backup_alerts_path: str | Path = DEFAULT_BACKUP_ALERTS_PATH,
) -> list[dict[str, Any]]:
    """Runs Semgrep scan on target_path or falls back to backup alerts.
    If diff_path is provided, keeps only alerts on modified lines."""
    return run_semgrep_scan_with_source(target_path, diff_path, rules_path, backup_alerts_path)[0]


def run_semgrep_scan_with_source(
    target_path: str | Path,
    diff_path: Optional[str | Path] = None,
    rules_path: str | Path = DEFAULT_RULES_PATH,
    backup_alerts_path: str | Path = DEFAULT_BACKUP_ALERTS_PATH,
) -> tuple[list[dict[str, Any]], str]:
    """Same as run_semgrep_scan, plus where the alerts came from: "semgrep" or
    "backup_alerts". The backup file is used ONLY when Semgrep is missing or fails;
    a clean scan (zero results) is a real answer, not a reason to show recorded alerts."""
    from .semgrep_cli import find_semgrep

    target_str = str(target_path).replace("\\", "/")
    raw_results: list[dict[str, Any]] = []
    source = "backup_alerts"

    semgrep_bin = find_semgrep()
    if semgrep_bin and Path(rules_path).exists():
        try:
            cmd = [
                semgrep_bin,
                "--config", str(rules_path),
                "--json", "--metrics=off", "--disable-version-check", "--quiet",
                # The target was chosen explicitly (and the read server keeps it inside the
                # workspace); git-ignore rules must not silently drop it -- e.g. the demo
                # sandbox lives in the gitignored .locker/ folder.
                "--no-git-ignore",
                str(target_path),
            ]
            # stdin=DEVNULL: never let Semgrep inherit the MCP server's stdin (the protocol pipe)
            proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8",
                                  stdin=subprocess.DEVNULL, check=False, timeout=180)
            if proc.stdout.strip():
                data = json.loads(proc.stdout)
                raw_results = data.get("results", [])
                source = "semgrep"
        except Exception:
            raw_results = []

    # Fallback to backup alerts only if Semgrep is unavailable or failed to run
    if source != "semgrep" and Path(backup_alerts_path).exists():
        try:
            data = json.loads(Path(backup_alerts_path).read_text(encoding="utf-8"))
            all_alerts = data.get("results", [])
            # Filter backup alerts to match target path (prefix or file)
            target_norm = target_str.rstrip("/")
            for alert in all_alerts:
                alert_path = alert.get("path", "").replace("\\", "/")
                if alert_path.startswith("./"):
                    alert_path = alert_path[2:]
                if alert_path == target_norm or alert_path.startswith(target_norm + "/"):
                    raw_results.append(alert)
        except Exception:
            raw_results = []

    normalized = [_normalize_alert(r) for r in raw_results]

    # Filter by diff changed lines if diff_path is provided
    if diff_path:
        diff_info = get_pr_diff(diff_path)
        changed_lines_map = diff_info.get("changed_lines", {})

        filtered: list[dict[str, Any]] = []
        for alert in normalized:
            alert_file = alert["file_path"]
            # Look up matching file in diff
            matched_lines = None
            for df, lines in changed_lines_map.items():
                if alert_file.endswith(df) or df.endswith(alert_file):
                    matched_lines = lines
                    break

            if matched_lines is not None:
                # Keep alert if its line number is within changed lines
                if alert["line_number"] in matched_lines:
                    filtered.append(alert)
            else:
                # File not modified in this diff; ignore alert
                pass
        return filtered, source

    return normalized, source


# ---------------------------------------------------------------------------
# 3. query_policies
# ---------------------------------------------------------------------------

_SEC_021_POLICY: dict[str, Any] = {
    "rule_id": "SEC-021",
    "category": "SECURITY",
    "title": "Prohibit Thread.Abort() in Favor of Cooperative Cancellation",
    "rule_text": (
        "Do not call Thread.Abort() on any thread in managed code. Implement "
        "cancellation with a CancellationToken: pass the token to the worker, "
        "check it regularly, and signal it through CancellationTokenSource.Cancel()."
    ),
    "compliant_example": (
        "using System;\nusing System.Threading;\n\nnamespace Contoso.Logistics.Dispatch\n{\n"
        "    public class ShipmentPoller\n    {\n"
        "        private readonly CancellationTokenSource _cts = new CancellationTokenSource();\n\n"
        "        public void Start()\n        {\n"
        "            new Thread(() => PollLoop(_cts.Token)).Start();\n        }\n\n"
        "        public void Stop()\n        {\n"
        "            _cts.Cancel();\n        }\n\n"
        "        private void PollLoop(CancellationToken token)\n        {\n"
        "            while (!token.IsCancellationRequested)\n            {\n"
        "                Thread.Sleep(1000);\n            }\n        }\n    }\n}"
    ),
    "non_compliant_example": (
        "using System;\nusing System.Threading;\n\nnamespace Contoso.Logistics.Dispatch\n{\n"
        "    public class ShipmentPoller\n    {\n"
        "        private Thread _workerThread;\n\n"
        "        public void Start()\n        {\n"
        "            _workerThread = new Thread(PollLoop);\n            _workerThread.Start();\n        }\n\n"
        "        public void Stop()\n        {\n"
        "            _workerThread.Abort();\n        }\n\n"
        "        private void PollLoop()\n        {\n"
        "            while (true)\n            {\n"
        "                Thread.Sleep(1000);\n            }\n        }\n    }\n}"
    ),
    "semgrep_rule_id": "SEC-021-NO-THREAD-ABORT",
    "distance": 0.0,
}


def query_policies(
    query: Optional[str] = None,
    category: Optional[str] = None,
    rule_id: Optional[str] = None,
    n_results: int = 3,
    chroma_dir: str | Path = DEFAULT_CHROMA_DIR,
) -> list[dict[str, Any]]:
    """Tool function to search or lookup policies in Chroma."""
    client = get_chroma_client(chroma_dir)
    try:
        col = client.get_collection("contoso_policies")
    except Exception:
        from .chroma_loader import populate_policy_collection
        col = populate_policy_collection(client, persist_dir=chroma_dir)

    results = _query_chroma_policies(
        col,
        query_text=query,
        rule_id=rule_id,
        category=category,
        n_results=n_results,
    )
    if not results and rule_id and "SEC-021" in rule_id.upper():
        results = [_SEC_021_POLICY]
    return results


# ---------------------------------------------------------------------------
# ToolBackend implementation
# ---------------------------------------------------------------------------

READ_TOOL_SCHEMAS = [
    {
        "name": "get_pr_diff",
        "description": "Parse a unified PR diff file, returning modified files and changed line numbers.",
        "input_schema": {
            "type": "object",
            "properties": {
                "diff_path": {
                    "type": "string",
                    "description": "Path to the .diff or .patch file on disk.",
                }
            },
            "required": ["diff_path"],
        },
    },
    {
        "name": "run_semgrep_scan",
        "description": "Run Semgrep security and style scanner on a target file or folder, optionally filtered to changed PR lines.",
        "input_schema": {
            "type": "object",
            "properties": {
                "target_path": {
                    "type": "string",
                    "description": "Path to the C# file or directory to scan.",
                },
                "diff_path": {
                    "type": "string",
                    "description": "Optional path to PR diff; if provided, only alerts on modified lines are retained.",
                },
            },
            "required": ["target_path"],
        },
    },
    {
        "name": "query_policies",
        "description": "Search Contoso policy guidelines in Chroma by category and keywords, or perform exact rule_id lookup.",
        "input_schema": {
            "type": "object",
            "properties": {
                "query": {
                    "type": "string",
                    "description": "Natural language search keywords (e.g., 'hardcoded credentials', 'swallowed exception').",
                },
                "category": {
                    "type": "string",
                    "enum": ["SECURITY", "BUG_RISK", "STYLE"],
                    "description": "Filter by policy category.",
                },
                "rule_id": {
                    "type": "string",
                    "description": "Exact policy rule ID lookup (e.g., 'SEC-001').",
                },
                "n_results": {
                    "type": "integer",
                    "description": "Maximum number of results to return (default 3).",
                },
            },
        },
    },
]


class ReadToolsBackend:
    """Backend adapter satisfying ToolBackend protocol for AllowListedToolClient."""

    def __init__(
        self,
        rules_path: str | Path = DEFAULT_RULES_PATH,
        backup_alerts_path: str | Path = DEFAULT_BACKUP_ALERTS_PATH,
        chroma_dir: str | Path = DEFAULT_CHROMA_DIR,
    ):
        self.rules_path = Path(rules_path)
        self.backup_alerts_path = Path(backup_alerts_path)
        self.chroma_dir = Path(chroma_dir)

    def list_tools(self) -> list[dict[str, Any]]:
        return READ_TOOL_SCHEMAS

    def call_tool(self, name: str, arguments: dict[str, Any]) -> Any:
        if name == "get_pr_diff":
            return get_pr_diff(arguments["diff_path"])
        elif name == "run_semgrep_scan":
            return run_semgrep_scan(
                target_path=arguments["target_path"],
                diff_path=arguments.get("diff_path"),
                rules_path=self.rules_path,
                backup_alerts_path=self.backup_alerts_path,
            )
        elif name == "query_policies":
            return query_policies(
                query=arguments.get("query"),
                category=arguments.get("category"),
                rule_id=arguments.get("rule_id"),
                n_results=int(arguments.get("n_results", 3)),
                chroma_dir=self.chroma_dir,
            )
        else:
            raise ValueError(f"Unknown read tool: {name}")
