"""Docker Locker pipeline and CLI.

    docker-locker scan contoso-sample-C#-files --diff contoso-sample-C#-files/diffs/pr_payment_update.diff
    docker-locker scan contoso-sample-C#-files --eval          # no prompts, never writes

Steps (plain Python decides the order; the agents decide only their own judgements):
  1. start the READ MCP server; the pipeline's scanner client may call only
     get_pr_diff and run_semgrep_scan
  2. run_semgrep_scan over MCP (optionally filtered to the PR's changed lines)
  3. Agent 1 (Triage) judges every alert; one TriageRecord per alert
  4. each real Finding is handed to Agent 2 (Policy Researcher), whose client allows only
     query_policies on the read server -- it is never connected to the write server
  5. Agent 2's answer goes through the contract (retry once, then fail closed)
  6. each DRAFT_TICKET goes to the human gate; only the gate holds a client for the
     WRITE MCP server, and only after a Y does it call write_issue with a signed approval
  7. everything is in the append-only audit log, and the run's results are saved as JSON

In --eval mode the write server is never started and nobody is asked anything, so the
evaluation harness can score Agent 1 and Agent 2 without a human (build plan gap 4).
"""
from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional

from .agent1_triage import triage_alerts
from .agent2_policy import PolicyResearcher, make_agent2_tools
from .approval import new_secret
from .audit import AuditLog
from .gate import GATE_AGENT, GATE_ALLOWED_TOOLS, ApprovalGate
from .llm_client import LLMClient, LLMError, ReplayMiss, SpendCapExceeded
from .mcp_client import McpStdioBackend, read_server_env, write_server_env
from .models import Decision
from .toolguard import AllowListedToolClient

SCANNER_AGENT = "pipeline_scanner"
SCANNER_ALLOWED_TOOLS = ("get_pr_diff", "run_semgrep_scan")


@dataclass
class RunConfig:
    target: str
    diff: Optional[str] = None
    workspace: Path = field(default_factory=Path.cwd)
    eval_mode: bool = False
    reviewer: str = ""
    tool_mode: str = "agent"
    audit_log: Optional[Path] = None
    results_path: Optional[Path] = None
    tickets_dir: Optional[Path] = None
    chroma_dir: Optional[Path] = None
    policy_pack: Optional[Path] = None
    max_alerts: Optional[int] = None

    def resolved(self) -> "RunConfig":
        ws = Path(self.workspace).resolve()
        self.workspace = ws
        self.audit_log = Path(self.audit_log or os.environ.get("LOCKER_AUDIT_LOG", "logs/audit.jsonl"))
        if not self.audit_log.is_absolute():
            self.audit_log = ws / self.audit_log
        self.tickets_dir = Path(self.tickets_dir or ws / "simulated_tickets")
        self.chroma_dir = Path(self.chroma_dir or ws / "data" / "chroma")
        self.policy_pack = Path(self.policy_pack or ws / "rules" / "policy_pack.yml")
        self.reviewer = self.reviewer or _default_reviewer()
        return self


def _default_reviewer() -> str:
    try:
        return getpass.getuser()
    except Exception:
        return "reviewer"


def _summary(records, tickets, failed, gate_results, alerts_total, llm: LLMClient,
             seconds: float) -> dict[str, Any]:
    drafts = [t for t in tickets if t.triage_decision is Decision.DRAFT_TICKET]
    by = lambda key, val: sum(1 for g in gate_results if getattr(g, key) == val)
    return {
        "alerts": alerts_total,
        "triaged": len(records),
        "agent1_real": sum(1 for r in records if r.decision is Decision.DRAFT_TICKET),
        "agent1_ignored": sum(1 for r in records if r.decision is Decision.IGNORE_FALSE_POSITIVE),
        "agent2_drafts": len(drafts),
        "agent2_ignored": len(tickets) - len(drafts),
        "agent2_failed_closed": len(failed),
        "approved": by("decision", "approved"),
        "rejected": by("decision", "rejected"),
        "written": by("write_status", "written"),
        "already_filed": by("write_status", "already_exists"),
        "write_refused": by("write_status", "refused"),
        "llm_calls": llm.stats["calls"],
        "llm_cache_hits": llm.stats["cache_hits"],
        "llm_cost_usd_live": round(llm.stats["spent_usd"], 6),
        "llm_cost_usd_replayed": round(llm.stats["replayed_cost_usd"], 6),
        "seconds": round(seconds, 2),
    }


def run_pipeline(
    cfg: RunConfig,
    *,
    llm: Optional[LLMClient] = None,
    input_fn: Callable[[str], str] = input,
    output_fn: Callable[[str], None] = print,
) -> dict[str, Any]:
    cfg = cfg.resolved()
    previous = Path.cwd()
    os.chdir(cfg.workspace)  # Agent 1 reads source files by project-relative path
    try:
        return _run(cfg, llm=llm, input_fn=input_fn, output_fn=output_fn)
    finally:
        os.chdir(previous)


def _run(cfg: RunConfig, *, llm: Optional[LLMClient], input_fn: Callable[[str], str],
         output_fn: Callable[[str], None]) -> dict[str, Any]:
    llm = llm or LLMClient.from_env()
    audit = AuditLog(cfg.audit_log)
    t0 = time.perf_counter()
    audit.event("run_start", target=cfg.target, diff=cfg.diff, eval_mode=cfg.eval_mode,
                reviewer=cfg.reviewer, tool_mode=cfg.tool_mode, model=llm.model, llm_mode=llm.mode)
    output_fn(f"Docker Locker run {audit.run_id}  ({'EVAL: no prompts, no writes' if cfg.eval_mode else 'interactive'})")

    read_env = read_server_env(workspace=cfg.workspace, run_id=audit.run_id,
                               audit_log=cfg.audit_log, chroma_dir=cfg.chroma_dir)
    gate_results = []
    with McpStdioBackend.for_module("docker_locker.read_server", env=read_env, cwd=cfg.workspace) as read_mcp:
        # 1-2. scan, through the scanner's own allow-list
        scanner = AllowListedToolClient(SCANNER_AGENT, read_mcp, SCANNER_ALLOWED_TOOLS, audit)
        args = {"target_path": cfg.target}
        if cfg.diff:
            args["diff_path"] = cfg.diff
        scan = scanner.call("run_semgrep_scan", args)
        alerts = scan["alerts"] if isinstance(scan, dict) else list(scan)
        if cfg.max_alerts:
            alerts = alerts[: cfg.max_alerts]
        output_fn(f"Scan: {len(alerts)} alert(s){' (truncated by the server)' if isinstance(scan, dict) and scan.get('truncated') else ''}")

        # 3. Agent 1. Paths stay project-relative (the run's working folder is the
        #    workspace), so prompts -- and the replay cache keys -- are the same on every machine.
        findings, records = triage_alerts(alerts, llm, audit)
        output_fn(f"Agent 1: {len(findings)} real, {len(records) - len(findings)} dismissed as noise")

        # 4-5. Agent 2, read-only
        agent2 = PolicyResearcher(llm, make_agent2_tools(read_mcp, audit), audit, tool_mode=cfg.tool_mode)
        tickets, failed = agent2.research_all(findings)
        drafts = [t for t in tickets if t.triage_decision is Decision.DRAFT_TICKET]
        output_fn(f"Agent 2: {len(drafts)} draft ticket(s), {len(tickets) - len(drafts)} with no matching rule, "
                  f"{len(failed)} failed closed")

        # 6. the gate (interactive runs only)
        if drafts and not cfg.eval_mode:
            secret = new_secret()  # lives only in this process and the write server's environment
            write_env = write_server_env(secret=secret, run_id=audit.run_id, audit_log=cfg.audit_log,
                                         tickets_dir=cfg.tickets_dir, policy_pack=cfg.policy_pack)
            with McpStdioBackend.for_module("docker_locker.write_server", env=write_env,
                                            cwd=cfg.workspace) as write_mcp:
                gate = ApprovalGate(AllowListedToolClient(GATE_AGENT, write_mcp, GATE_ALLOWED_TOOLS, audit),
                                    secret=secret, reviewer=cfg.reviewer, audit=audit,
                                    workspace=cfg.workspace, input_fn=input_fn, output_fn=output_fn)
                by_id = {f.issue_id: f for f in findings}
                for i, t in enumerate(drafts, 1):
                    gate_results.append(gate.review(t, by_id.get(t.issue_id), index=i, total=len(drafts)))

    summary = _summary(records, tickets, failed, gate_results, len(alerts), llm, time.perf_counter() - t0)
    audit.event("run_end", **summary)
    results = {
        "run_id": audit.run_id,
        "config": {"target": cfg.target, "diff": cfg.diff, "eval_mode": cfg.eval_mode,
                   "tool_mode": cfg.tool_mode, "model": llm.model, "llm_mode": llm.mode},
        "summary": summary,
        "alerts": alerts,
        "triage_records": [r.model_dump(mode="json") for r in records],
        "tickets": [t.model_dump(mode="json") for t in tickets],
        "failed_closed": failed,
        "gate": [g.as_dict() for g in gate_results],
    }
    path = Path(cfg.results_path or cfg.audit_log.parent / f"run-{audit.run_id}.json")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(results, indent=2, default=str), encoding="utf-8")
    results["results_path"] = path.as_posix()

    output_fn("")
    output_fn("Summary: " + ", ".join(f"{k}={v}" for k, v in summary.items()))
    output_fn(f"Results: {path.as_posix()}   Audit log: {cfg.audit_log.as_posix()}")
    return results


# --------------------------------------------------------------------------- CLI

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="docker-locker",
                                description="Triage Semgrep alerts into guideline-cited, human-approved tickets.")
    sub = p.add_subparsers(dest="command", required=True)
    s = sub.add_parser("scan", help="scan C# code and review the draft tickets")
    s.add_argument("target", help="a .cs file or folder inside the workspace")
    s.add_argument("--diff", help="only keep alerts on lines this .diff/.patch changed")
    s.add_argument("--eval", action="store_true", help="no prompts and no writes; save results for scoring")
    s.add_argument("--reviewer", default="", help="name recorded on approvals (default: your login)")
    s.add_argument("--tool-mode", choices=["agent", "prefetch"], default="agent",
                   help="agent: Agent 2 calls query_policies itself; prefetch: code retrieves, model gets no tools")
    s.add_argument("--workspace", default=".", help="project root (default: current folder)")
    s.add_argument("--results", help="where to save the run's JSON results")
    s.add_argument("--max-alerts", type=int, help="only process the first N alerts (for quick tries)")
    return p


def main(argv: Optional[list[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    cfg = RunConfig(target=args.target, diff=args.diff, workspace=Path(args.workspace),
                    eval_mode=args.eval, reviewer=args.reviewer, tool_mode=args.tool_mode,
                    results_path=Path(args.results) if args.results else None,
                    max_alerts=args.max_alerts)
    try:
        run_pipeline(cfg)
    except ReplayMiss as exc:
        print(f"\nReplay cache miss: {exc}\nRe-record with LOCKER_LLM_MODE=record (needs an API key).", file=sys.stderr)
        return 2
    except SpendCapExceeded as exc:
        print(f"\nStopped: {exc}", file=sys.stderr)
        return 3
    except LLMError as exc:
        print(f"\nModel error: {exc}", file=sys.stderr)
        return 4
    return 0


if __name__ == "__main__":
    sys.exit(main())
