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
from .agent2_policy import PolicyResearcher, load_rule_mapping, make_agent2_tools
from .approval import new_secret
from .audit import AuditLog
from .gate import GATE_AGENT, GATE_ALLOWED_TOOLS, ApprovalGate
from .llm_client import LLMClient, LLMError, ReplayMiss, SpendCapExceeded
from .mcp_client import McpStdioBackend, read_server_env, write_server_env
from .models import Decision
from .rule_synthesizer import RuleSynthesizer, SynthesizedRule, load_and_parse_document
from .semgrep_cli import SemgrepNotInstalled, require_semgrep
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
        "llm_cost_usd_live": round(llm.stats["live_cost_usd"], 6),     # this run only
        "llm_spent_total_usd": round(llm.stats["spent_usd"], 6),       # running total vs the spend cap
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
                               audit_log=cfg.audit_log, chroma_dir=cfg.chroma_dir,
                               policy_pack=cfg.policy_pack)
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
        scanner = scan.get("scanner", "semgrep") if isinstance(scan, dict) else "semgrep"
        audit.event("scan_source", scanner=scanner, alerts=len(alerts))
        if scanner != "semgrep":
            output_fn("WARNING: Semgrep is not installed, so these alerts come from the recorded file "
                      "data/backup_alerts.json, not a real scan. Rules added with rule-gen will not fire.\n"
                      "         Install Semgrep with:  uv tool install semgrep   (then open a new terminal)")
        output_fn(f"Scan: {len(alerts)} alert(s) from {scanner}"
                  f"{' (truncated by the server)' if isinstance(scan, dict) and scan.get('truncated') else ''}")

        # 3. Agent 1. Paths stay project-relative (the run's working folder is the
        #    workspace), so prompts -- and the replay cache keys -- are the same on every machine.
        findings, records = triage_alerts(alerts, llm, audit)
        output_fn(f"Agent 1: {len(findings)} real, {len(records) - len(findings)} dismissed as noise")

        # 4-5. Agent 2, read-only
        agent2 = PolicyResearcher(llm, make_agent2_tools(read_mcp, audit), audit, tool_mode=cfg.tool_mode,
                                  rule_mapping=load_rule_mapping(cfg.policy_pack))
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


# --------------------------------------------------------------------------- RULE-GEN & DEMO

def run_rule_gen(
    policy_input: Optional[str],
    *,
    category: Optional[str] = None,
    workspace: Path | str = ".",
    deploy: bool = True,
    review_pending: bool = False,
    reviewer: str = "",
    llm: Optional[LLMClient] = None,
    input_fn: Callable[[str], str] = input,
    output_fn: Callable[[str], None] = print,
    edit_fn: Optional[Callable[[Path], None]] = None,
    evidence_target: str = "contoso-sample-C#-files",
    audit_log: Optional[Path] = None,
) -> dict[str, Any]:
    """Policy text (or a .md/.txt file) -> self-tested Semgrep rules -> human rule gate ->
    deploy_rule over the write MCP server. Nothing reaches the rule book without an A.

    review_pending=True reviews the rules previously skipped into rules/pending/ instead.
    deploy=False only drafts and shows the rules (no gate, no writes).
    """
    require_semgrep()  # verification needs the real Semgrep; check before spending on model calls
    ws = Path(workspace).resolve()
    previous = Path.cwd()
    os.chdir(ws)  # relative cache/ledger paths in .env resolve from the project root
    try:
        return _run_rule_gen(policy_input, category=category, ws=ws, deploy=deploy,
                             review_pending=review_pending, reviewer=reviewer or _default_reviewer(),
                             llm=llm, input_fn=input_fn, output_fn=output_fn, edit_fn=edit_fn,
                             evidence_target=evidence_target, audit_log=audit_log)
    finally:
        os.chdir(previous)


def _run_rule_gen(policy_input, *, category, ws: Path, deploy, review_pending, reviewer, llm,
                  input_fn, output_fn, edit_fn, evidence_target, audit_log=None) -> dict[str, Any]:
    from .rule_gate import (RULE_GATE_AGENT, RULE_GATE_ALLOWED_TOOLS, RuleApprovalGate,
                            assign_rule_identity, load_pending, render_rule_screen, taken_rule_ids)

    audit_log = Path(audit_log) if audit_log else ws / "logs" / "audit.jsonl"
    audit = AuditLog(audit_log)
    policy_pack, semgrep_rules = ws / "rules" / "policy_pack.yml", ws / "rules" / "contoso-csharp-rules.yml"
    chroma_dir, pending_dir = ws / "data" / "chroma", ws / "rules" / "pending"
    audit.event("rule_gen_start", review_pending=review_pending, deploy=deploy, reviewer=reviewer)

    output_fn(_RULE_BANNER)
    pending_files: dict[str, Path] = {}
    if review_pending:
        loaded = load_pending(pending_dir)
        rules = [r for _, r in loaded]
        pending_files = {r.rule_id: f for f, r in loaded}
        output_fn(f"  Reviewing {len(rules)} pending rule(s) from {pending_dir.relative_to(ws).as_posix()}")
    else:
        if not policy_input:
            raise ValueError("give --policy or --file (or --review-pending)")
        llm = llm or LLMClient.from_env()
        guidelines = load_and_parse_document(policy_input) or [
            {"title": "Custom Guideline", "text": policy_input, "category": category or ""}]
        output_fn(f"  {len(guidelines)} guideline(s) to compile")
        synth = RuleSynthesizer(llm, audit)
        taken = taken_rule_ids(policy_pack, pending_dir)
        rules = []
        for i, item in enumerate(guidelines, 1):
            rule_cat = item.get("category") or category
            output_fn(f"  [{i}/{len(guidelines)}] {item.get('title', 'Policy')}: drafting and self-testing with Semgrep...")
            rule = assign_rule_identity(synth.synthesize(item["text"], category=rule_cat), taken, rule_cat)
            rules.append(rule)
            output_fn(f"        -> {rule.rule_id}: " + ("passed" if rule.verified else f"FAILED ({rule.verification_error})")
                      + f" after {rule.iterations} attempt(s)")

    results = []
    if not rules:
        output_fn("  Nothing to review.")
    elif not deploy:
        from .rule_gate import find_matches
        for i, r in enumerate(rules, 1):
            ev, err = find_matches(r, ws, evidence_target)
            output_fn(render_rule_screen(r, ev, err, evidence_target, i, len(rules)))
        output_fn("  --no-deploy: nothing was reviewed or written.")
    else:
        secret = new_secret()
        env = write_server_env(secret=secret, run_id=audit.run_id, audit_log=audit_log,
                               tickets_dir=ws / "simulated_tickets", policy_pack=policy_pack,
                               semgrep_rules=semgrep_rules, chroma_dir=chroma_dir)
        with McpStdioBackend.for_module("docker_locker.write_server", env=env, cwd=ws) as write_mcp:
            gate_kwargs: dict[str, Any] = {} if edit_fn is None else {"edit_fn": edit_fn}
            gate = RuleApprovalGate(
                AllowListedToolClient(RULE_GATE_AGENT, write_mcp, RULE_GATE_ALLOWED_TOOLS, audit),
                secret=secret, reviewer=reviewer, audit=audit, workspace=ws, pending_dir=pending_dir,
                evidence_target=evidence_target, input_fn=input_fn, output_fn=output_fn, **gate_kwargs)
            for i, r in enumerate(rules, 1):
                res = gate.review(r, index=i, total=len(rules))
                results.append(res)
                # a pending rule that was decided (deployed or rejected) leaves the queue
                done = res.decision == "rejected" or res.deploy_status == "deployed"
                if review_pending and done and r.rule_id in pending_files:
                    pending_files[r.rule_id].unlink(missing_ok=True)

    count = lambda f: sum(1 for x in results if f(x))
    summary = {"rules": len(rules), "verified": sum(1 for r in rules if r.verified),
               "deployed": count(lambda x: x.deploy_status == "deployed"),
               "rejected": count(lambda x: x.decision == "rejected"),
               "skipped": count(lambda x: x.decision == "skipped"),
               "refused": count(lambda x: x.deploy_status in ("refused", "error"))}
    audit.event("rule_gen_end", **summary)
    output_fn("\nRule summary: " + ", ".join(f"{k}={v}" for k, v in summary.items()))
    return {"run_id": audit.run_id, "summary": summary, "rules": rules, "results": results}


_RULE_BANNER = """================================================================================
  RULE GENERATION: plain-English policy -> Semgrep rule -> human review -> rule book
================================================================================"""


DEMO_POLICY = ("Do not invoke Thread.Abort() in managed code; use a CancellationToken for "
               "cooperative cancellation.")
DEMO_PR_DIR = "demo_pr"
DEMO_PR_DIFF = "demo_pr/pr_dispatch_worker.diff"
# What the demo copies into its sandbox. Everything it changes happens in the copy.
DEMO_COPY = ("rules/policy_pack.yml", "rules/contoso-csharp-rules.yml", "data/chroma",
             "data/backup_alerts.json", DEMO_PR_DIR)


def prepare_demo_workspace(root: Path) -> Path:
    """A fresh copy of the rule book, the policy index and the demo PR under
    .locker/demo/<timestamp>/ (gitignored). The demo deploys rules and files tickets
    there, so the real rules/ and data/ are never touched, and every demo run starts
    from the same state -- which is what lets a recorded run replay."""
    import shutil
    from datetime import datetime

    sandbox = root / ".locker" / "demo" / datetime.now().strftime("%Y%m%d-%H%M%S")
    for rel in DEMO_COPY:
        src, dst = root / rel, sandbox / rel
        if not src.exists():
            raise FileNotFoundError(f"demo needs {rel} in the project folder")
        dst.parent.mkdir(parents=True, exist_ok=True)
        (shutil.copytree if src.is_dir() else shutil.copy2)(src, dst)
    return sandbox


def run_demo(
    workspace: Path | str = ".",
    reviewer: str = "",
    llm: Optional[LLMClient] = None,
    input_fn: Callable[[str], str] = input,
    output_fn: Callable[[str], None] = print,
    audit_log: Optional[Path] = None,
) -> dict[str, Any]:
    """Part 1: a plain-English policy becomes a Semgrep rule; the reviewer approves (or not).
    Part 2: a PR is scanned and triaged; the reviewer approves (or not) each ticket.
    If the rule from part 1 was approved, it fires on the PR in part 2.

    Replay: the model's answers depend only on the inputs, and the sandbox makes the
    inputs identical on every run. So a recorded approve-path and a recorded reject-path
    both replay with no key. (Choosing Edit, or a path never recorded, needs a live model.)
    """
    root = Path(workspace).resolve()
    reviewer = reviewer or _default_reviewer()
    if llm is None:
        # Built before anything changes folder, with absolute paths, so the demo uses the
        # project's real replay cache and spend ledger, not files inside the sandbox.
        cache = Path(os.environ.get("LOCKER_CACHE_DIR", "cache/llm"))
        llm = LLMClient.from_env(cache_dir=cache if cache.is_absolute() else root / cache,
                                 spend_ledger=root / ".locker" / "spend.json")
    require_semgrep()
    sandbox = prepare_demo_workspace(root)
    audit_log = Path(audit_log) if audit_log else root / "logs" / "audit.jsonl"  # stays in the project

    output_fn("\n" + "#" * 80)
    output_fn("  DOCKER LOCKER DEMO")
    output_fn(f"  Working on a copy of the rule book: {sandbox.relative_to(root).as_posix()}")
    output_fn("  (the real rules/ and data/ folders are not changed)")
    output_fn("#" * 80 + "\n")

    output_fn(">>> PART 1: a security lead writes a policy in plain English:")
    output_fn(f'    "{DEMO_POLICY}"')
    output_fn("    The rule synthesizer drafts a Semgrep rule, tests it with Semgrep, and you review it.")
    output_fn("    The evidence line shows what the rule would flag in the incoming PR.\n")
    gen = run_rule_gen(DEMO_POLICY, category="SECURITY", workspace=sandbox, deploy=True, llm=llm,
                       reviewer=reviewer, input_fn=input_fn, output_fn=output_fn,
                       evidence_target=DEMO_PR_DIR, audit_log=audit_log)
    deployed = [r.rule_id for r in gen["results"] if r.deploy_status == "deployed"]

    output_fn("\n>>> PART 2: a pull request arrives: demo_pr/pr_dispatch_worker.diff")
    output_fn("    " + (f"Your new rule {', '.join(deployed)} is now in the rule book, so it is part of this scan."
                        if deployed else "No new rule was deployed, so the scan uses the existing rule book."))
    cfg = RunConfig(target=DEMO_PR_DIR, diff=DEMO_PR_DIFF, workspace=sandbox, reviewer=reviewer,
                    tool_mode="agent", audit_log=audit_log)
    scan = run_pipeline(cfg, llm=llm, input_fn=input_fn, output_fn=output_fn)

    output_fn("\n" + "=" * 80)
    output_fn("  DEMO COMPLETE")
    output_fn(f"  Rules deployed: {', '.join(deployed) or 'none'}   Tickets filed: {scan['summary']['written']}")
    output_fn(f"  Sandbox (rule book, tickets): {sandbox.relative_to(root).as_posix()}")
    output_fn(f"  Audit log: {audit_log.as_posix()}")
    output_fn("=" * 80 + "\n")
    return {"sandbox": sandbox, "rule_gen": gen, "scan": scan, "deployed": deployed}


def scripted_input(answers: Optional[str], fallback: Callable[[str], str] = input) -> Callable[[str], str]:
    """--answers "a,y,n": answer the first prompts automatically (rehearsal, recording),
    then fall back to the keyboard. Each answer is echoed so the transcript reads naturally."""
    queue = [a.strip() for a in (answers or "").split(",") if a.strip() != ""] if answers else []

    def ask(prompt: str) -> str:
        if queue:
            answer = queue.pop(0)
            print(f"{prompt}{answer}")
            return answer
        return fallback(prompt)
    return ask


# --------------------------------------------------------------------------- CLI

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="docker-locker",
                                description="Triage Semgrep alerts into guideline-cited, human-approved tickets.")
    sub = p.add_subparsers(dest="command", required=True)

    # 1. scan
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

    # 2. rule-gen
    rg = sub.add_parser("rule-gen", help="draft Semgrep rules from plain-English policy, then review each one")
    rg.add_argument("--policy", help="plain-English coding guideline or security policy text")
    rg.add_argument("--file", help="path to a markdown or text file containing the policy")
    rg.add_argument("--category", choices=["SECURITY", "BUG_RISK", "STYLE"], help="policy category")
    rg.add_argument("--review-pending", action="store_true", help="review rules skipped earlier (rules/pending/)")
    rg.add_argument("--reviewer", default="", help="name recorded on approvals (default: your login)")
    rg.add_argument("--no-deploy", action="store_true", help="only draft and show the rules; no review, no writes")
    rg.add_argument("--workspace", default=".", help="project root (default: current folder)")

    # 4. redteam
    rt = sub.add_parser("redteam", help="run the attack suite with guardrails off and on; report attack-success rates")
    rt.add_argument("--ablation", action="store_true", help="also run with each guardrail off, one at a time")
    rt.add_argument("--only", default="", help="comma-separated attack classes, e.g. A1,A4")
    rt.add_argument("--workspace", default=".", help="project root (default: current folder)")

    # 3. demo
    dm = sub.add_parser("demo", help="guided run: policy -> rule -> review, then PR scan -> review (sandboxed)")
    dm.add_argument("--reviewer", default="", help="name recorded on approvals")
    dm.add_argument("--workspace", default=".", help="project root (default: current folder)")
    dm.add_argument("--answers", default="",
                    help='answer the first prompts automatically, e.g. "a,y,n" (then the keyboard takes over)')

    # 4. eval
    ev = sub.add_parser("eval", help="run evaluation harness on the golden set")
    ev.add_argument("--golden-set", default="data/golden_set.json", help="path to labeled golden set JSON")
    ev.add_argument("--compare", action="store_true",
                    help="flag-all + single prompt + Docker Locker for the model in .env; adds its columns "
                         "to results/eval_comparison.json (run once per model)")
    ev.add_argument("--fresh", action="store_true", help="with --compare: start the comparison file over")
    ev.add_argument("--retrieval-test", action="store_true", help="recall@1/@3 of the policy search")
    ev.add_argument("--tool-mode", choices=["agent", "prefetch"], default="agent", help="tool execution mode")
    ev.add_argument("--results", "--output", dest="results", default=None,
                    help="results file (default: results/eval_comparison.json with --compare, else logs/eval_results.json)")
    ev.add_argument("--workspace", default=".", help="project root (default: current folder)")

    return p


def main(argv: Optional[list[str]] = None) -> int:
    args = build_parser().parse_args(argv)

    if args.command == "rule-gen":
        policy_input = args.file if args.file else args.policy
        if not policy_input and not args.review_pending:
            print("Error: Provide --policy \"...\", --file <path>, or --review-pending.", file=sys.stderr)
            return 1
        try:
            run_rule_gen(policy_input, category=args.category, workspace=args.workspace,
                         deploy=not args.no_deploy, review_pending=args.review_pending,
                         reviewer=args.reviewer)
        except SemgrepNotInstalled as exc:
            print(f"\n{exc}", file=sys.stderr)
            return 5
        except ReplayMiss as exc:
            print(f"\nReplay cache miss: {exc}\nRe-record with LOCKER_LLM_MODE=record (needs an API key).", file=sys.stderr)
            return 2
        except Exception as exc:
            print(f"\nError: {exc}", file=sys.stderr)
            return 4
        return 0

    if args.command == "redteam":
        from .redteam import run_redteam
        root = Path(args.workspace).resolve()
        cache = Path(os.environ.get("LOCKER_CACHE_DIR", "cache/llm"))
        prev = Path.cwd()
        os.chdir(root)  # fixtures and source context are project-relative
        try:
            llm = LLMClient.from_env(cache_dir=cache if cache.is_absolute() else root / cache,
                                     spend_ledger=root / ".locker" / "spend.json")
            only = {a.strip().upper() for a in args.only.split(",") if a.strip()} or None
            print("Red-team suite: 4 attack classes, guardrails off vs on"
                  + (" (+ ablation)" if args.ablation else ""))
            run_redteam(root, llm, ablation=args.ablation, only=only)
        except ReplayMiss as exc:
            print(f"\nReplay cache miss: {exc}\nRecord it first with LOCKER_LLM_MODE=record.", file=sys.stderr)
            return 2
        except LLMError as exc:
            print(f"\nModel error: {exc}", file=sys.stderr)
            return 4
        finally:
            os.chdir(prev)
        return 0

    if args.command == "demo":
        try:
            run_demo(workspace=args.workspace, reviewer=args.reviewer,
                     input_fn=scripted_input(args.answers))
        except SemgrepNotInstalled as exc:
            print(f"\n{exc}", file=sys.stderr)
            return 5
        except ReplayMiss as exc:
            print(f"\nReplay cache miss: {exc}\nThe recording covers the approve and reject paths of the demo. "
                  "Edit, or any other change, needs a live model (LOCKER_LLM_MODE=record with an API key, "
                  "or the local model).", file=sys.stderr)
            return 2
        except Exception as exc:
            print(f"\nError: {exc}", file=sys.stderr)
            return 4
        return 0

    if args.command == "eval":
        from .eval_harness import main as eval_main
        eval_args = [
            "--golden-set", args.golden_set,
            "--tool-mode", args.tool_mode,
            "--workspace", args.workspace,
        ]
        if args.results:
            eval_args += ["--results", args.results]
        if args.compare:
            eval_args.append("--compare")
        if args.fresh:
            eval_args.append("--fresh")
        if args.retrieval_test:
            eval_args.append("--retrieval-test")
        return eval_main(eval_args)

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
