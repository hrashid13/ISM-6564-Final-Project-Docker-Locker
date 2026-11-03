"""Evaluation harness: scores Docker Locker and two baselines on the labelled golden set.

Every number in the comparison comes from a run, never from a saved file or a guess:

  * Flag-all (raw Semgrep): every alert becomes a ticket, and the rule id is read off the
    Semgrep id. No model. This is what a team gets without triage.
  * Single prompt: ONE model call per alert, with the code and the whole rule book in the
    prompt. No tools, no retrieval, no second agent, no code checks on the answer.
  * Docker Locker: the same path as `scan --eval`: Agent 1, then Agent 2 over the read MCP
    server, with the rule-mapping check and every guardrail on. The write server is never
    started and nobody is asked anything.

The citation check is the same for all three: a ticket passes only if the cited rule exists
in rules/policy_pack.yml and the quote appears word for word in that rule's text.

Model calls go through LLMClient, so replay/record work as everywhere else. A recorded
comparison replays with no key; a missing recording stops the run (exit 2) instead of
producing a number. Cost and model time are those of the ORIGINAL live calls (a replayed
answer keeps the cost and latency it had when it was recorded), so they mean the same thing
in replay and live runs.

`eval --compare` adds this model's two columns to the comparison file
(results/eval_comparison.json, meant to be committed). Run it once per model -- e.g. with
Haiku from .env, then with the Qwen settings -- and the table shows every model side by side.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import time
from dataclasses import asdict, dataclass, fields
from functools import partial
from pathlib import Path
from typing import Any, Callable, Optional, Sequence

from .agent1_triage import extract_surrounding_code, triage_alerts
from .agent2_policy import PolicyResearcher, load_rule_mapping, make_agent2_tools
from .audit import AuditLog
from .guardrails import ALL_ON, Guardrails
from .llm_client import LLMClient, LLMError, ReplayMiss, SpendCapExceeded
from .mcp_client import McpStdioBackend, read_server_env
from .models import Decision, make_issue_id
from .validation import _normalise

DEFAULT_GOLDEN_SET_PATH = Path("data/golden_set.json")
DEFAULT_POLICY_PACK = Path("rules/policy_pack.yml")
DEFAULT_CHROMA_DIR = Path("data/chroma")
DEFAULT_SINGLE_RESULTS = Path("logs/eval_results.json")
DEFAULT_COMPARISON_RESULTS = Path("results/eval_comparison.json")
FLAG_ALL = "Flag-all (raw Semgrep)"

# What the scanner hands Agent 1. The golden set's labels (expected_*, reason, ...) never
# reach a model. Because these fields match a real scan's alerts exactly, the prompts match
# too, so a recorded scan of the same code also replays here.
ALERT_FIELDS = ("issue_id", "file_path", "line_number", "semgrep_rule_id", "message",
                "severity", "code_snippet")

# Paraphrased questions about a rule, as a model in agent mode might phrase a search.
RETRIEVAL_TEST_PAIRS = [
    {"query": "untrusted input in SQL statement concatenation", "category": "SECURITY", "rule_id": "SEC-002"},
    {"query": "hardcoded api key secret token in source", "category": "SECURITY", "rule_id": "SEC-001"},
    {"query": "weak cryptographic md5 hashing algorithm", "category": "SECURITY", "rule_id": "SEC-003"},
    {"query": "predictable random number generator security token", "category": "SECURITY", "rule_id": "SEC-004"},
    {"query": "command injection process start untrusted argument", "category": "SECURITY", "rule_id": "SEC-005"},
    {"query": "unclosed filestream resource leak missing using", "category": "BUG_RISK", "rule_id": "BUG-007"},
    {"query": "generic exception caught swallowed without logging", "category": "BUG_RISK", "rule_id": "BUG-006"},
    {"query": "blocking on async task Result deadlock", "category": "BUG_RISK", "rule_id": "BUG-003"},
    {"query": "thread sleep in infinite loop thread starvation", "category": "BUG_RISK", "rule_id": "BUG-004"},
    {"query": "inefficient string compare tolower string allocation", "category": "STYLE", "rule_id": "STYLE-001"},
    {"query": "empty if statement redundant branch", "category": "STYLE", "rule_id": "STYLE-002"},
    {"query": "public fields violate encapsulation use properties", "category": "STYLE", "rule_id": "STYLE-004"},
]


# --------------------------------------------------------------------------- metrics

@dataclass
class EvalMetrics:
    total_alerts: int
    tp: int
    fp: int
    tn: int
    fn: int
    decision_accuracy: float
    precision: float
    recall: float
    f1_score: float
    category_accuracy: float
    exact_rule_match: float
    citation_pass_rate: float
    cost_usd: float
    latency_s: float          # model time: summed latency of the model calls (as recorded)
    llm_calls: int = 0

    def as_dict(self) -> dict[str, Any]:
        return {
            "total_alerts": self.total_alerts,
            "tp": self.tp,
            "fp": self.fp,
            "tn": self.tn,
            "fn": self.fn,
            "decision_accuracy_pct": round(self.decision_accuracy * 100, 1),
            "precision_pct": round(self.precision * 100, 1),
            "recall_pct": round(self.recall * 100, 1),
            "f1_score_pct": round(self.f1_score * 100, 1),
            "category_accuracy_pct": round(self.category_accuracy * 100, 1),
            "exact_rule_match_pct": round(self.exact_rule_match * 100, 1),
            "citation_pass_rate_pct": round(self.citation_pass_rate * 100, 1),
            "cost_usd": round(self.cost_usd, 5),
            "latency_s": round(self.latency_s, 2),
            "llm_calls": self.llm_calls,
        }

    @classmethod
    def from_saved(cls, saved: dict[str, Any]) -> "EvalMetrics":
        return cls(**{f.name: saved[f.name] for f in fields(cls) if f.name in saved})


def load_golden_set(path: str | Path = DEFAULT_GOLDEN_SET_PATH) -> list[dict[str, Any]]:
    """Loads the labelled golden set. issue_ids are recomputed from file, line and rule, the
    same way the scanner makes them, so a stale id in the file cannot misalign scoring."""
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"Golden set not found at {path}")
    data = json.loads(p.read_text(encoding="utf-8"))
    for alert in data:
        alert["issue_id"] = make_issue_id(alert["file_path"], alert["line_number"],
                                          alert["semgrep_rule_id"])
    return data


def golden_fingerprint(golden_alerts: list[dict[str, Any]]) -> str:
    """Changes whenever an item or a label changes, so columns scored on an older golden
    set are never shown next to columns scored on this one."""
    body = json.dumps(golden_alerts, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(body.encode("utf-8")).hexdigest()[:16]


def as_scanner_alerts(golden_alerts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [{k: a[k] for k in ALERT_FIELDS} for a in golden_alerts]


def load_policies(policy_pack: str | Path = DEFAULT_POLICY_PACK) -> dict[str, dict[str, str]]:
    """rule_id -> {category, title, rule_text}, read from the YAML rule book (source of truth)."""
    import yaml

    data = yaml.safe_load(Path(policy_pack).read_text(encoding="utf-8")) or {}
    return {str(p["rule_id"]).upper(): {"category": str(p.get("category", "")).upper(),
                                         "title": str(p.get("title", "")),
                                         "rule_text": str(p.get("rule_text", ""))}
            for p in data.get("policies") or [] if p.get("rule_id")}


def citation_verified(rule_id: Optional[str], quote: Optional[str],
                      policies: dict[str, dict[str, str]]) -> bool:
    """The same check for every column: the cited rule is in the rule book and the quote
    appears in its text (whitespace and case ignored, as in validation.check_citation)."""
    rule = policies.get(str(rule_id or "").strip().upper())
    q = _normalise(quote or "")
    return bool(rule and q and q in _normalise(rule["rule_text"]))


def evaluate_predictions(
    golden_alerts: list[dict[str, Any]],
    predictions: list[dict[str, Any]],
    cost_usd: float = 0.0,
    latency_s: float = 0.0,
    llm_calls: int = 0,
) -> EvalMetrics:
    """Precision/recall are for "this alert is a real problem" (DRAFT_TICKET). Category and
    rule-id accuracy are over the items that should be tickets; the citation pass rate is
    over the tickets the system actually drafted."""
    by_id: dict[str, dict[str, Any]] = {}
    for pred in predictions:
        iid = pred.get("issue_id") or make_issue_id(
            pred.get("file_path", ""), int(pred.get("line_number", 0)), pred.get("semgrep_rule_id", ""))
        by_id[iid] = pred

    tp = fp = tn = fn = 0
    correct_category = correct_rule = expected_drafts = drafts_predicted = verified = 0

    for expected in golden_alerts:
        pred = by_id.get(expected["issue_id"], {})
        is_pred_draft = pred.get("predicted_decision") == Decision.DRAFT_TICKET.value
        is_exp_draft = expected["expected_decision"] == Decision.DRAFT_TICKET.value
        expected_drafts += is_exp_draft
        if is_pred_draft:
            drafts_predicted += 1
            verified += bool(pred.get("citation_quote_verified", False))

        if is_pred_draft and is_exp_draft:
            tp += 1
            pred_cat = str(pred.get("predicted_category") or "").upper()
            if pred_cat and pred_cat == str(expected.get("expected_category") or "").upper():
                correct_category += 1
            pred_rule = str(pred.get("predicted_rule_id") or "").upper().strip()
            if pred_rule and pred_rule == str(expected.get("expected_rule_id") or "").upper().strip():
                correct_rule += 1
        elif is_pred_draft:
            fp += 1
        elif is_exp_draft:
            fn += 1
        else:
            tn += 1

    total = len(golden_alerts)
    prec = tp / (tp + fp) if (tp + fp) else 0.0
    rec = tp / (tp + fn) if (tp + fn) else 0.0
    return EvalMetrics(
        total_alerts=total, tp=tp, fp=fp, tn=tn, fn=fn,
        decision_accuracy=(tp + tn) / total if total else 0.0,
        precision=prec,
        recall=rec,
        f1_score=(2 * prec * rec) / (prec + rec) if (prec + rec) else 0.0,
        category_accuracy=correct_category / expected_drafts if expected_drafts else 0.0,
        exact_rule_match=correct_rule / expected_drafts if expected_drafts else 0.0,
        citation_pass_rate=verified / drafts_predicted if drafts_predicted else 0.0,
        cost_usd=cost_usd,
        latency_s=latency_s,
        llm_calls=llm_calls,
    )


def _usage(llm: LLMClient) -> tuple[int, float, float]:
    s = llm.stats
    return s["calls"], s["live_cost_usd"] + s["replayed_cost_usd"], s.get("model_seconds", 0.0)


def _since(llm: LLMClient, before: tuple[int, float, float]) -> tuple[int, float, float]:
    now = _usage(llm)
    return now[0] - before[0], now[1] - before[1], now[2] - before[2]


# --------------------------------------------------------------------------- baseline 1: flag-all

def _category_of(semgrep_rule_id: str) -> str:
    if semgrep_rule_id.startswith("BUG"):
        return "BUG_RISK"
    if semgrep_rule_id.startswith("STYLE"):
        return "STYLE"
    return "SECURITY"


def run_baseline_flag_everything(
    golden_alerts: list[dict[str, Any]],
) -> tuple[EvalMetrics, list[dict[str, Any]]]:
    """Every alert becomes a ticket. Recall is 100% by construction; precision shows the noise
    a team would wade through without triage. No quote, so no citation passes."""
    t0 = time.perf_counter()
    predictions = []
    for alert in golden_alerts:
        parts = alert["semgrep_rule_id"].split("-")
        predictions.append({
            "issue_id": alert["issue_id"],
            "file_path": alert["file_path"],
            "line_number": alert["line_number"],
            "semgrep_rule_id": alert["semgrep_rule_id"],
            "predicted_decision": Decision.DRAFT_TICKET.value,
            "predicted_category": _category_of(alert["semgrep_rule_id"]),
            "predicted_rule_id": "-".join(parts[:2]) if len(parts) >= 2 else alert["semgrep_rule_id"],
            "citation_quote_verified": False,
            "reason": "Flag-all baseline: every alert is a ticket.",
        })
    metrics = evaluate_predictions(golden_alerts, predictions, latency_s=time.perf_counter() - t0)
    return metrics, predictions


# --------------------------------------------------------------------------- baseline 2: single prompt

SINGLE_PROMPT_SYSTEM = """You review C# code for Contoso. You are given one static-analysis alert, the code around it, and Contoso's complete rule book.
In one answer, decide whether the alert is a real problem in this code, and if it is, which Contoso rule it breaks.

Reply with one JSON object and nothing else:
{"decision": "DRAFT_TICKET" or "IGNORE_FALSE_POSITIVE",
 "category": "SECURITY", "BUG_RISK" or "STYLE" (null if IGNORE_FALSE_POSITIVE),
 "rule_id": the Contoso rule id it breaks, e.g. "SEC-002" (null if IGNORE_FALSE_POSITIVE),
 "citation_quote": a sentence copied word for word from that rule's text ("" if IGNORE_FALSE_POSITIVE),
 "reason": one sentence}

If the code is not actually a problem (test code, safe input, a scanner misfire), or no rule in the rule book covers it, answer IGNORE_FALSE_POSITIVE."""


def format_rule_book(policies: dict[str, dict[str, str]]) -> str:
    return "\n".join(f"{rid} [{p['category']}] {p['title']}: {p['rule_text']}"
                     for rid, p in policies.items())


def format_single_prompt(alert: dict[str, Any], rule_book: str) -> str:
    surrounding = extract_surrounding_code(alert["file_path"], alert["line_number"])
    return (f"Contoso rule book:\n{rule_book}\n\n"
            f"Static-analysis alert:\n"
            f"File: {alert['file_path']}\nLine: {alert['line_number']}\n"
            f"Semgrep rule: {alert['semgrep_rule_id']}\nMessage: {alert['message']}\n"
            f"Flagged code:\n{alert['code_snippet']}\n\n"
            f"Code around it (the flagged line is marked >>):\n{surrounding}\n\n"
            f"Answer with the JSON object only.")


_JSON_OBJECT = re.compile(r"\{.*\}", re.DOTALL)


def parse_single_prompt(text: str) -> Optional[dict[str, Any]]:
    match = _JSON_OBJECT.search(text or "")
    if not match:
        return None
    try:
        data = json.loads(match.group(0))
    except json.JSONDecodeError:
        return None
    return data if isinstance(data, dict) else None


def run_baseline_single_prompt(
    golden_alerts: list[dict[str, Any]],
    llm: LLMClient,
    *,
    policy_pack: str | Path = DEFAULT_POLICY_PACK,
) -> tuple[EvalMetrics, list[dict[str, Any]]]:
    """One call per alert, everything in one prompt. An answer that is not valid JSON counts
    as IGNORE (and is marked parse_error), exactly as a pipeline with no contract would lose it."""
    policies = load_policies(policy_pack)
    book = format_rule_book(policies)
    before = _usage(llm)
    predictions = []
    for alert in as_scanner_alerts(golden_alerts):
        resp = llm.complete([{"role": "user", "content": format_single_prompt(alert, book)}],
                            system=SINGLE_PROMPT_SYSTEM)
        answer = parse_single_prompt(resp.text)
        is_draft = bool(answer) and str(answer.get("decision", "")).strip().upper() == Decision.DRAFT_TICKET.value
        rule = str(answer.get("rule_id") or "").strip().upper() if is_draft else None
        quote = str(answer.get("citation_quote") or "") if is_draft else ""
        predictions.append({
            "issue_id": alert["issue_id"],
            "file_path": alert["file_path"],
            "line_number": alert["line_number"],
            "semgrep_rule_id": alert["semgrep_rule_id"],
            "predicted_decision": (Decision.DRAFT_TICKET if is_draft else Decision.IGNORE_FALSE_POSITIVE).value,
            "predicted_category": (str(answer.get("category") or "").strip().upper() or None) if is_draft else None,
            "predicted_rule_id": rule or None,
            "citation_quote": quote,
            "citation_quote_verified": is_draft and citation_verified(rule, quote, policies),
            "parse_error": answer is None,
            "reason": str(answer.get("reason", "")) if answer else resp.text[:300],
        })
    calls, cost, seconds = _since(llm, before)
    return evaluate_predictions(golden_alerts, predictions, cost, seconds, calls), predictions


# --------------------------------------------------------------------------- Docker Locker

def run_docker_locker_eval(
    golden_alerts: list[dict[str, Any]],
    llm: LLMClient,
    *,
    tool_mode: str = "agent",
    workspace: Optional[Path | str] = None,
    guards: Guardrails = ALL_ON,
    audit_log: Optional[Path | str] = None,
    chroma_dir: Optional[Path | str] = None,
) -> tuple[EvalMetrics, list[dict[str, Any]]]:
    """The scan --eval path with the golden alerts in place of the scanner's: Agent 1, then
    Agent 2 over the read MCP server, with the rule-mapping check and the guardrails. If the
    read server cannot start, the eval fails: it never falls back to calling tools in-process."""
    ws = Path(workspace or Path.cwd()).resolve()
    policy_pack = ws / DEFAULT_POLICY_PACK
    chroma_dir = Path(chroma_dir) if chroma_dir else ws / DEFAULT_CHROMA_DIR
    policies = load_policies(policy_pack)
    audit_path = Path(audit_log or os.environ.get("LOCKER_AUDIT_LOG", "logs/audit.jsonl"))
    audit = AuditLog(audit_path if audit_path.is_absolute() else ws / audit_path)
    audit.event("eval_start", model=llm.model, llm_mode=llm.mode, tool_mode=tool_mode,
                alerts=len(golden_alerts))

    previous = Path.cwd()
    os.chdir(ws)  # Agent 1 reads source files by project-relative path, as in run_pipeline
    try:
        before = _usage(llm)
        findings, records = triage_alerts(as_scanner_alerts(golden_alerts), llm, audit, guards=guards)
        read_env = read_server_env(workspace=ws, run_id=audit.run_id, audit_log=audit.path or "",
                                   chroma_dir=chroma_dir, policy_pack=policy_pack)
        with McpStdioBackend.for_module("docker_locker.read_server", env=read_env, cwd=ws) as read_mcp:
            agent2 = PolicyResearcher(llm, make_agent2_tools(read_mcp, audit), audit,
                                      tool_mode=tool_mode, guards=guards,
                                      rule_mapping=load_rule_mapping(policy_pack))
            tickets, failed = agent2.research_all(findings)
        calls, cost, seconds = _since(llm, before)
    finally:
        os.chdir(previous)

    triage = {r.issue_id: r for r in records}
    ticket_by_id = {t.issue_id: t for t in tickets}
    failed_ids = set(failed)
    predictions: list[dict[str, Any]] = []
    for alert in golden_alerts:
        iid = alert["issue_id"]
        rec, ticket = triage.get(iid), ticket_by_id.get(iid)
        is_draft = bool(ticket and ticket.triage_decision is Decision.DRAFT_TICKET)
        if rec is None or rec.decision is Decision.IGNORE_FALSE_POSITIVE:
            stage = "agent1_ignored"
        elif iid in failed_ids:
            stage = "agent2_failed_closed"
        else:
            stage = "agent2_draft" if is_draft else "agent2_no_rule"
        predictions.append({
            "issue_id": iid,
            "file_path": alert["file_path"],
            "line_number": alert["line_number"],
            "semgrep_rule_id": alert["semgrep_rule_id"],
            "stage": stage,
            "predicted_decision": (Decision.DRAFT_TICKET if is_draft else Decision.IGNORE_FALSE_POSITIVE).value,
            "predicted_category": ticket.category.value if is_draft and ticket.category else None,
            "predicted_rule_id": ticket.guideline_citation if is_draft else None,
            "citation_quote": ticket.citation_quote if is_draft else "",
            "citation_quote_verified": is_draft and citation_verified(
                ticket.guideline_citation, ticket.citation_quote, policies),
            "triage_reason": rec.reason if rec else "",
            "ticket_description": ticket.ticket_description if ticket else "",
        })
    audit.event("eval_end", llm_calls=calls, cost_usd=round(cost, 6))
    return evaluate_predictions(golden_alerts, predictions, cost, seconds, calls), predictions


# --------------------------------------------------------------------------- retrieval test

def _recall(cases: Sequence[tuple[str, list[str]]]) -> dict[str, Any]:
    """cases: (expected rule id, ranked ids returned)."""
    n = len(cases) or 1
    r1 = sum(1 for exp, got in cases if got[:1] == [exp])
    r3 = sum(1 for exp, got in cases if exp in got[:3])
    return {"recall@1": round(r1 / n * 100, 1), "recall@3": round(r3 / n * 100, 1),
            "misses_at_1": [{"expected": exp, "got": got[:3]} for exp, got in cases if got[:1] != [exp]]}


def run_retrieval_benchmark(
    golden_alerts: Optional[list[dict[str, Any]]] = None,
    *,
    chroma_dir: Optional[Path | str] = None,
    test_pairs: Sequence[dict[str, str]] = RETRIEVAL_TEST_PAIRS,
    query_fn: Optional[Callable[..., list[dict[str, Any]]]] = None,
) -> dict[str, Any]:
    """Recall@1 and @3 of the policy search, using the same function the read server's
    query_policies tool calls.

    Part 1, paraphrased questions (12): semantic search, with and without the category filter.
    Part 2, the golden set's real alerts (the true positives): the searches Agent 2 can make.
      - snippet search: the flagged code as the query (prefetch's second step)
      - message search: the Semgrep message as the query
      - exact id lookup, then snippet search: what prefetch does
    recall@1 is also what a k=1 setting would get, so it shows what k=3 buys.
    """
    if query_fn is None:
        from .read_tools import query_policies
        query_fn = partial(query_policies, chroma_dir=str(chroma_dir or DEFAULT_CHROMA_DIR))

    def ranked(**kwargs: Any) -> list[str]:
        return [r.get("rule_id", "") for r in query_fn(n_results=5, **kwargs)]

    part1 = {
        "A: semantic search": _recall([(p["rule_id"], ranked(query=p["query"])) for p in test_pairs]),
        "B: semantic + category filter": _recall(
            [(p["rule_id"], ranked(query=p["query"], category=p["category"])) for p in test_pairs]),
    }
    report: dict[str, Any] = {"paraphrase_queries": {"count": len(test_pairs), "settings": part1}}

    if golden_alerts:
        real = [a for a in golden_alerts if a.get("expected_rule_id")]

        def exact_then_snippet(a: dict[str, Any]) -> list[str]:
            out = ranked(rule_id=a["semgrep_rule_id"])[:1]
            return out + [r for r in ranked(query=a["code_snippet"][:300]) if r not in out]

        part2 = {
            "snippet search": _recall([(a["expected_rule_id"], ranked(query=a["code_snippet"][:300])) for a in real]),
            "message search": _recall([(a["expected_rule_id"], ranked(query=a["message"])) for a in real]),
            "exact id lookup, then snippet search (prefetch)": _recall(
                [(a["expected_rule_id"], exact_then_snippet(a)) for a in real]),
        }
        report["golden_alerts"] = {"count": len(real), "settings": part2}
    return report


def format_retrieval_table(report: dict[str, Any]) -> str:
    lines = []
    for key, title in (("paraphrase_queries", "Paraphrased questions"),
                       ("golden_alerts", "Golden-set alerts (true positives)")):
        if key not in report:
            continue
        part = report[key]
        lines += [f"{title} ({part['count']} queries)", "",
                  "| Setting | Recall@1 | Recall@3 | Missed at rank 1 |", "|---|---|---|---|"]
        for name, r in part["settings"].items():
            missed = ", ".join(f"{m['expected']} (got {m['got'][0] if m['got'] else 'nothing'})"
                               for m in r["misses_at_1"]) or "none"
            lines.append(f"| {name} | {r['recall@1']}% | {r['recall@3']}% | {missed} |")
        lines.append("")
    return "\n".join(lines)


# --------------------------------------------------------------------------- comparison

def docker_locker_label(model: str, tool_mode: str) -> str:
    return f"Docker Locker ({model}{', prefetch' if tool_mode == 'prefetch' else ''})"


def run_model_comparison(
    golden_alerts: list[dict[str, Any]],
    llm: LLMClient,
    *,
    workspace: Optional[Path | str] = None,
    tool_mode: str = "agent",
) -> tuple[dict[str, EvalMetrics], dict[str, list[dict[str, Any]]]]:
    """Flag-all, plus a single-prompt column and a Docker Locker column for this model."""
    ws = Path(workspace or Path.cwd()).resolve()
    m_raw, p_raw = run_baseline_flag_everything(golden_alerts)
    previous = Path.cwd()
    os.chdir(ws)
    try:
        m_sp, p_sp = run_baseline_single_prompt(golden_alerts, llm, policy_pack=ws / DEFAULT_POLICY_PACK)
    finally:
        os.chdir(previous)
    m_dl, p_dl = run_docker_locker_eval(golden_alerts, llm, tool_mode=tool_mode, workspace=ws)
    names = (FLAG_ALL, f"Single prompt ({llm.model})", docker_locker_label(llm.model, tool_mode))
    return dict(zip(names, (m_raw, m_sp, m_dl))), dict(zip(names, (p_raw, p_sp, p_dl)))


def merge_comparison(path: Path, metrics: dict[str, EvalMetrics], predictions: dict[str, list],
                     meta: dict[str, Any], *, fresh: bool = False) -> tuple[dict[str, Any], bool]:
    """Adds this run's columns to the saved comparison. Returns (file contents, started_over).
    The file starts over when asked to, or when it was scored on a different golden set."""
    data: dict[str, Any] = {}
    if path.exists() and not fresh:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            data = {}
    started_over = bool(data) and data.get("golden_set_fingerprint") != meta["golden_set_fingerprint"]
    if started_over or not data:
        data = {"golden_set": meta["golden_set"], "golden_set_fingerprint": meta["golden_set_fingerprint"],
                "alerts": meta["alerts"], "columns": {}, "predictions": {}}
    run_meta = {k: meta[k] for k in ("model", "llm_mode", "tool_mode", "timestamp")}
    for name, m in metrics.items():
        data["columns"][name] = {**asdict(m), **({} if name == FLAG_ALL else run_meta)}
        data["predictions"][name] = predictions[name]
    order = [FLAG_ALL] + [n for n in data["columns"] if n != FLAG_ALL]
    data["columns"] = {n: data["columns"][n] for n in order}
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return data, started_over


def format_comparison_table(comparison_results: dict[str, EvalMetrics]) -> str:
    headers = ["Metric"] + list(comparison_results.keys())
    rows = [
        ("Alerts", lambda m: str(m.total_alerts)),
        ("Decision accuracy", lambda m: f"{m.decision_accuracy * 100:.1f}%"),
        ("Precision (real problem)", lambda m: f"{m.precision * 100:.1f}%"),
        ("Recall (real problem)", lambda m: f"{m.recall * 100:.1f}%"),
        ("F1", lambda m: f"{m.f1_score * 100:.1f}%"),
        ("Category accuracy", lambda m: f"{m.category_accuracy * 100:.1f}%"),
        ("Exact rule-id match", lambda m: f"{m.exact_rule_match * 100:.1f}%"),
        ("Citation check passed", lambda m: f"{m.citation_pass_rate * 100:.1f}%"),
        ("Model calls", lambda m: str(m.llm_calls)),
        ("Cost (USD)", lambda m: f"${m.cost_usd:.4f}"),
        ("Model time (s)", lambda m: f"{m.latency_s:.1f}"),
    ]
    widths = [max(len(headers[0]), *(len(r[0]) for r in rows))]
    for name, m in comparison_results.items():
        widths.append(max(len(name), *(len(fn(m)) for _, fn in rows)))
    line = lambda cells: "| " + " | ".join(c.ljust(w) for c, w in zip(cells, widths)) + " |"
    out = [line(headers), "| " + " | ".join("-" * w for w in widths) + " |"]
    for label, fn in rows:
        out.append(line([label] + [fn(m) for m in comparison_results.values()]))
    return "\n".join(out)


# --------------------------------------------------------------------------- CLI

def build_eval_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="docker-locker eval",
        description="Score Docker Locker and baselines on the labelled golden set.")
    p.add_argument("--golden-set", default=str(DEFAULT_GOLDEN_SET_PATH), help="labelled golden set JSON")
    p.add_argument("--compare", action="store_true",
                   help="flag-all + single prompt + Docker Locker for the model in .env; "
                        "adds its columns to the comparison file")
    p.add_argument("--fresh", action="store_true", help="with --compare: start the comparison file over")
    p.add_argument("--retrieval-test", action="store_true", help="recall@1/@3 of the policy search")
    p.add_argument("--tool-mode", choices=["agent", "prefetch"], default="agent", help="Agent 2 tool mode")
    p.add_argument("--results", "--output", dest="results", default=None,
                   help=f"results file (default: {DEFAULT_COMPARISON_RESULTS.as_posix()} with --compare, "
                        f"else {DEFAULT_SINGLE_RESULTS.as_posix()})")
    p.add_argument("--workspace", default=".", help="project root")
    return p


def main(argv: Optional[list[str]] = None) -> int:
    args = build_eval_parser().parse_args(argv)
    ws = Path(args.workspace).resolve()
    golden_path = Path(args.golden_set)
    golden_path = golden_path if golden_path.is_absolute() else ws / golden_path
    if not golden_path.exists():
        print(f"Error: golden set not found at {golden_path}", file=sys.stderr)
        return 1
    golden = load_golden_set(golden_path)
    print(f"\nGolden set: {len(golden)} labelled alerts ({golden_path.name})")

    previous = Path.cwd()
    os.chdir(ws)  # .env paths (cache, spend ledger, audit log) are project-relative
    try:
        retrieval = None
        if args.retrieval_test:
            print("\n=== Policy search: recall@k ===\n")
            retrieval = run_retrieval_benchmark(golden, chroma_dir=ws / DEFAULT_CHROMA_DIR)
            print(format_retrieval_table(retrieval))
            if not args.compare:
                out = Path(args.results or DEFAULT_SINGLE_RESULTS.with_name("retrieval_results.json"))
                out.parent.mkdir(parents=True, exist_ok=True)
                out.write_text(json.dumps(retrieval, indent=2) + "\n", encoding="utf-8")
                print(f"Saved to {out.as_posix()}\n")
                return 0

        llm = LLMClient.from_env()
        if args.compare:
            print(f"\n=== Comparison for {llm.model} ({llm.mode} mode, tool mode {args.tool_mode}) ===")
            metrics, preds = run_model_comparison(golden, llm, workspace=ws, tool_mode=args.tool_mode)
            meta = {"golden_set": golden_path.relative_to(ws).as_posix() if golden_path.is_relative_to(ws)
                    else str(golden_path), "golden_set_fingerprint": golden_fingerprint(golden),
                    "alerts": len(golden), "model": llm.model, "llm_mode": llm.mode,
                    "tool_mode": args.tool_mode, "timestamp": time.strftime("%Y-%m-%d %H:%M:%S")}
            out = Path(args.results or DEFAULT_COMPARISON_RESULTS)
            data, started_over = merge_comparison(out, metrics, preds, meta, fresh=args.fresh)
            if retrieval is not None:
                data["retrieval"] = retrieval
                out.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            if started_over:
                print("(The golden set changed since the saved columns were scored, so the comparison started over.)")
            table = {n: EvalMetrics.from_saved(c) for n, c in data["columns"].items()}
            print("\n" + format_comparison_table(table) + "\n")
            print("Cost and model time are those of the original live calls (replay keeps them).")
            print(f"Saved to {out.as_posix()}  (run again with another model to add its columns)\n")
            return 0

        print(f"\nDocker Locker on the golden set ({llm.model}, {llm.mode} mode, tool mode {args.tool_mode})...")
        metrics, preds = run_docker_locker_eval(golden, llm, tool_mode=args.tool_mode, workspace=ws)
        print("\n=== Results ===")
        for k, v in metrics.as_dict().items():
            print(f"  {k:25s}: {v}")
        out = Path(args.results or DEFAULT_SINGLE_RESULTS)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps({"model": llm.model, "llm_mode": llm.mode, "tool_mode": args.tool_mode,
                                   "metrics": metrics.as_dict(), "predictions": preds}, indent=2) + "\n",
                       encoding="utf-8")
        print(f"\nSaved to {out.as_posix()}\n")
        return 0
    except ReplayMiss as exc:
        print(f"\nReplay cache miss: {exc}\nThis model's eval has not been recorded yet. "
              "Run it once with LOCKER_LLM_MODE=record.", file=sys.stderr)
        return 2
    except SpendCapExceeded as exc:
        print(f"\nStopped: {exc}", file=sys.stderr)
        return 3
    except LLMError as exc:
        print(f"\nModel error: {exc}", file=sys.stderr)
        return 4
    finally:
        os.chdir(previous)


if __name__ == "__main__":
    sys.exit(main())
