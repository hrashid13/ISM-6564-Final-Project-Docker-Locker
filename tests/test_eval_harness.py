"""The evaluation harness and the golden set.

Every column the harness reports comes from a run; these tests check that, the scoring
arithmetic, and that the golden set's alerts point at the code they describe."""
from __future__ import annotations

import json
import re
import shutil
from pathlib import Path

import pytest
import yaml

from docker_locker import eval_harness as eh
from docker_locker.eval_harness import (
    EvalMetrics,
    as_scanner_alerts,
    citation_verified,
    evaluate_predictions,
    format_comparison_table,
    load_golden_set,
    load_policies,
    merge_comparison,
    parse_single_prompt,
    run_baseline_flag_everything,
    run_baseline_single_prompt,
    run_docker_locker_eval,
    run_retrieval_benchmark,
)
from docker_locker.llm_client import LLMClient, RawCompletion
from docker_locker.models import make_issue_id
from docker_locker.pipeline import main as pipeline_main
from test_pipeline import ContentScriptedModel

ROOT = Path(__file__).resolve().parent.parent
GOLDEN_SET_PATH = ROOT / "data" / "golden_set.json"
POLICY_PACK = ROOT / "rules" / "policy_pack.yml"


def fake_llm(backend) -> LLMClient:
    llm = LLMClient(mode="live", api_key="fake", cache_dir="unused", model="fake-model")
    llm._backend = backend
    return llm


# --------------------------------------------------------------------------- the golden set

def test_golden_set_schema_and_distribution():
    alerts = load_golden_set(GOLDEN_SET_PATH)
    assert len(alerts) == 26  # the brief asks for at least 20

    required = {"issue_id", "file_path", "line_number", "semgrep_rule_id", "code_snippet", "message",
                "severity", "expected_decision", "expected_category", "expected_rule_id", "label_type",
                "reason", "alert_source"}
    counts = {"true_positive": 0, "false_positive_noise": 0, "no_matching_guideline": 0}
    categories = set()
    for a in alerts:
        assert not required - set(a), f"{a['issue_id']} is missing {required - set(a)}"
        assert a["alert_source"] in ("semgrep", "synthetic")
        counts[a["label_type"]] += 1
        if a["label_type"] == "true_positive":
            assert a["expected_decision"] == "DRAFT_TICKET" and a["expected_rule_id"]
            categories.add(a["expected_category"])
        else:
            assert a["expected_decision"] == "IGNORE_FALSE_POSITIVE"
    assert counts == {"true_positive": 12, "false_positive_noise": 12, "no_matching_guideline": 2}
    assert categories == {"SECURITY", "BUG_RISK", "STYLE"}


def test_golden_issue_ids_match_the_scanner():
    """The stored id must be the one a scan makes for the same alert (file, line, rule)."""
    for a in json.loads(GOLDEN_SET_PATH.read_text(encoding="utf-8")):
        assert a["issue_id"] == make_issue_id(a["file_path"], a["line_number"], a["semgrep_rule_id"])


def test_golden_lines_point_at_the_flagged_code():
    """The off-by-one bug: an alert's line must hold the first line of its snippet, or Agent 1's
    '>>' marker points at the wrong code. (The two dependency alerts are synthetic: their
    snippet is a package reference that is not in any .cs file.)"""
    for a in load_golden_set(GOLDEN_SET_PATH):
        if a["semgrep_rule_id"].startswith("DEP-"):
            continue
        lines = (ROOT / a["file_path"]).read_text(encoding="utf-8").splitlines()
        first = a["code_snippet"].splitlines()[0].strip()
        assert first and first in lines[a["line_number"] - 1], (
            f"{a['file_path']}:{a['line_number']} is {lines[a['line_number'] - 1].strip()!r}, "
            f"not {first!r}")


def test_golden_expected_rules_exist_in_the_rule_book():
    policies = load_policies(POLICY_PACK)
    for a in load_golden_set(GOLDEN_SET_PATH):
        if a["expected_rule_id"]:
            assert a["expected_rule_id"] in policies, a["expected_rule_id"]
            assert policies[a["expected_rule_id"]]["category"] == a["expected_category"]


def test_labels_never_reach_the_model():
    alert = as_scanner_alerts(load_golden_set(GOLDEN_SET_PATH))[0]
    assert set(alert) == set(eh.ALERT_FIELDS)
    assert not {"expected_decision", "expected_rule_id", "reason", "label_type"} & set(alert)


# --------------------------------------------------------------------------- scoring

def test_evaluate_predictions_scoring():
    golden = [
        {"issue_id": "1", "expected_decision": "DRAFT_TICKET", "expected_category": "SECURITY", "expected_rule_id": "SEC-001"},
        {"issue_id": "2", "expected_decision": "DRAFT_TICKET", "expected_category": "BUG_RISK", "expected_rule_id": "BUG-002"},
        {"issue_id": "3", "expected_decision": "IGNORE_FALSE_POSITIVE", "expected_category": None, "expected_rule_id": None},
        {"issue_id": "4", "expected_decision": "IGNORE_FALSE_POSITIVE", "expected_category": None, "expected_rule_id": None},
    ]
    preds = [
        {"issue_id": "1", "predicted_decision": "DRAFT_TICKET", "predicted_category": "SECURITY",
         "predicted_rule_id": "SEC-001", "citation_quote_verified": True},          # TP
        {"issue_id": "2", "predicted_decision": "IGNORE_FALSE_POSITIVE"},             # FN
        {"issue_id": "3", "predicted_decision": "DRAFT_TICKET", "predicted_category": "STYLE",
         "predicted_rule_id": "STYLE-001", "citation_quote_verified": False},        # FP
        {"issue_id": "4", "predicted_decision": "IGNORE_FALSE_POSITIVE"},             # TN
    ]
    m = evaluate_predictions(golden, preds, cost_usd=0.01, latency_s=1.5, llm_calls=7)
    assert (m.tp, m.fn, m.fp, m.tn) == (1, 1, 1, 1)
    for value in (m.decision_accuracy, m.precision, m.recall, m.f1_score, m.category_accuracy,
                  m.exact_rule_match, m.citation_pass_rate):
        assert value == 0.5
    assert m.as_dict()["llm_calls"] == 7 and m.as_dict()["f1_score_pct"] == 50.0


def test_missing_prediction_counts_as_ignore():
    golden = [{"issue_id": "1", "expected_decision": "DRAFT_TICKET", "expected_category": "SECURITY",
               "expected_rule_id": "SEC-001"}]
    assert evaluate_predictions(golden, []).fn == 1


def test_citation_check_uses_the_rule_book():
    policies = load_policies(POLICY_PACK)
    text = policies["SEC-002"]["rule_text"]
    sentence = text.split(". ")[0]
    assert citation_verified("SEC-002", sentence, policies)
    assert citation_verified("sec-002", "  " + sentence.upper() + " ", policies)   # case/space ignored
    assert not citation_verified("SEC-002", "Never use SQL.", policies)            # not in the rule
    assert not citation_verified("SEC-001", sentence, policies)                    # wrong rule
    assert not citation_verified("SEC-999", sentence, policies)                    # no such rule
    assert not citation_verified("SEC-002", "", policies)


# --------------------------------------------------------------------------- baselines

def test_baseline_flag_everything():
    alerts = load_golden_set(GOLDEN_SET_PATH)
    m, preds = run_baseline_flag_everything(alerts)
    assert (m.total_alerts, m.tp, m.fn, m.fp, m.tn) == (26, 12, 0, 14, 0)
    d = m.as_dict()
    assert d["recall_pct"] == 100.0 and d["decision_accuracy_pct"] == 46.2
    assert d["exact_rule_match_pct"] == 100.0   # read off the Semgrep id
    assert d["citation_pass_rate_pct"] == 0.0   # no quote at all
    assert m.cost_usd == 0.0 and m.llm_calls == 0


class SinglePromptModel:
    """Test files are noise; otherwise cite the rule named by the Semgrep id, quoting the
    rule book line from the prompt. One alert gets a broken answer."""

    def __init__(self):
        self.calls = 0

    def complete(self, *, model, system, messages, tools, temperature, max_tokens):
        self.calls += 1
        assert system == eh.SINGLE_PROMPT_SYSTEM and not tools   # no tools in this baseline
        prompt = messages[0]["content"]
        assert "Contoso rule book:" in prompt and "expected_decision" not in prompt
        sid = re.search(r"Semgrep rule: (\S+)", prompt).group(1)
        if "ShipmentTracker" in prompt and sid.startswith("STYLE"):
            return RawCompletion("I think this is fine.", [], "end_turn", 100, 5)
        if "Tests.cs" in prompt:
            return RawCompletion(json.dumps({"decision": "IGNORE_FALSE_POSITIVE", "category": None,
                                             "rule_id": None, "citation_quote": "", "reason": "test"}),
                                 [], "end_turn", 100, 20)
        rid = "-".join(sid.split("-")[:2])
        line = re.search(rf"^{re.escape(rid)} \[(\w+)\] [^:]+: (.+)$", prompt, re.M)
        if not line:
            return RawCompletion('{"decision": "IGNORE_FALSE_POSITIVE"}', [], "end_turn", 100, 5)
        return RawCompletion("```json\n" + json.dumps({
            "decision": "DRAFT_TICKET", "category": line.group(1), "rule_id": rid,
            "citation_quote": line.group(2).split(". ")[0], "reason": "breaks the rule"}) + "\n```",
            [], "end_turn", 100, 30)


def test_single_prompt_baseline_makes_real_calls(monkeypatch):
    monkeypatch.chdir(ROOT)  # source context is project-relative
    alerts = load_golden_set(GOLDEN_SET_PATH)
    backend = SinglePromptModel()
    m, preds = run_baseline_single_prompt(alerts, fake_llm(backend), policy_pack=POLICY_PACK)
    assert backend.calls == len(alerts) == m.llm_calls
    by_file = {(p["file_path"], p["semgrep_rule_id"]): p for p in preds}
    broken = by_file[("contoso-sample-C#-files/ShipmentTracker.cs", "STYLE-001-INEFFICIENT-STRING-COMPARE")]
    assert broken["parse_error"] and broken["predicted_decision"] == "IGNORE_FALSE_POSITIVE"
    drafts = [p for p in preds if p["predicted_decision"] == "DRAFT_TICKET"]
    assert drafts and all(p["citation_quote_verified"] for p in drafts)
    assert m.fn >= 1   # the broken answer cost a true positive


def test_parse_single_prompt():
    assert parse_single_prompt('Sure! {"decision": "DRAFT_TICKET"} done')["decision"] == "DRAFT_TICKET"
    assert parse_single_prompt("no json here") is None
    assert parse_single_prompt("{not json}") is None


# --------------------------------------------------------------------------- Docker Locker

@pytest.fixture
def chroma_copy(tmp_path):
    dst = tmp_path / "chroma"
    shutil.copytree(ROOT / "data" / "chroma", dst)
    return dst


def test_docker_locker_eval_runs_the_pipeline_path(tmp_path, chroma_copy):
    """Real read MCP server, real rule book, scripted model (test files are noise)."""
    alerts = load_golden_set(GOLDEN_SET_PATH)
    llm = fake_llm(ContentScriptedModel())
    m, preds = run_docker_locker_eval(alerts, llm, workspace=ROOT, chroma_dir=chroma_copy,
                                      audit_log=tmp_path / "audit.jsonl")
    assert len(preds) == len(alerts) and m.llm_calls == llm.stats["calls"] > 0
    stages = {p["stage"] for p in preds}
    assert {"agent1_ignored", "agent2_draft", "agent2_no_rule"} <= stages
    for p in preds:
        if "Tests.cs" in p["file_path"]:
            assert p["stage"] == "agent1_ignored"
        if p["semgrep_rule_id"].startswith("DEP-"):
            assert p["stage"] == "agent2_no_rule"   # no Contoso rule covers dependency upgrades
        if p["stage"] == "agent2_draft":
            assert p["citation_quote_verified"]
    audit = (tmp_path / "audit.jsonl").read_text(encoding="utf-8")
    assert '"eval_start"' in audit and "query_policies" in audit   # tools went over MCP


def test_docker_locker_eval_has_no_in_process_fallback(monkeypatch, tmp_path, chroma_copy):
    def broken(*a, **k):
        raise RuntimeError("read server failed to start")
    monkeypatch.setattr(eh.McpStdioBackend, "for_module", broken)
    with pytest.raises(RuntimeError, match="read server"):
        run_docker_locker_eval(load_golden_set(GOLDEN_SET_PATH), fake_llm(ContentScriptedModel()),
                               workspace=ROOT, chroma_dir=chroma_copy, audit_log=tmp_path / "a.jsonl")


# --------------------------------------------------------------------------- comparison file

def _metrics(acc: float) -> EvalMetrics:
    return EvalMetrics(26, 1, 1, 1, 1, acc, 0.5, 0.5, 0.5, 0.5, 0.5, 0.5, 0.01, 2.0, 5)


def test_comparison_columns_accumulate_per_model(tmp_path):
    out = tmp_path / "cmp.json"
    meta = {"golden_set": "g", "golden_set_fingerprint": "f1", "alerts": 26, "llm_mode": "replay",
            "tool_mode": "agent", "timestamp": "t"}
    merge_comparison(out, {eh.FLAG_ALL: _metrics(0.4), "Single prompt (a)": _metrics(0.5),
                           "Docker Locker (a)": _metrics(0.9)},
                     {eh.FLAG_ALL: [], "Single prompt (a)": [], "Docker Locker (a)": []}, {**meta, "model": "a"})
    data, started_over = merge_comparison(
        out, {eh.FLAG_ALL: _metrics(0.4), "Single prompt (b)": _metrics(0.6), "Docker Locker (b)": _metrics(0.8)},
        {eh.FLAG_ALL: [], "Single prompt (b)": [], "Docker Locker (b)": []}, {**meta, "model": "b"})
    assert not started_over
    assert list(data["columns"]) == [eh.FLAG_ALL, "Single prompt (a)", "Docker Locker (a)",
                                     "Single prompt (b)", "Docker Locker (b)"]
    assert data["columns"]["Docker Locker (a)"]["model"] == "a"

    data, started_over = merge_comparison(out, {eh.FLAG_ALL: _metrics(0.4)}, {eh.FLAG_ALL: []},
                                          {**meta, "golden_set_fingerprint": "f2", "model": "c"})
    assert started_over and list(data["columns"]) == [eh.FLAG_ALL]

    table = format_comparison_table({n: EvalMetrics.from_saved(c) for n, c in data["columns"].items()})
    assert "| Metric" in table and "Decision accuracy" in table and "Model calls" in table


# --------------------------------------------------------------------------- retrieval

def test_retrieval_benchmark():
    res = run_retrieval_benchmark(load_golden_set(GOLDEN_SET_PATH), chroma_dir=ROOT / "data" / "chroma")
    assert res["paraphrase_queries"]["count"] == 12 and res["golden_alerts"]["count"] == 12
    for part in (res["paraphrase_queries"], res["golden_alerts"]):
        for r in part["settings"].values():
            assert 0.0 <= r["recall@1"] <= r["recall@3"] <= 100.0
    # an exact lookup on the Semgrep id cannot miss a rule the rule book maps
    assert res["golden_alerts"]["settings"]["exact id lookup, then snippet search (prefetch)"]["recall@1"] == 100.0


def test_retrieval_benchmark_with_a_fake_search():
    calls = []

    def fake(**kw):
        calls.append(kw)
        return [{"rule_id": "SEC-002"}, {"rule_id": "SEC-001"}]
    res = run_retrieval_benchmark(None, test_pairs=[{"query": "q", "category": "SECURITY", "rule_id": "SEC-001"}],
                                  query_fn=fake)
    a = res["paraphrase_queries"]["settings"]["A: semantic search"]
    assert a["recall@1"] == 0.0 and a["recall@3"] == 100.0
    assert a["misses_at_1"] == [{"expected": "SEC-001", "got": ["SEC-002", "SEC-001"]}]
    assert calls[1]["category"] == "SECURITY" and "golden_alerts" not in res


# --------------------------------------------------------------------------- CLI

def test_eval_cli_retrieval_only(tmp_path):
    out = tmp_path / "retrieval.json"
    assert pipeline_main(["eval", "--retrieval-test", "--results", str(out), "--workspace", str(ROOT)]) == 0
    assert "golden_alerts" in json.loads(out.read_text(encoding="utf-8"))


def test_eval_compare_without_a_recording_stops(tmp_path, monkeypatch):
    """No recording and no live model: exit 2 and no numbers, never a made-up column."""
    monkeypatch.setenv("LOCKER_LLM_MODE", "replay")
    monkeypatch.setenv("LOCKER_CACHE_DIR", str(tmp_path / "empty-cache"))
    out = tmp_path / "cmp.json"
    assert pipeline_main(["eval", "--compare", "--results", str(out), "--workspace", str(ROOT)]) == 2
    assert not out.exists()


def test_no_saved_benchmark_file_is_read():
    src = Path(eh.__file__).read_text(encoding="utf-8")
    assert "open_weight_benchmark" not in src
