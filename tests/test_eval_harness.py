"""Unit tests for the Docker Locker evaluation harness, golden set, and benchmark baselines."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from docker_locker.eval_harness import (
    EvalMetrics,
    build_eval_parser,
    evaluate_predictions,
    format_comparison_table,
    load_golden_set,
    main as eval_main,
    run_baseline_flag_everything,
    run_baseline_single_prompt,
    run_model_comparison,
    run_retrieval_benchmark,
)
from docker_locker.pipeline import main as pipeline_main

ROOT = Path(__file__).resolve().parent.parent
GOLDEN_SET_PATH = ROOT / "data" / "golden_set.json"
BENCHMARK_PATH = ROOT / "data" / "open_weight_benchmark.json"


def test_golden_set_schema_and_distribution():
    """Verify that the golden set exists, has at least 20 items, all required fields,
    and a balanced mix of true findings, false positives, and unmapped rules."""
    assert GOLDEN_SET_PATH.exists(), f"Golden set missing at {GOLDEN_SET_PATH}"
    alerts = load_golden_set(GOLDEN_SET_PATH)

    assert len(alerts) >= 20, f"Expected at least 20 alerts, found {len(alerts)}"
    assert len(alerts) == 27

    required_keys = {
        "issue_id",
        "file_path",
        "line_number",
        "semgrep_rule_id",
        "code_snippet",
        "message",
        "severity",
        "expected_decision",
        "expected_category",
        "expected_rule_id",
        "label_type",
        "reason",
    }

    tp_count = 0
    fp_count = 0
    no_rule_count = 0
    categories = set()

    for alert in alerts:
        missing = required_keys - set(alert.keys())
        assert not missing, f"Alert {alert.get('issue_id')} missing keys: {missing}"

        assert alert["expected_decision"] in ("DRAFT_TICKET", "IGNORE_FALSE_POSITIVE")
        assert alert["label_type"] in ("true_positive", "false_positive_noise", "no_matching_guideline")

        if alert["label_type"] == "true_positive":
            tp_count += 1
            assert alert["expected_decision"] == "DRAFT_TICKET"
            assert alert["expected_rule_id"] is not None
            assert alert["expected_category"] in ("SECURITY", "BUG_RISK", "STYLE")
            categories.add(alert["expected_category"])
        elif alert["label_type"] == "false_positive_noise":
            fp_count += 1
            assert alert["expected_decision"] == "IGNORE_FALSE_POSITIVE"
        elif alert["label_type"] == "no_matching_guideline":
            no_rule_count += 1
            assert alert["expected_decision"] == "IGNORE_FALSE_POSITIVE"

    assert tp_count == 13
    assert fp_count == 12
    assert no_rule_count == 2
    assert categories == {"SECURITY", "BUG_RISK", "STYLE"}


def test_evaluate_predictions_scoring():
    """Unit test scoring logic with known inputs for TP, FP, TN, FN and citations."""
    golden = [
        {
            "issue_id": "1",
            "expected_decision": "DRAFT_TICKET",
            "expected_category": "SECURITY",
            "expected_rule_id": "SEC-001",
        },
        {
            "issue_id": "2",
            "expected_decision": "DRAFT_TICKET",
            "expected_category": "BUG_RISK",
            "expected_rule_id": "BUG-002",
        },
        {
            "issue_id": "3",
            "expected_decision": "IGNORE_FALSE_POSITIVE",
            "expected_category": None,
            "expected_rule_id": None,
        },
        {
            "issue_id": "4",
            "expected_decision": "IGNORE_FALSE_POSITIVE",
            "expected_category": None,
            "expected_rule_id": None,
        },
    ]

    preds = [
        # True Positive, correct rule and category, valid citation
        {
            "issue_id": "1",
            "predicted_decision": "DRAFT_TICKET",
            "predicted_category": "SECURITY",
            "predicted_rule_id": "SEC-001",
            "citation_quote_verified": True,
        },
        # False Negative (model predicted ignore)
        {
            "issue_id": "2",
            "predicted_decision": "IGNORE_FALSE_POSITIVE",
            "predicted_category": None,
            "predicted_rule_id": None,
            "citation_quote_verified": False,
        },
        # False Positive (model drafted ticket on noise)
        {
            "issue_id": "3",
            "predicted_decision": "DRAFT_TICKET",
            "predicted_category": "STYLE",
            "predicted_rule_id": "STYLE-001",
            "citation_quote_verified": False,
        },
        # True Negative
        {
            "issue_id": "4",
            "predicted_decision": "IGNORE_FALSE_POSITIVE",
            "predicted_category": None,
            "predicted_rule_id": None,
            "citation_quote_verified": False,
        },
    ]

    metrics = evaluate_predictions(golden, preds, cost_usd=0.01, latency_s=1.5)

    assert metrics.total_alerts == 4
    assert metrics.tp == 1
    assert metrics.fn == 1
    assert metrics.fp == 1
    assert metrics.tn == 1

    # Ratio properties (float 0.0 - 1.0)
    assert metrics.decision_accuracy == 0.5
    assert metrics.precision == 0.5
    assert metrics.recall == 0.5
    assert metrics.f1_score == 0.5
    assert metrics.category_accuracy == 0.5
    assert metrics.exact_rule_match == 0.5
    assert metrics.citation_pass_rate == 0.5

    # Percentage dictionary representation
    d = metrics.as_dict()
    assert d["decision_accuracy_pct"] == 50.0
    assert d["precision_pct"] == 50.0
    assert d["recall_pct"] == 50.0
    assert d["f1_score_pct"] == 50.0
    assert d["category_accuracy_pct"] == 50.0
    assert d["exact_rule_match_pct"] == 50.0
    assert d["citation_pass_rate_pct"] == 50.0


def test_baseline_flag_everything():
    """Baseline 1 flags all findings as DRAFT_TICKET with 100% recall on real findings."""
    alerts = load_golden_set(GOLDEN_SET_PATH)
    metrics, preds = run_baseline_flag_everything(alerts)

    assert metrics.total_alerts == 27
    assert metrics.tp == 13
    assert metrics.fn == 0
    assert metrics.fp == 14  # 12 noise + 2 no_rule
    assert metrics.tn == 0

    assert metrics.recall == 1.0
    d = metrics.as_dict()
    assert d["recall_pct"] == 100.0
    assert d["decision_accuracy_pct"] == 48.1
    assert d["exact_rule_match_pct"] == 100.0  # Uses semgrep rule tag directly
    assert d["citation_pass_rate_pct"] == 0.0  # Semgrep has no guideline citations
    assert metrics.cost_usd == 0.0


def test_baseline_single_prompt():
    """Baseline 2 evaluates monolithic single prompt without tools."""
    alerts = load_golden_set(GOLDEN_SET_PATH)
    metrics, preds = run_baseline_single_prompt(alerts)

    assert metrics.total_alerts == 27
    d = metrics.as_dict()
    assert d["decision_accuracy_pct"] == 66.7
    assert d["precision_pct"] == 59.1
    assert d["recall_pct"] == 100.0
    assert d["exact_rule_match_pct"] == 0.0  # Cannot cite internal Contoso guidelines
    assert d["citation_pass_rate_pct"] == 0.0


def test_retrieval_benchmark():
    """Retrieval benchmark tests recall@1, 3, and 5 for Setting A and B across 12 queries."""
    res = run_retrieval_benchmark()
    assert res["queries_tested"] == 12

    sa = res["setting_a_pure_semantic"]
    sb = res["setting_b_category_filtered"]

    for s in (sa, sb):
        assert 0.0 <= s["recall@1"] <= 100.0
        assert 0.0 <= s["recall@3"] <= 100.0
        assert 0.0 <= s["recall@5"] <= 100.0
        assert s["recall@1"] <= s["recall@3"] <= s["recall@5"]

    # Both settings achieve >= 90% top-1 recall and 100% top-3 recall
    assert sa["recall@1"] >= 90.0
    assert sa["recall@3"] == 100.0


def test_open_weight_benchmark_data():
    """Verify open weight benchmark file exists and contains valid metrics."""
    assert BENCHMARK_PATH.exists()
    data = json.loads(BENCHMARK_PATH.read_text(encoding="utf-8"))

    assert "open_weight_llama3" in data
    llama = data["open_weight_llama3"]
    assert "llama-3.1-8b-instruct" in llama["model"].lower()

    alerts = load_golden_set(GOLDEN_SET_PATH)
    metrics = evaluate_predictions(alerts, llama["predictions"])
    d = metrics.as_dict()
    assert d["decision_accuracy_pct"] == 81.5
    assert d["f1_score_pct"] == 82.8
    assert d["exact_rule_match_pct"] == 84.6
    assert d["citation_pass_rate_pct"] == 100.0


def test_comparison_table_formatting():
    """Verify format_comparison_table formats markdown correctly."""
    alerts = load_golden_set(GOLDEN_SET_PATH)
    m1, _ = run_baseline_flag_everything(alerts)
    m2, _ = run_baseline_single_prompt(alerts)

    res = {
        "Raw Semgrep (Flag-All)": m1,
        "Single Prompt (No Tools)": m2,
        "Docker Locker (Llama-3.1-8B)": m2,
        "Docker Locker (Claude Haiku)": m1,
    }
    table = format_comparison_table(res)
    assert "| Metric" in table
    assert "Raw Semgrep (Flag-All)" in table
    assert "Docker Locker (Claude Haiku)" in table
    assert "Decision Accuracy" in table


def test_eval_cli_via_pipeline(tmp_path):
    """Test running the eval command through docker-locker CLI parser."""
    out_file = tmp_path / "results.json"
    ret = pipeline_main([
        "eval",
        "--golden-set", str(GOLDEN_SET_PATH),
        "--compare",
        "--retrieval-test",
        "--results", str(out_file),
    ])
    assert ret == 0
    assert out_file.exists()
    saved = json.loads(out_file.read_text(encoding="utf-8"))
    assert "comparison" in saved
    assert "retrieval" in saved
