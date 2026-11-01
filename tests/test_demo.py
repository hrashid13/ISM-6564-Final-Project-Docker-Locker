"""The demo runs in a sandbox (the real rule book is never touched), its two parts are
connected (an approved rule fires on the demo PR), and BOTH paths replay from a recording."""
import hashlib
import json
import re
import shutil
from pathlib import Path

import pytest

from docker_locker.llm_client import LLMClient, RawCompletion, ToolCall
from docker_locker.pipeline import DEMO_POLICY, prepare_demo_workspace, run_demo, scripted_input
from docker_locker.semgrep_cli import find_semgrep

ROOT = Path(__file__).resolve().parent.parent
needs_semgrep = pytest.mark.skipif(find_semgrep() is None, reason="Semgrep not installed: uv tool install semgrep")


def _embeddings_available() -> bool:
    try:
        from chromadb.utils.embedding_functions import DefaultEmbeddingFunction
        DefaultEmbeddingFunction()(["x"])
        return True
    except Exception:
        return False


needs_embeddings = pytest.mark.skipif(not _embeddings_available(),
                                      reason="Chroma's embedding model is not available (first run needs internet)")

BAD = """using System.Threading;
namespace Contoso { public class W { public void Stop(Thread t) { t.Abort(); } } }
"""
GOOD = """using System.Threading;
namespace Contoso { public class W { public void Stop(CancellationTokenSource c) { c.Cancel(); } } }
"""
ABORT_RULE = {
    "rule_id": "SEC-001", "category": "SECURITY", "title": "No Thread.Abort",
    "rule_text": "Do not call Thread.Abort() in managed code.", "compliant_example": GOOD,
    "non_compliant_example": BAD, "semgrep_rule_id": "SEC-001-NO-THREAD-ABORT",
    "semgrep_yaml": "id: X\nmessage: Do not call Thread.Abort()\nseverity: ERROR\nlanguages: [csharp]\npattern: $T.Abort()\n",
}


class DemoModel:
    """Deterministic answers chosen from the prompt, like a real model at temperature 0."""

    def complete(self, *, model, system, messages, tools, temperature, max_tokens):
        if system.startswith("You are an Expert AppSec"):
            return RawCompletion(json.dumps(ABORT_RULE), [], "end_turn", 300, 200)
        if system.startswith("You are Agent 1"):
            return RawCompletion(json.dumps({"decision": "DRAFT_TICKET", "reason": "production code"}),
                                 [], "end_turn", 50, 10)
        first, last = messages[0]["content"], messages[-1]
        if isinstance(last["content"], list) and last["content"][0].get("type") == "tool_result":
            text = last["content"][0]["content"]
            rid, rtext = re.search(r"rule_id: (\S+)", text), re.search(r"rule_text: (.+)", text)
            return RawCompletion(json.dumps({
                "triage_decision": "DRAFT_TICKET", "guideline_citation": rid.group(1),
                "citation_quote": rtext.group(1).split(". ")[0], "ticket_description": "Violates the rule.",
                "proposed_csharp_fix": None}), [], "end_turn", 90, 30)
        sid = re.search(r"Semgrep rule id: (\S+)", first).group(1)
        return RawCompletion("", [ToolCall("t1", "query_policies", {"rule_id": sid})], "tool_use", 60, 10)


def demo(tmp_path, answers, mode, backend=None):
    llm = LLMClient(mode=mode, api_key="fake", cache_dir=tmp_path / "cache")
    if backend:
        llm._backend = backend
    out = []
    res = run_demo(ROOT, reviewer="hesham", llm=llm, input_fn=answers, output_fn=out.append,
                   audit_log=tmp_path / "audit.jsonl")
    return res, out, llm


def always(*first):
    queue = list(first)
    return lambda prompt: queue.pop(0) if queue else "y"


@pytest.fixture
def sandboxes():
    made = []
    yield made
    for p in made:
        shutil.rmtree(p, ignore_errors=True)


def digest(*paths):
    return [hashlib.sha256(Path(p).read_bytes()).hexdigest() for p in paths]


REAL = [ROOT / "rules" / "policy_pack.yml", ROOT / "rules" / "contoso-csharp-rules.yml"]


def test_sandbox_is_a_copy_of_exactly_what_the_demo_needs(sandboxes):
    sb = prepare_demo_workspace(ROOT)
    sandboxes.append(sb)
    assert (sb / "rules" / "policy_pack.yml").read_bytes() == REAL[0].read_bytes()
    assert (sb / "demo_pr" / "DispatchWorker.cs").exists() and (sb / "data" / "chroma").is_dir()
    assert sb.is_relative_to(ROOT / ".locker")


@needs_semgrep
def test_reject_path_records_then_replays_and_never_touches_the_real_rules(tmp_path, sandboxes):
    before = digest(*REAL)
    res, out, llm = demo(tmp_path, always("r", ""), "record", DemoModel())
    sandboxes.append(res["sandbox"])
    assert res["deployed"] == []
    rules_hit = {a["semgrep_rule_id"] for a in res["scan"]["alerts"]}
    assert rules_hit == {"SEC-004-INSECURE-RANDOM", "BUG-004-THREAD-SLEEP"}
    assert llm.stats["live_calls"] > 0

    replay, _, llm2 = demo(tmp_path, always("r", ""), "replay")       # no backend at all
    sandboxes.append(replay["sandbox"])
    assert llm2.stats["live_calls"] == 0 and llm2.stats["cache_hits"] == llm.stats["calls"]
    assert replay["scan"]["summary"]["agent2_drafts"] == res["scan"]["summary"]["agent2_drafts"]
    assert digest(*REAL) == before


@needs_semgrep
@needs_embeddings
def test_approve_path_the_new_rule_fires_on_the_pr_and_replays(tmp_path, sandboxes):
    before = digest(*REAL)
    res, out, llm = demo(tmp_path, always("a"), "record", DemoModel())
    sandboxes.append(res["sandbox"])
    assert res["deployed"] == ["SEC-021"]
    alerts = {a["semgrep_rule_id"]: a["line_number"] for a in res["scan"]["alerts"]}
    assert alerts.get("SEC-021-NO-THREAD-ABORT") == 27          # the rule from part 1, on the PR
    assert any(t["guideline_citation"] == "SEC-021" for t in res["scan"]["tickets"])
    assert res["scan"]["summary"]["written"] >= 1
    assert digest(*REAL) == before

    replay, _, llm2 = demo(tmp_path, always("a"), "replay")
    sandboxes.append(replay["sandbox"])
    assert llm2.stats["live_calls"] == 0 and replay["deployed"] == ["SEC-021"]


@needs_semgrep
def test_a_path_that_was_not_recorded_stops_with_a_replay_miss(tmp_path, sandboxes):
    from docker_locker.llm_client import ReplayMiss
    llm = LLMClient(mode="replay", api_key="fake", cache_dir=tmp_path / "empty-cache")
    with pytest.raises(ReplayMiss):
        run_demo(ROOT, reviewer="h", llm=llm, input_fn=always("r", ""), output_fn=lambda _: None,
                 audit_log=tmp_path / "audit.jsonl")
    sandboxes.extend(sorted((ROOT / ".locker" / "demo").glob("*"))[-1:])


def test_scripted_answers_then_keyboard():
    seen = []
    ask = scripted_input("a, y", fallback=lambda p: seen.append(p) or "n")
    assert [ask("1? "), ask("2? "), ask("3? ")] == ["a", "y", "n"] and seen == ["3? "]


def test_demo_policy_is_the_recorded_thread_abort_policy():
    assert "Thread.Abort()" in DEMO_POLICY
