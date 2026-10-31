"""The whole pipeline, end to end: both real MCP servers, real sample files, real rules
(a copy of data/chroma), a scripted model, and a scripted reviewer."""
import json
import re
import shutil
from pathlib import Path

import pytest

from docker_locker.llm_client import LLMClient, RawCompletion, ToolCall
from docker_locker.pipeline import RunConfig, build_parser, run_pipeline

ROOT = Path(__file__).resolve().parent.parent
TARGET = "contoso-sample-C#-files"


class ContentScriptedModel:
    """Answers by reading the prompt, so the order of calls does not matter.
    Agent 1: test files are noise, everything else is real.
    Agent 2: exact lookup on the Semgrep id, then cite the first rule returned."""

    def complete(self, *, model, system, messages, tools, temperature, max_tokens):
        if system.startswith("You are Agent 1"):
            noise = "Tests.cs" in messages[0]["content"]
            return RawCompletion(json.dumps({
                "decision": "IGNORE_FALSE_POSITIVE" if noise else "DRAFT_TICKET",
                "reason": "test fixture" if noise else "production code path"}), [], "end_turn", 50, 20)

        first = messages[0]["content"]
        policy_text = first if "<retrieved_policy>" in first else None   # prefetch mode
        last = messages[-1]
        if policy_text is None and isinstance(last["content"], list) and last["content"][0].get("type") == "tool_result":
            policy_text = last["content"][0]["content"]
        if policy_text is None:
            sid = re.search(r"Semgrep rule id: (\S+)", first).group(1)
            return RawCompletion("", [ToolCall("t1", "query_policies", {"rule_id": sid})], "tool_use", 60, 10)

        rid = re.search(r"rule_id: (\S+)", policy_text)
        text = re.search(r"rule_text: (.+)", policy_text)
        if not rid:
            return RawCompletion(json.dumps({"triage_decision": "IGNORE_FALSE_POSITIVE", "guideline_citation": "",
                                             "citation_quote": "", "ticket_description": "No rule fits.",
                                             "proposed_csharp_fix": None}), [], "end_turn", 80, 20)
        return RawCompletion(json.dumps({
            "triage_decision": "DRAFT_TICKET", "guideline_citation": rid.group(1),
            "citation_quote": text.group(1).split(". ")[0],
            "ticket_description": "Violates the cited rule.", "proposed_csharp_fix": None}), [], "end_turn", 90, 30)


def scripted_llm():
    llm = LLMClient(mode="live", api_key="fake", cache_dir="unused")
    llm._backend = ContentScriptedModel()
    return llm


@pytest.fixture
def run_cfg(tmp_path):
    chroma = tmp_path / "chroma"
    shutil.copytree(ROOT / "data" / "chroma", chroma)

    def make(**kw):
        return RunConfig(target=TARGET, workspace=ROOT, reviewer="hesham",
                         audit_log=tmp_path / "audit.jsonl", results_path=tmp_path / "results.json",
                         tickets_dir=tmp_path / "tickets", chroma_dir=chroma, **kw)
    return make, tmp_path


def answers(*seq):
    seq = list(seq)

    def fake_input(prompt):
        if not seq:
            raise EOFError  # reviewer walked away: everything left is rejected
        return seq.pop(0)
    return fake_input


def read_audit(tmp):
    return [json.loads(l) for l in (tmp / "audit.jsonl").read_text(encoding="utf-8").splitlines()]


def test_interactive_run_one_yes_one_no(run_cfg):
    make, tmp = run_cfg
    out = []
    res = run_pipeline(make(), llm=scripted_llm(), input_fn=answers("y", "n", "not worth a ticket"),
                       output_fn=out.append)
    s = res["summary"]
    assert s["agent1_ignored"] >= 1 and s["agent1_real"] >= 2          # test files were dismissed
    assert s["agent2_drafts"] >= 2
    assert s["approved"] == 1 and s["written"] == 1
    assert s["rejected"] == s["agent2_drafts"] - 1

    written = list((tmp / "tickets").glob("*.md"))
    assert len(written) == 1 and res["gate"][0]["issue_id"] in written[0].name

    events = read_audit(tmp)
    types = [e["type"] for e in events]
    for needed in ("run_start", "tool_call", "triage_decision", "handoff", "policy_decision",
                   "approval_requested", "approval_granted", "write_issue", "approval_rejected", "run_end"):
        assert needed in types, needed
    assert len({e["run_id"] for e in events}) == 1                      # one id across 3 processes
    assert any(e["type"] == "approval_rejected" and e["reason"] == "not worth a ticket" for e in events)
    # least privilege as recorded: agent 2 only ever called query_policies
    assert {e["tool"] for e in events if e["type"] == "tool_call" and e["agent"] == "policy_researcher"} == {"query_policies"}
    assert not any(e["type"] == "tool_rejected" for e in events)
    assert json.loads((tmp / "results.json").read_text())["run_id"] == res["run_id"]


def test_eval_mode_never_prompts_and_never_writes(run_cfg):
    make, tmp = run_cfg

    def no_input(prompt):
        raise AssertionError("eval mode must not prompt")

    res = run_pipeline(make(eval_mode=True), llm=scripted_llm(), input_fn=no_input, output_fn=lambda _: None)
    assert res["summary"]["agent2_drafts"] >= 1 and res["gate"] == []
    assert not (tmp / "tickets").exists()
    types = {e["type"] for e in read_audit(tmp)}
    assert not types & {"approval_requested", "write_issue", "write_refused"}
    # every alert has a triage record, so the harness can score all of them
    assert len(res["triage_records"]) == len(res["alerts"])


def test_prefetch_mode_and_diff_filter(run_cfg):
    make, _ = run_cfg
    diff = "contoso-sample-C#-files/diffs/pr_payment_update.diff"
    res = run_pipeline(make(eval_mode=True, tool_mode="prefetch", diff=diff), llm=scripted_llm(),
                       output_fn=lambda _: None)
    assert res["alerts"] and all(a["file_path"].endswith("PaymentProcessor.cs") for a in res["alerts"])


def test_cli_parses():
    a = build_parser().parse_args(["scan", TARGET, "--diff", "x.diff", "--eval", "--tool-mode", "prefetch"])
    assert a.target == TARGET and a.eval and a.tool_mode == "prefetch"
