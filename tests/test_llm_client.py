import json

import pytest

from docker_locker.llm_client import (
    LLMClient, OpenAICompatBackend, RawCompletion, ReplayMiss, SpendCapExceeded, ToolCall,
)


class FakeBackend:
    def __init__(self, text="ok", in_tok=1000, out_tok=500, tool_calls=None):
        self.calls = 0
        self.text, self.in_tok, self.out_tok = text, in_tok, out_tok
        self.tool_calls = tool_calls or []

    def complete(self, **kwargs):
        self.calls += 1
        return RawCompletion(self.text, self.tool_calls, "end_turn", self.in_tok, self.out_tok)


class ExplodingBackend:
    def complete(self, **kwargs):
        raise AssertionError("backend must not be called in replay mode")


MSG = [{"role": "user", "content": "classify this alert"}]


def make(tmp_path, mode, backend, **kw):
    return LLMClient("test-model", mode=mode, cache_dir=tmp_path / "c", backend=backend, **kw)


def test_record_then_replay_without_backend_or_key(tmp_path):
    rec = make(tmp_path, "record", FakeBackend(text="hello"))
    first = rec.complete(MSG, system="sys")
    assert not first.cached and rec.stats["live_calls"] == 1

    replay = make(tmp_path, "replay", ExplodingBackend())
    second = replay.complete(MSG, system="sys")
    assert second.cached and second.text == "hello"
    assert second.cost_usd == first.cost_usd  # original cost is preserved for reporting
    assert replay.stats["spent_usd"] == 0.0 and replay.stats["replayed_cost_usd"] > 0


def test_replay_mode_never_builds_a_backend(tmp_path, monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    make(tmp_path, "record", FakeBackend()).complete(MSG)
    client = LLMClient("test-model", mode="replay", cache_dir=tmp_path / "c")  # no backend, no key
    assert client.complete(MSG).cached


def test_replay_miss_raises_with_hint(tmp_path):
    client = make(tmp_path, "replay", ExplodingBackend())
    with pytest.raises(ReplayMiss, match="Re-record"):
        client.complete(MSG)


def test_any_prompt_change_invalidates_cache(tmp_path):
    make(tmp_path, "record", FakeBackend()).complete(MSG, system="v1")
    replay = make(tmp_path, "replay", ExplodingBackend())
    with pytest.raises(ReplayMiss):
        replay.complete(MSG, system="v2")
    with pytest.raises(ReplayMiss):
        replay.complete([{"role": "user", "content": "classify this alert!"}], system="v1")


def test_model_and_temperature_are_part_of_the_key(tmp_path):
    make(tmp_path, "record", FakeBackend()).complete(MSG)
    other_model = LLMClient("other-model", mode="replay", cache_dir=tmp_path / "c")
    with pytest.raises(ReplayMiss):
        other_model.complete(MSG)
    warm = make(tmp_path, "replay", ExplodingBackend(), temperature=0.7)
    with pytest.raises(ReplayMiss):
        warm.complete(MSG)


def test_record_mode_uses_cache_before_calling_backend(tmp_path):
    backend = FakeBackend()
    client = make(tmp_path, "record", backend)
    client.complete(MSG)
    client.complete(MSG)
    assert backend.calls == 1 and client.stats["cache_hits"] == 1


def test_live_mode_ignores_cache(tmp_path):
    backend = FakeBackend()
    client = make(tmp_path, "live", backend)
    client.complete(MSG)
    client.complete(MSG)
    assert backend.calls == 2 and not list((tmp_path / "c").glob("*.json"))


def test_spend_cap_stops_live_calls(tmp_path):
    # 1M in + 1M out at $1/$5 = $6 per call, cap $5 -> second call refused
    backend = FakeBackend(in_tok=1_000_000, out_tok=1_000_000)
    client = make(tmp_path, "live", backend, spend_cap_usd=5.0,
                  price_in_per_mtok=1.0, price_out_per_mtok=5.0)
    client.complete(MSG)
    with pytest.raises(SpendCapExceeded):
        client.complete(MSG)
    assert backend.calls == 1


def test_spend_cap_does_not_block_replay(tmp_path):
    make(tmp_path, "record", FakeBackend(in_tok=1_000_000, out_tok=1_000_000)).complete(MSG)
    replay = make(tmp_path, "replay", ExplodingBackend(), spend_cap_usd=0.0)
    assert replay.complete(MSG).cached


def test_spend_ledger_persists_across_clients(tmp_path):
    ledger = tmp_path / "spend.json"
    backend = FakeBackend(in_tok=1_000_000, out_tok=0)
    a = make(tmp_path, "live", backend, spend_ledger=ledger, spend_cap_usd=1.5, price_in_per_mtok=1.0)
    a.complete(MSG)
    b = make(tmp_path, "live", backend, spend_ledger=ledger, spend_cap_usd=1.5, price_in_per_mtok=1.0)
    assert b.stats["spent_usd"] == pytest.approx(1.0)
    b.complete(MSG)
    c = make(tmp_path, "live", backend, spend_ledger=ledger, spend_cap_usd=1.5, price_in_per_mtok=1.0)
    with pytest.raises(SpendCapExceeded):
        c.complete(MSG)


def test_tool_calls_survive_the_cache(tmp_path):
    backend = FakeBackend(text="", tool_calls=[ToolCall("t1", "query_policies", {"category": "SECURITY"})])
    make(tmp_path, "record", backend).complete(MSG, tools=[{"name": "query_policies", "input_schema": {}}])
    got = make(tmp_path, "replay", ExplodingBackend()).complete(
        MSG, tools=[{"name": "query_policies", "input_schema": {}}])
    assert got.tool_calls == [ToolCall("t1", "query_policies", {"category": "SECURITY"})]
    assert got.assistant_blocks()[0]["type"] == "tool_use"


def test_cache_files_contain_the_request_but_no_secrets(tmp_path):
    make(tmp_path, "record", FakeBackend(), api_key="sk-secret-123").complete(MSG, system="s")
    body = (next((tmp_path / "c").glob("*.json"))).read_text()
    assert "sk-secret-123" not in body and "classify this alert" in body


def test_invalid_mode_rejected():
    with pytest.raises(ValueError):
        LLMClient("m", mode="bogus")


def test_openai_translation_of_tool_loop():
    history = [
        {"role": "user", "content": "find the rule"},
        {"role": "assistant", "content": [
            {"type": "text", "text": "searching"},
            {"type": "tool_use", "id": "c1", "name": "query_policies", "input": {"q": "secrets"}}]},
        {"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "c1", "content": "SEC-001 ..."}]},
    ]
    out = OpenAICompatBackend._to_openai_messages("SYS", history)
    assert out[0] == {"role": "system", "content": "SYS"}
    assert out[2]["tool_calls"][0]["function"]["name"] == "query_policies"
    assert json.loads(out[2]["tool_calls"][0]["function"]["arguments"]) == {"q": "secrets"}
    assert out[3] == {"role": "tool", "tool_call_id": "c1", "content": "SEC-001 ..."}
