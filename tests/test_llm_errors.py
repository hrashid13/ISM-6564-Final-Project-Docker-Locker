"""Model/API failures must stop a run, never turn into "every alert is noise".
And the Anthropic backend must work with SDK 2.x, which removed `temperature`."""
import httpx
import pytest

from docker_locker.agent1_triage import triage_alerts
from docker_locker.agent2_policy import PolicyResearcher, make_agent2_tools
from docker_locker.audit import AuditLog
from docker_locker.llm_client import AnthropicBackend, LLMClient, LLMError, RawCompletion
from docker_locker.models import Finding

ALERT = {"file_path": "contoso-sample-C#-files/UserRepository.cs", "line_number": 11,
         "semgrep_rule_id": "SEC-002-SQL-INJECTION", "message": "sqli", "code_snippet": "x"}


class Broken:
    def complete(self, **_):
        raise TypeError("Messages.create() got an unexpected keyword argument 'temperature'")


def broken_llm():
    llm = LLMClient(mode="live", api_key="fake")
    llm._backend = Broken()
    return llm


def test_agent1_stops_on_a_model_error_instead_of_dismissing_everything():
    audit = AuditLog()
    with pytest.raises(LLMError, match="temperature"):
        triage_alerts([ALERT], broken_llm(), audit)
    assert not audit.of_type("triage_decision")        # nothing was "decided"


def test_agent2_stops_on_a_model_error_instead_of_failing_quietly():
    class NoTools:
        def list_tools(self):
            return [{"name": "query_policies", "description": "", "input_schema": {}}]

        def call_tool(self, name, arguments):
            return []

    audit = AuditLog()
    agent = PolicyResearcher(broken_llm(), make_agent2_tools(NoTools(), audit), audit)
    f = Finding(file_path="a.cs", line_number=1, semgrep_rule_id="SEC-002-X", code_snippet="x", triage_reason="r")
    with pytest.raises(LLMError):
        agent.research(f)
    assert audit.of_type("llm_error") and not audit.of_type("fail_closed")


def test_cli_reports_a_model_error_with_exit_code_4(monkeypatch, capsys):
    import docker_locker.pipeline as p
    monkeypatch.setattr(p.LLMClient, "from_env", classmethod(lambda cls, **kw: broken_llm()))
    code = p.main(["scan", "contoso-sample-C#-files", "--eval", "--max-alerts", "1"])
    assert code == 4 and "Model error" in capsys.readouterr().err


class FakeMessages:
    def __init__(self, reject_temperature=False):
        self.calls, self.reject = [], reject_temperature

    def create(self, **kwargs):
        self.calls.append(kwargs)
        sent = kwargs.get("temperature", (kwargs.get("extra_body") or {}).get("temperature"))
        if self.reject and sent is not None:
            import anthropic
            req = httpx.Request("POST", "https://api.anthropic.com/v1/messages")
            raise anthropic.BadRequestError("temperature: Extra inputs are not permitted",
                                            response=httpx.Response(400, request=req), body=None)

        class Usage:
            input_tokens, output_tokens = 5, 3

        class Msg:
            content, stop_reason, usage = [], "end_turn", Usage()
        return Msg()


def backend_with(fake, sdk_has_temperature):
    b = AnthropicBackend(api_key="test")
    b._client = type("C", (), {"messages": fake})()
    b._sdk_has_temperature = sdk_has_temperature
    return b


def test_sdk_without_temperature_parameter_sends_it_in_extra_body():
    fake = FakeMessages()
    backend_with(fake, False).complete(model="m", system="", messages=[], tools=[], temperature=0.0, max_tokens=5)
    assert "temperature" not in fake.calls[0] and fake.calls[0]["extra_body"] == {"temperature": 0.0}


def test_older_sdk_gets_temperature_as_a_normal_parameter():
    fake = FakeMessages()
    backend_with(fake, True).complete(model="m", system="", messages=[], tools=[], temperature=0.0, max_tokens=5)
    assert fake.calls[0]["temperature"] == 0.0


def test_api_that_rejects_temperature_is_retried_without_it_once_and_remembered():
    fake = FakeMessages(reject_temperature=True)
    b = backend_with(fake, False)
    b.complete(model="m", system="", messages=[], tools=[], temperature=0.0, max_tokens=5)
    b.complete(model="m", system="", messages=[], tools=[], temperature=0.0, max_tokens=5)
    assert len(fake.calls) == 3                         # reject, retry without, then straight without
    assert "extra_body" not in fake.calls[1] and "extra_body" not in fake.calls[2]


def test_rule_synthesizer_asks_for_a_bigger_answer_budget_and_reports_a_cut_off_answer():
    from docker_locker.rule_synthesizer import SYNTH_MAX_TOKENS, RuleSynthesizer

    seen = []

    class CutOff:
        def complete(self, *, model, system, messages, tools, temperature, max_tokens):
            seen.append(max_tokens)
            return RawCompletion("", [], "max_tokens", 100, max_tokens)

    llm = LLMClient(mode="live", api_key="fake")
    llm._backend = CutOff()
    rule = RuleSynthesizer(llm, AuditLog(), max_refinements=1).synthesize("never call Thread.Abort")
    assert seen == [SYNTH_MAX_TOKENS, SYNTH_MAX_TOKENS] and SYNTH_MAX_TOKENS > 1024
    assert not rule.verified and "cut off" in rule.verification_error


def test_default_calls_keep_their_cache_keys():
    """Adding the per-call budget must not invalidate recordings made with the default."""
    llm = LLMClient(mode="live", api_key="fake")
    assert llm._request("s", [], []) == llm._request("s", [], [], None)
    assert llm._request("s", [], [])["max_tokens"] == 1024


def test_live_cost_is_this_runs_cost_not_the_running_total(tmp_path):
    ledger = tmp_path / "spend.json"
    ledger.write_text('{"spent_usd": 0.5}')
    llm = LLMClient(mode="live", api_key="fake", spend_ledger=ledger, price_in_per_mtok=1, price_out_per_mtok=1)

    class One:
        def complete(self, **_):
            return RawCompletion("{}", [], "end_turn", 1000, 0)
    llm._backend = One()
    llm.complete([{"role": "user", "content": "x"}])
    assert llm.stats["live_cost_usd"] == pytest.approx(0.001)
    assert llm.stats["spent_usd"] == pytest.approx(0.501)
