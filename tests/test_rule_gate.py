"""Generated rules: ids assigned in code, the human rule gate, and deploy_rule on the
write server (checked inside the tool, real Semgrep, append-only, never replaces)."""
import json
import shutil
from pathlib import Path

import pytest
import yaml

from docker_locker.approval import deploy_rule_arguments
from docker_locker.audit import AuditLog
from docker_locker.llm_client import LLMClient, RawCompletion
from docker_locker.rule_gate import (
    RuleApprovalGate,
    assign_rule_identity,
    load_pending,
    rule_fields,
    taken_rule_ids,
)
from docker_locker.rule_synthesizer import SynthesizedRule
from docker_locker.semgrep_cli import find_semgrep
from docker_locker.toolguard import AllowListedToolClient
from docker_locker.write_server import WriteServerConfig, append_list_item, deploy_rule_impl

ROOT = Path(__file__).resolve().parent.parent
SECRET = "rule-secret"
needs_semgrep = pytest.mark.skipif(find_semgrep() is None, reason="Semgrep not installed: uv tool install semgrep")

ABORT_YAML = """id: MODEL-PICKED-ID
message: Do not call Thread.Abort(); use a CancellationToken.
severity: ERROR
languages: [csharp]
pattern: $T.Abort()
"""
BAD = """using System.Threading;
namespace Contoso { public class Worker { public void Stop(Thread t) { t.Abort(); } } }
"""
GOOD = """using System.Threading;
namespace Contoso { public class Worker { public void Stop(CancellationTokenSource c) { c.Cancel(); } } }
"""


def make_rule(**kw):
    base = dict(rule_id="SEC-001", semgrep_rule_id="SEC-001-THREAD-ABORT", category="SECURITY",
                title="Thread Abort Prohibition", rule_text="Do not invoke Thread.Abort() in managed code.",
                semgrep_yaml=ABORT_YAML, compliant_example=GOOD, non_compliant_example=BAD,
                verified=True, iterations=1, raw_yaml_dict=yaml.safe_load(ABORT_YAML))
    base.update(kw)
    return SynthesizedRule(**base)


@pytest.fixture
def ws(request):
    """A throwaway copy of the rule files and sample code: tests never touch the real ones.
    Kept under .locker/ (gitignored) rather than the system temp folder, because Semgrep
    on Windows is ~20x slower on freshly written files in %TEMP%."""
    import uuid
    root = ROOT / ".locker" / "test-ws" / f"{request.node.name[:40]}-{uuid.uuid4().hex[:6]}"
    (root / "rules").mkdir(parents=True)
    for f in ("policy_pack.yml", "contoso-csharp-rules.yml"):
        shutil.copy(ROOT / "rules" / f, root / "rules" / f)
    shutil.copytree(ROOT / "contoso-sample-C#-files", root / "contoso-sample-C#-files")
    yield root
    shutil.rmtree(root, ignore_errors=True)


def server_cfg(ws, **kw):
    kw.setdefault("secret", SECRET)
    synced = []
    cfg = WriteServerConfig(tickets_dir=ws / "tickets", policy_pack=ws / "rules" / "policy_pack.yml",
                            semgrep_rules=ws / "rules" / "contoso-csharp-rules.yml", chroma_dir=ws / "chroma",
                            audit=AuditLog(run_id="r1"), sync_fn=lambda *a: synced.append(a) or {"status": "rebuilt"},
                            **kw)
    cfg.synced = synced
    return cfg


def assigned(ws, **kw):
    r = make_rule(**kw)
    return assign_rule_identity(r, taken_rule_ids(ws / "rules" / "policy_pack.yml", ws / "rules" / "pending"))


# ------------------------------------------------------------------ ids are assigned in code

def test_model_cannot_pick_an_existing_id(ws):
    r = assigned(ws, rule_id="SEC-001")                 # SEC-001 already exists
    assert r.proposed_rule_id == "SEC-001" and r.rule_id != "SEC-001"
    existing = taken_rule_ids(ws / "rules" / "policy_pack.yml", ws / "rules" / "pending")
    assert r.rule_id.startswith("SEC-") and r.rule_id not in existing
    assert r.semgrep_rule_id == f"{r.rule_id}-THREAD-ABORT"
    assert yaml.safe_load(r.semgrep_yaml)["id"] == r.semgrep_rule_id


def test_several_rules_in_one_run_get_consecutive_ids(ws):
    taken = taken_rule_ids(ws / "rules" / "policy_pack.yml", ws / "rules" / "pending")
    a = assign_rule_identity(make_rule(category="BUG_RISK"), taken)
    b = assign_rule_identity(make_rule(category="BUG_RISK"), taken)
    assert a.rule_id.startswith("BUG-") and int(b.rule_id[-3:]) == int(a.rule_id[-3:]) + 1


def test_invalid_category_falls_back_and_is_noted(ws):
    r = assigned(ws, category="PERFORMANCE")
    assert r.category == "BUG_RISK" and r.rule_id.startswith("BUG-") and r.notes


# ------------------------------------------------------------------ deploy_rule, inside the tool

@needs_semgrep
def test_approved_rule_is_appended_to_both_files_without_touching_existing_text(ws):
    pack, srules = ws / "rules" / "policy_pack.yml", ws / "rules" / "contoso-csharp-rules.yml"
    pack_before, rules_before = pack.read_text(encoding="utf-8"), srules.read_text(encoding="utf-8")
    cfg, r = server_cfg(ws), assigned(ws)
    out = deploy_rule_impl(cfg, deploy_rule_arguments(rule_fields(r), "hesham", SECRET))
    assert out["status"] == "deployed", out
    assert pack.read_text(encoding="utf-8").startswith(pack_before)      # comments etc. untouched
    assert srules.read_text(encoding="utf-8").startswith(rules_before)
    assert yaml.safe_load(pack.read_text(encoding="utf-8"))["policies"][-1]["rule_id"] == r.rule_id
    assert yaml.safe_load(srules.read_text(encoding="utf-8"))["rules"][-1]["id"] == r.semgrep_rule_id
    assert cfg.synced, "Chroma must be rebuilt from the YAML after a deploy"
    assert r.rule_id in cfg.policy_rules                              # tickets may now cite it


@needs_semgrep
def test_deployed_rule_actually_fires_in_a_real_scan(ws):
    """The point of the feature: after deploy, Semgrep with the rules file flags the code."""
    from docker_locker.semgrep_cli import run_semgrep

    cfg, r = server_cfg(ws), assigned(ws)
    deploy_rule_impl(cfg, deploy_rule_arguments(rule_fields(r), "hesham", SECRET))
    (ws / "Bad.cs").write_text(BAD, encoding="utf-8")
    data = run_semgrep(ws / "rules" / "contoso-csharp-rules.yml", [ws / "Bad.cs"])
    assert any(x["check_id"].endswith(r.semgrep_rule_id) for x in data["results"])


@pytest.mark.parametrize("change, expect", [
    ({"approval_token": "0" * 64}, "approval_token"),
    ({"rule_id": "SEC-001"}, "already exists"),
    ({"category": "STYLE"}, "does not match"),
    ({"semgrep_rule_id": "WHATEVER"}, "semgrep_rule_id must be"),
])
def test_deploy_refusals(ws, change, expect):
    cfg, r = server_cfg(ws), assigned(ws)
    args = deploy_rule_arguments(rule_fields(r), "hesham", SECRET)
    args.update(change)
    if "approval_token" not in change:  # re-sign so only the rule check fails
        fields = {k: v for k, v in args.items() if k not in ("approved_by", "approval_token")}
        args = deploy_rule_arguments(fields, "hesham", SECRET)
    out = deploy_rule_impl(cfg, args)
    assert out["status"] == "refused" and any(expect in x for x in out["reasons"]), out
    assert not cfg.synced


def test_ticket_token_cannot_be_reused_as_a_rule_token(ws):
    from docker_locker.approval import sign
    cfg, r = server_cfg(ws), assigned(ws)
    args = deploy_rule_arguments(rule_fields(r), "hesham", SECRET)
    args["approval_token"] = sign(SECRET, rule_fields(r), "hesham")   # a ticket-style signature
    assert deploy_rule_impl(cfg, args)["status"] == "refused"


@needs_semgrep
def test_server_reverifies_and_refuses_a_rule_that_fails_its_own_test(ws):
    cfg = server_cfg(ws)
    r = assigned(ws, compliant_example=BAD)   # "good" example that the rule flags
    out = deploy_rule_impl(cfg, deploy_rule_arguments(rule_fields(r), "hesham", SECRET))
    assert out["status"] == "refused" and "self-test failed" in out["reasons"][0]


def test_without_semgrep_the_server_refuses(ws, monkeypatch):
    import docker_locker.semgrep_cli as cli
    monkeypatch.setattr(cli, "find_semgrep", lambda: None)
    cfg, r = server_cfg(ws), assigned(ws)
    out = deploy_rule_impl(cfg, deploy_rule_arguments(rule_fields(r), "hesham", SECRET))
    assert out["status"] == "refused" and "Semgrep is not installed" in out["reasons"][0]


def test_append_rolls_back_if_the_result_is_not_valid(tmp_path):
    f = tmp_path / "x.yml"
    f.write_text("policies:\n  - rule_id: A\n", encoding="utf-8")
    with pytest.raises(ValueError):
        append_list_item(f, "policies", {"no_id_key": 1}, "rule_id")
    assert f.read_text(encoding="utf-8") == "policies:\n  - rule_id: A\n"


# ------------------------------------------------------------------ the gate

class FakeDeploy:
    def __init__(self, reply=None):
        self.calls = []
        self.reply = reply or {"status": "deployed", "rule_id": "X", "semgrep_rule_id": "Y", "index": "rebuilt"}

    def list_tools(self):
        return [{"name": "deploy_rule", "description": "", "input_schema": {}}]

    def call_tool(self, name, arguments):
        self.calls.append(arguments)
        return self.reply


def gate(ws, answers, backend=None, edit_fn=None):
    answers, out, audit = list(answers), [], AuditLog()

    def fake_input(prompt):
        if not answers:
            raise EOFError
        return answers.pop(0)

    backend = backend or FakeDeploy()
    g = RuleApprovalGate(AllowListedToolClient("rule_gate", backend, ["deploy_rule"], audit),
                         secret=SECRET, reviewer="hesham", audit=audit, workspace=ws,
                         pending_dir=ws / "rules" / "pending", input_fn=fake_input, output_fn=out.append,
                         edit_fn=edit_fn or (lambda p: None))
    return g, backend, audit, out


@needs_semgrep
def test_approve_signs_exactly_the_shown_rule(ws):
    from docker_locker.approval import verify_rule
    g, backend, audit, out = gate(ws, ["a"])
    r = assigned(ws)
    res = g.review(r)
    assert res.decision == "approved" and res.deploy_status == "deployed"
    args = backend.calls[0]
    fields = {k: args[k] for k in args if k not in ("approved_by", "approval_token")}
    assert verify_rule(SECRET, fields, "hesham", args["approval_token"])
    assert any("Self-test  PASS" in line for line in out)


@needs_semgrep
def test_unverified_rule_cannot_be_approved(ws):
    g, backend, audit, out = gate(ws, ["a", "r", "too vague"])
    res = g.review(assigned(ws, verified=False, verification_error="no match"))
    assert res.decision == "rejected" and backend.calls == []
    assert any("cannot be approved" in line for line in out)
    assert audit.of_type("rule_rejected")[0]["reason"] == "too vague"


@needs_semgrep
def test_skip_and_no_input_save_to_pending_then_review_pending_reloads_it(ws):
    g, backend, audit, _ = gate(ws, [])            # no input at all
    r = assigned(ws)
    res = g.review(r)
    assert res.decision == "skipped" and backend.calls == []
    pending = ws / "rules" / "pending" / f"{r.rule_id}.yml"
    assert pending.exists()
    (loaded_path, loaded), = load_pending(ws / "rules" / "pending")
    assert loaded.rule_id == r.rule_id and loaded.verified       # re-verified on load
    # the pending id is now taken, so the next rule does not collide with it
    assert assigned(ws).rule_id != r.rule_id


@needs_semgrep
def test_edit_then_reverify_then_approve(ws):
    """Reviewer fixes a rule that failed its self-test, then approves the fixed version."""
    broken = assigned(ws, non_compliant_example=GOOD, verified=False, verification_error="no match")

    def fix_it(path):
        d = yaml.safe_load(path.read_text(encoding="utf-8"))
        d["non_compliant_example"] = BAD
        path.write_text(yaml.safe_dump(d), encoding="utf-8")

    g, backend, audit, out = gate(ws, ["a", "e", "a"], edit_fn=fix_it)
    res = g.review(broken)
    assert res.deploy_status == "deployed" and len(backend.calls) == 1
    assert backend.calls[0]["non_compliant_example"] == BAD          # the edited version was signed
    assert audit.of_type("rule_edited")[0]["verified"] is True


@needs_semgrep
def test_evidence_shows_what_the_rule_flags_in_the_sample_code(ws):
    md5_yaml = "id: X\nmessage: no MD5\nseverity: ERROR\nlanguages: [csharp]\npattern: MD5.Create()\n"
    g, _, _, out = gate(ws, ["r", ""])
    g.review(assigned(ws, semgrep_yaml=md5_yaml, raw_yaml_dict=yaml.safe_load(md5_yaml)))
    screen = "\n".join(out)
    assert "Evidence   flags" in screen and "PaymentProcessor.cs" in screen


def test_rule_gate_refuses_a_client_with_extra_tools(ws):
    audit = AuditLog()
    with pytest.raises(ValueError):
        RuleApprovalGate(AllowListedToolClient("g", FakeDeploy(), ["deploy_rule", "write_issue"], audit),
                         secret="s", reviewer="r", audit=audit)


# ------------------------------------------------------------------ rule-gen end to end, over MCP

class ScriptedSynth:
    def complete(self, *, model, system, messages, tools, temperature, max_tokens):
        return RawCompletion(json.dumps({
            "rule_id": "SEC-001", "category": "SECURITY", "title": "Thread Abort Prohibition",
            "rule_text": "Do not invoke Thread.Abort() in managed code.", "compliant_example": GOOD,
            "non_compliant_example": BAD, "semgrep_rule_id": "SEC-001-THREAD-ABORT", "semgrep_yaml": ABORT_YAML,
        }), [], "end_turn", 300, 200)


@needs_semgrep
def test_rule_gen_end_to_end_one_approved_one_skipped(ws):
    from docker_locker.pipeline import run_rule_gen

    llm = LLMClient(mode="live", api_key="fake", cache_dir=str(ws / "unused"))
    llm._backend = ScriptedSynth()
    doc = ws / "policies.md"
    doc.write_text("## SEC: Thread Abort\nNever call Thread.Abort.\n\n## SEC: Thread Abort again\nStill never.\n",
                   encoding="utf-8")
    answers = iter(["a", "s"])
    out = []
    res = run_rule_gen(str(doc), workspace=ws, reviewer="hesham", llm=llm,
                       input_fn=lambda p: next(answers), output_fn=out.append)
    s = res["summary"]
    assert s["rules"] == 2 and s["deployed"] == 1 and s["skipped"] == 1, s
    first, second = res["rules"]
    assert first.rule_id != "SEC-001" and second.rule_id != first.rule_id     # code-assigned, no collision
    pack = yaml.safe_load((ws / "rules" / "policy_pack.yml").read_text(encoding="utf-8"))
    assert pack["policies"][-1]["rule_id"] == first.rule_id
    assert (ws / "rules" / "pending" / f"{second.rule_id}.yml").exists()
    events = [json.loads(l) for l in (ws / "logs" / "audit.jsonl").read_text(encoding="utf-8").splitlines()]
    types = [e["type"] for e in events]
    for t in ("rule_gen_start", "rule_synthesized", "rule_review_requested", "rule_approved",
              "rule_deployed", "rule_skipped", "rule_gen_end"):
        assert t in types, t
    assert len({e["run_id"] for e in events}) == 1        # the server's records share the run id
