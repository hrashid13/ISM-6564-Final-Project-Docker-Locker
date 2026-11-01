import json
from pathlib import Path
import pytest
import yaml

from docker_locker.audit import AuditLog
from docker_locker.llm_client import LLMClient, RawCompletion
from docker_locker.rule_synthesizer import (
    RuleSynthesizer,
    SynthesizedRule,
    load_and_parse_document,
    parse_policy_document,
    verify_semgrep_rule,
)

SAMPLE_SEMGREP_YAML = """id: ASYNC-001-BLOCKING-WAIT
message: Avoid blocking Task.Wait() or Task.Result in async methods; use await.
severity: WARNING
languages: [csharp]
pattern: $TASK.Wait()
"""

COMPLIANT_CODE = """public async Task ProcessAsync() {
    await DoWorkAsync();
}"""

NON_COMPLIANT_CODE = """public void Process() {
    DoWorkAsync().Wait();
}"""


def test_verify_semgrep_rule_success():
    res = verify_semgrep_rule(SAMPLE_SEMGREP_YAML, COMPLIANT_CODE, NON_COMPLIANT_CODE)
    assert res.passed
    assert res.matched_non_compliant
    assert not res.matched_compliant


def test_verify_semgrep_rule_missing_fields():
    bad_yaml = "id: TEST-001\npattern: foo"
    res = verify_semgrep_rule(bad_yaml, COMPLIANT_CODE, NON_COMPLIANT_CODE)
    assert not res.passed
    assert "Missing required Semgrep field" in res.error_message


def test_verify_semgrep_rule_fails_if_matches_compliant():
    # Overly broad pattern that matches both
    broad_yaml = """id: TEST-BROAD
message: Test message
severity: ERROR
languages: [csharp]
pattern: Process
"""
    res = verify_semgrep_rule(broad_yaml, COMPLIANT_CODE, NON_COMPLIANT_CODE)
    assert not res.passed
    assert res.matched_compliant


def test_verify_semgrep_rule_fails_if_no_match_on_non_compliant():
    # Pattern that matches neither
    irrelevant_yaml = """id: TEST-IRRELEVANT
message: Test message
severity: ERROR
languages: [csharp]
pattern: NonExistentMethodCall()
"""
    res = verify_semgrep_rule(irrelevant_yaml, COMPLIANT_CODE, NON_COMPLIANT_CODE)
    assert not res.passed
    assert not res.matched_non_compliant


class MockRuleGenBackend:
    def complete(self, **kwargs):
        payload = {
            "rule_id": "ASYNC-001",
            "category": "BUG_RISK",
            "title": "Blocking Task Synchronously",
            "rule_text": "Avoid calling .Wait() or .Result on Tasks in asynchronous methods.",
            "compliant_example": COMPLIANT_CODE,
            "non_compliant_example": NON_COMPLIANT_CODE,
            "semgrep_rule_id": "ASYNC-001-BLOCKING-WAIT",
            "semgrep_yaml": SAMPLE_SEMGREP_YAML,
        }
        return RawCompletion(json.dumps(payload), [], "end_turn", 100, 100)


def test_rule_synthesizer_end_to_end(tmp_path):
    audit = AuditLog(tmp_path / "audit.jsonl")
    llm = LLMClient(mode="live", api_key="fake")
    llm._backend = MockRuleGenBackend()

    synthesizer = RuleSynthesizer(llm, audit)
    rule = synthesizer.synthesize("Do not block tasks synchronously in C#", category="BUG_RISK")

    assert rule.rule_id == "ASYNC-001"
    assert rule.verified
    assert rule.iterations == 1

    # Test deployment
    policy_pack = tmp_path / "policy_pack.yml"
    semgrep_file = tmp_path / "semgrep_rules.yml"
    chroma_dir = tmp_path / "chroma"

    policy_pack.write_text("version: '1.0'\npolicies: []\n", encoding="utf-8")
    semgrep_file.write_text("rules: []\n", encoding="utf-8")

    synthesizer.deploy_rule(
        rule,
        policy_pack_path=policy_pack,
        semgrep_rules_path=semgrep_file,
        chroma_dir=chroma_dir,
    )

    pack_loaded = yaml.safe_load(policy_pack.read_text(encoding="utf-8"))
    assert any(p["rule_id"] == "ASYNC-001" for p in pack_loaded["policies"])

    semgrep_loaded = yaml.safe_load(semgrep_file.read_text(encoding="utf-8"))
    assert any(r["id"] == "ASYNC-001-BLOCKING-WAIT" for r in semgrep_loaded["rules"])

    # Audit events
    events = [json.loads(line) for line in (tmp_path / "audit.jsonl").read_text(encoding="utf-8").splitlines()]
    event_types = [e["type"] for e in events]
    assert "rule_synthesized" in event_types
    assert "rule_deployed" in event_types


def test_parse_policy_document_markdown_sections():
    md_content = """# Company Standards

## SEC-021: Sensitive PII Logging
Never log sensitive customer personally identifiable information or plaintext credit card numbers.

## BUG-016: Blocking Async Calls
Do not call .Result or .Wait() on Tasks inside asynchronous methods; always use await.
"""
    guidelines = parse_policy_document(md_content)
    assert len(guidelines) == 2
    assert "SEC-021" in guidelines[0]["title"]
    assert guidelines[0]["category"] == "SECURITY"
    assert "Never log sensitive" in guidelines[0]["text"]

    assert "BUG-016" in guidelines[1]["title"]
    assert guidelines[1]["category"] == "BUG_RISK"
    assert "Do not call .Result" in guidelines[1]["text"]


def test_parse_policy_document_numbered_list():
    text_content = """1. SQL queries must always utilize parameterized queries.
2. System.Random is pseudo-random and must not be used for security tokens.
"""
    guidelines = parse_policy_document(text_content)
    assert len(guidelines) == 2
    assert "parameterized" in guidelines[0]["text"]
    assert "System.Random" in guidelines[1]["text"]


def test_synthesize_from_document_multi_rules(tmp_path):
    doc_file = tmp_path / "standards.md"
    doc_file.write_text("""# Security Guidelines

## SEC-021: PII Logging
Never log plaintext credit card numbers in logs.

## BUG-016: Async Blocking
Avoid calling .Wait() on Tasks in async methods.
""", encoding="utf-8")

    audit = AuditLog(tmp_path / "audit.jsonl")
    llm = LLMClient(mode="live", api_key="fake")
    llm._backend = MockRuleGenBackend()

    synthesizer = RuleSynthesizer(llm, audit)
    rules = synthesizer.synthesize_from_document(doc_file)
    assert len(rules) == 2
    assert all(r.verified for r in rules)
