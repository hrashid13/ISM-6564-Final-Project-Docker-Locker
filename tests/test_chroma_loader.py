import pytest
from pathlib import Path

from docker_locker.chroma_loader import (
    build_rule_text_lookup,
    get_chroma_client,
    load_policy_pack,
    populate_policy_collection,
    query_policies,
)


def test_load_policy_pack_reads_50_rules():
    policies = load_policy_pack("rules/policy_pack.yml")
    assert len(policies) == 50
    categories = {p["category"] for p in policies}
    assert categories == {"SECURITY", "BUG_RISK", "STYLE"}


def test_each_policy_has_required_fields():
    policies = load_policy_pack("rules/policy_pack.yml")
    for p in policies:
        assert "rule_id" in p and len(p["rule_id"]) > 0
        assert "category" in p and p["category"] in ("SECURITY", "BUG_RISK", "STYLE")
        assert "title" in p and len(p["title"]) > 0
        assert "rule_text" in p and len(p["rule_text"]) > 10
        assert "compliant_example" in p
        assert "non_compliant_example" in p
        assert "semgrep_rule_id" in p


def test_populate_and_exact_query(tmp_path):
    client = get_chroma_client(tmp_path / "chroma")
    policies = [
        {
            "rule_id": "SEC-001",
            "category": "SECURITY",
            "title": "Hardcoded Credentials",
            "rule_text": "Never hardcode passwords or API keys.",
            "compliant_example": "var key = Env.Get('KEY');",
            "non_compliant_example": "var key = 'secret123';",
            "semgrep_rule_id": "SEC-001-HARDCODED-CREDS",
        },
        {
            "rule_id": "BUG-001",
            "category": "BUG_RISK",
            "title": "Empty Catch",
            "rule_text": "Do not swallow exceptions silently.",
            "compliant_example": "catch (Exception ex) { Log(ex); }",
            "non_compliant_example": "catch (Exception) { }",
            "semgrep_rule_id": "BUG-001-EMPTY-CATCH",
        },
    ]
    col = populate_policy_collection(client, policies, collection_name="test_col", recreate=True)
    assert col.count() == 2

    # Exact rule_id lookup
    exact = query_policies(col, rule_id="SEC-001")
    assert len(exact) == 1
    assert exact[0]["rule_id"] == "SEC-001"
    assert exact[0]["title"] == "Hardcoded Credentials"

    # Exact lookup via semgrep rule id format
    exact_sg = query_policies(col, rule_id="SEC-001-HARDCODED-CREDS")
    assert len(exact_sg) == 1
    assert exact_sg[0]["rule_id"] == "SEC-001"


def test_semantic_query_with_category_filter(tmp_path):
    client = get_chroma_client(tmp_path / "chroma")
    col = populate_policy_collection(client, collection_name="test_filter_col", recreate=True)

    results = query_policies(col, query_text="hardcoded api key secret password", category="SECURITY", n_results=2)
    assert len(results) > 0
    assert results[0]["category"] == "SECURITY"
    assert results[0]["rule_id"] in ("SEC-001", "SEC-010")


def test_build_rule_text_lookup(tmp_path):
    client = get_chroma_client(tmp_path / "chroma")
    policies = [
        {
            "rule_id": "SEC-001",
            "category": "SECURITY",
            "title": "Hardcoded Credentials",
            "rule_text": "Never hardcode passwords or API keys in source.",
            "semgrep_rule_id": "SEC-001-HARDCODED-CREDS",
        }
    ]
    col = populate_policy_collection(client, policies, collection_name="test_lookup", recreate=True)
    lookup = build_rule_text_lookup(col)
    assert "SEC-001" in lookup
    assert "SEC-001-HARDCODED-CREDS" in lookup
    assert lookup["SEC-001"] == "Never hardcode passwords or API keys in source."
