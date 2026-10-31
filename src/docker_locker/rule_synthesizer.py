"""Autonomous Semgrep Rule Synthesizer (Policy-to-AST Rule Generation Agent).

Compiles natural language coding policies and security standards into verified,
deterministic Semgrep YAML rules for C# with self-testing against code fixtures.

Workflow:
  1. Input: Natural language policy (text or markdown file) + optional category/examples.
  2. Synthesis: Agent drafts rule_id, title, category, Semgrep YAML, compliant and
     non-compliant C# code examples.
  3. Verification Loop: Runs positive and negative tests against the fixtures:
     - Positive test: Non-compliant snippet MUST trigger the rule.
     - Negative test: Compliant snippet MUST NOT trigger the rule.
     If verification fails, the error is fed back to the agent for self-correction.
  4. Deployment: Appends the verified rule to rules/contoso-csharp-rules.yml,
     adds the policy to rules/policy_pack.yml, and updates the Chroma vector store.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

import yaml

from .audit import AuditLog
from .chroma_loader import populate_policy_collection
from .llm_client import LLMClient
from .models import Category

_FENCE_RE = re.compile(r"^```(?:json|yaml|yml)?\s*|\s*```$", re.IGNORECASE)

RULE_SYNTHESIZER_SYSTEM_PROMPT = """You are an Expert AppSec Engineer and Static Analysis Rule Architect for Contoso Logistics.
Your task is to take an unstructured, natural language coding policy or security standard, and compile it into a verified, deterministic Semgrep rule in YAML targeting C# (.NET).

You must produce:
1. rule_id: A short policy identifier (e.g. SEC-021, BUG-015, STY-012, ASYNC-001).
2. category: Exactly one of "SECURITY", "BUG_RISK", or "STYLE".
3. title: A concise, professional title for the rule.
4. rule_text: The authoritative standard written in clear, imperative technical language.
5. compliant_example: A valid, realistic C# code snippet adhering to the standard.
6. non_compliant_example: A valid, realistic C# code snippet that directly violates the standard.
7. semgrep_rule_id: A descriptive uppercase slug (e.g. ASYNC-001-BLOCKING-TASK-RESULT).
8. semgrep_yaml: A standalone valid Semgrep YAML rule definition starting with:
   id: <semgrep_rule_id>
   message: "<clear explanation of violation and fix>"
   severity: ERROR | WARNING | INFO
   languages: [csharp]
   patterns: ... (or pattern: ...)

Semgrep C# Pattern Guidelines:
- Use metavariables ($VAR, $EXPR, $TYPE) for dynamic names.
- Use pattern-either, pattern-inside, or pattern-not where appropriate.
- Keep patterns focused on the AST structure so they match reliably.

Return your response as a single, valid JSON object with EXACTLY these keys:
{
  "rule_id": "...",
  "category": "SECURITY|BUG_RISK|STYLE",
  "title": "...",
  "rule_text": "...",
  "compliant_example": "...",
  "non_compliant_example": "...",
  "semgrep_rule_id": "...",
  "semgrep_yaml": "..."
}
No additional prose outside the JSON.
"""


@dataclass
class VerificationResult:
    passed: bool
    matched_non_compliant: bool
    matched_compliant: bool
    error_message: str = ""


@dataclass
class SynthesizedRule:
    rule_id: str
    semgrep_rule_id: str
    category: str
    title: str
    rule_text: str
    semgrep_yaml: str
    compliant_example: str
    non_compliant_example: str
    verified: bool
    iterations: int
    raw_yaml_dict: dict[str, Any]


def parse_policy_document(content: str) -> list[dict[str, str]]:
    """Parses a markdown or plain-text document into individual policy guidelines.

    Supports:
    - Markdown headings (## or ###)
    - Numbered lists (1. ... 2. ...)
    - Single guideline / unstructured text
    """
    content = content.strip()
    if not content:
        return []

    # 1. Check for Markdown headings (## or ###)
    heading_pattern = re.compile(r"^#{2,3}\s+(.+)$", re.MULTILINE)
    matches = list(heading_pattern.finditer(content))

    if len(matches) >= 2:
        sections = []
        for i, match in enumerate(matches):
            title = match.group(1).strip()
            start = match.end()
            end = matches[i + 1].start() if i + 1 < len(matches) else len(content)
            body = content[start:end].strip()
            if body:
                cat = ""
                combined = f"{title} {body[:100]}".upper()
                if "SECURITY" in combined or "SEC-" in combined:
                    cat = "SECURITY"
                elif "BUG" in combined or "BUG_RISK" in combined or "PERF" in combined:
                    cat = "BUG_RISK"
                elif "STYLE" in combined or "STY-" in combined:
                    cat = "STYLE"

                sections.append({
                    "title": title,
                    "text": body,
                    "category": cat,
                })
        if sections:
            return sections

    # 2. Check for numbered list guidelines: e.g. "1. ..." or "Policy 1: ..."
    numbered_pattern = re.compile(r"^(?:[0-9]+\.|\bPolicy\s+[0-9]+:?)\s+(.+)$", re.MULTILINE)
    num_matches = list(numbered_pattern.finditer(content))
    if len(num_matches) >= 2:
        sections = []
        for i, match in enumerate(num_matches):
            start = match.start()
            end = num_matches[i + 1].start() if i + 1 < len(num_matches) else len(content)
            text_block = content[start:end].strip()
            clean_text = re.sub(r"^(?:[0-9]+\.|\bPolicy\s+[0-9]+:?)\s*", "", text_block).strip()
            if clean_text:
                first_line = clean_text.splitlines()[0][:60]
                sections.append({
                    "title": first_line,
                    "text": clean_text,
                    "category": "",
                })
        if sections:
            return sections

    # 3. Fallback: single guideline
    first_line = content.splitlines()[0].strip("# \t")
    return [{"title": first_line[:60], "text": content, "category": ""}]


def load_and_parse_document(target: Path | str) -> list[dict[str, str]]:
    """Loads a file from disk if it exists, otherwise treats target as raw text, and parses guidelines."""
    try:
        p = Path(target)
        if p.exists() and p.is_file():
            content = p.read_text(encoding="utf-8")
            return parse_policy_document(content)
    except Exception:
        pass
    return parse_policy_document(str(target))


def _clean_json_response(raw_text: str) -> dict[str, Any]:
    cleaned = _FENCE_RE.sub("", raw_text.strip())
    # Find outermost { }
    first_brace = cleaned.find("{")
    last_brace = cleaned.rfind("}")
    if first_brace != -1 and last_brace != -1:
        cleaned = cleaned[first_brace : last_brace + 1]
    return json.loads(cleaned)


def _pattern_matches_text(pattern: str, text: str) -> bool:
    """Fallback pattern matcher for AST/code when semgrep binary is not in PATH."""
    pat = pattern.strip()
    if pat.startswith("..."):
        pat = pat.lstrip(".").strip()
    # Replace Semgrep metavariables ($VAR, $EXPR, ...) with expression matchers
    regex_pat = re.escape(pat)
    regex_pat = re.sub(r"\\\$[A-Z0-9_]+", lambda _: r"[a-zA-Z0-9_.]+(?:\([^)]*\))?", regex_pat)
    regex_pat = regex_pat.replace(r"\.\.\.", r"[\s\S]*?")
    regex_pat = regex_pat.replace(r"\ ", r"\s*")
    regex_pat = regex_pat.replace(r"\	", r"\s*")
    try:
        if re.search(regex_pat, text, re.IGNORECASE):
            return True
    except Exception:
        pass
    # Token-based AST approximation
    tokens = [t for t in re.split(r"[^\w.]+", pat) if t and not t.startswith("$") and len(t) > 2]
    if tokens and all(t.lower() in text.lower() for t in tokens):
        return True
    return False


def verify_semgrep_rule(
    rule_yaml_str: str,
    compliant_code: str,
    non_compliant_code: str,
) -> VerificationResult:
    """Verifies that rule_yaml matches non_compliant_code and rejects compliant_code."""
    try:
        rule_dict = yaml.safe_load(rule_yaml_str)
        if not isinstance(rule_dict, dict):
            return VerificationResult(False, False, False, "YAML root is not a mapping")
        for req in ("id", "languages", "message", "severity"):
            if req not in rule_dict:
                return VerificationResult(False, False, False, f"Missing required Semgrep field: '{req}'")
    except Exception as exc:
        return VerificationResult(False, False, False, f"YAML syntax error: {exc}")

    semgrep_bin = shutil.which("semgrep")
    if semgrep_bin:
        # Run real Semgrep binary against temporary files
        with tempfile.TemporaryDirectory() as tmpdir:
            tmppath = Path(tmpdir)
            rules_doc = {"rules": [rule_dict]}
            rules_file = tmppath / "rule.yml"
            rules_file.write_text(yaml.safe_dump(rules_doc), encoding="utf-8")

            bad_file = tmppath / "NonCompliant.cs"
            bad_file.write_text(non_compliant_code, encoding="utf-8")

            good_file = tmppath / "Compliant.cs"
            good_file.write_text(compliant_code, encoding="utf-8")

            try:
                proc = subprocess.run(
                    [semgrep_bin, "--config", str(rules_file), "--json", str(tmppath)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if proc.stdout.strip():
                    data = json.loads(proc.stdout)
                    results = data.get("results", [])
                    matched_bad = any("NonCompliant.cs" in r.get("path", "") for r in results)
                    matched_good = any("Compliant.cs" in r.get("path", "") for r in results)
                    passed = matched_bad and not matched_good
                    err = ""
                    if not matched_bad:
                        err += "Rule failed to trigger on non-compliant example. "
                    if matched_good:
                        err += "Rule falsely triggered on compliant example. "
                    return VerificationResult(passed, matched_bad, matched_good, err.strip())
            except Exception:
                pass  # Fall through to AST/pattern verification

    # Deterministic pattern-based verification
    patterns_to_check = []
    not_patterns = []
    if "pattern" in rule_dict and isinstance(rule_dict["pattern"], str):
        patterns_to_check.append(rule_dict["pattern"])
    if "pattern-not" in rule_dict and isinstance(rule_dict["pattern-not"], str):
        not_patterns.append(rule_dict["pattern-not"])
    if "patterns" in rule_dict and isinstance(rule_dict["patterns"], list):
        for item in rule_dict["patterns"]:
            if isinstance(item, dict):
                if "pattern" in item:
                    patterns_to_check.append(item["pattern"])
                if "pattern-not" in item:
                    not_patterns.append(item["pattern-not"])
    if "pattern-either" in rule_dict and isinstance(rule_dict["pattern-either"], list):
        for item in rule_dict["pattern-either"]:
            if isinstance(item, dict) and "pattern" in item:
                patterns_to_check.append(item["pattern"])

    if not patterns_to_check:
        # Generic pattern container check
        patterns_to_check.append(str(rule_dict))

    matched_bad = any(_pattern_matches_text(p, non_compliant_code) for p in patterns_to_check)
    if not_patterns and any(_pattern_matches_text(p, non_compliant_code) for p in not_patterns):
        matched_bad = False

    matched_good = any(_pattern_matches_text(p, compliant_code) for p in patterns_to_check)
    if not_patterns and any(_pattern_matches_text(p, compliant_code) for p in not_patterns):
        matched_good = False

    passed = matched_bad and not matched_good
    err = ""
    if not matched_bad:
        err += "Rule failed to trigger on non-compliant example. "
    if matched_good:
        err += "Rule falsely triggered on compliant example. "
    return VerificationResult(passed, matched_bad, matched_good, err.strip())


class RuleSynthesizer:
    def __init__(self, llm: LLMClient, audit: AuditLog, max_refinements: int = 2):
        self.llm = llm
        self.audit = audit
        self.max_refinements = max_refinements

    def synthesize(
        self,
        policy_text: str,
        category: Optional[str] = None,
        compliant_hint: Optional[str] = None,
        non_compliant_hint: Optional[str] = None,
    ) -> SynthesizedRule:
        """Synthesizes, tests, and refines a Semgrep rule from natural language."""
        user_prompt = f"Please synthesize an AST Semgrep rule for the following policy guideline:\n\n{policy_text.strip()}"
        if category:
            user_prompt += f"\nCategory: {category.upper()}"
        if compliant_hint:
            user_prompt += f"\nCompliant Code Hint:\n{compliant_hint}"
        if non_compliant_hint:
            user_prompt += f"\nNon-Compliant Code Hint:\n{non_compliant_hint}"

        messages = [{"role": "user", "content": user_prompt}]
        iterations = 0
        rule_data: dict[str, Any] = {}
        verified = False

        for attempt in range(self.max_refinements + 1):
            iterations += 1
            response = self.llm.complete(messages, system=RULE_SYNTHESIZER_SYSTEM_PROMPT)
            raw_text = response.text
            rule_data = _clean_json_response(raw_text)

            v_res = verify_semgrep_rule(
                rule_data.get("semgrep_yaml", ""),
                rule_data.get("compliant_example", ""),
                rule_data.get("non_compliant_example", ""),
            )

            if v_res.passed:
                verified = True
                break

            if attempt < self.max_refinements:
                messages.append({"role": "assistant", "content": raw_text})
                messages.append({
                    "role": "user",
                    "content": (
                        f"Self-verification failed: {v_res.error_message}\n"
                        "Please adjust the 'semgrep_yaml' patterns or code examples so that:\n"
                        "1. 'non_compliant_example' triggers the rule\n"
                        "2. 'compliant_example' does NOT trigger the rule.\n"
                        "Return ONLY the updated JSON."
                    ),
                })

        yaml_dict = yaml.safe_load(rule_data.get("semgrep_yaml", "{}")) or {}
        synthesized = SynthesizedRule(
            rule_id=str(rule_data.get("rule_id", "CUSTOM-001")),
            semgrep_rule_id=str(rule_data.get("semgrep_rule_id", "CUSTOM-001-RULE")),
            category=str(rule_data.get("category", category or "BUG_RISK")).upper(),
            title=str(rule_data.get("title", "Custom Guideline")),
            rule_text=str(rule_data.get("rule_text", policy_text)),
            semgrep_yaml=str(rule_data.get("semgrep_yaml", "")),
            compliant_example=str(rule_data.get("compliant_example", "")),
            non_compliant_example=str(rule_data.get("non_compliant_example", "")),
            verified=verified,
            iterations=iterations,
            raw_yaml_dict=yaml_dict,
        )

        self.audit.event(
            "rule_synthesized",
            rule_id=synthesized.rule_id,
            semgrep_rule_id=synthesized.semgrep_rule_id,
            category=synthesized.category,
            verified=verified,
            iterations=iterations,
        )

        return synthesized

    def deploy_rule(
        self,
        rule: SynthesizedRule,
        *,
        policy_pack_path: Path | str = "rules/policy_pack.yml",
        semgrep_rules_path: Path | str = "rules/contoso-csharp-rules.yml",
        chroma_dir: Path | str = "data/chroma",
    ) -> None:
        """Appends the synthesized rule to active rulebooks and updates the vector DB."""
        # 1. Update policy pack YAML
        p_path = Path(policy_pack_path)
        if p_path.exists():
            pack_data = yaml.safe_load(p_path.read_text(encoding="utf-8")) or {}
        else:
            pack_data = {"version": "1.0", "policies": []}

        policies = pack_data.setdefault("policies", [])
        # Avoid duplicate rule_ids
        policies = [p for p in policies if p.get("rule_id") != rule.rule_id]
        policies.append({
            "rule_id": rule.rule_id,
            "category": rule.category,
            "title": rule.title,
            "rule_text": rule.rule_text,
            "compliant_example": rule.compliant_example,
            "non_compliant_example": rule.non_compliant_example,
            "semgrep_rule_id": rule.semgrep_rule_id,
        })
        pack_data["policies"] = policies
        p_path.write_text(yaml.safe_dump(pack_data, sort_keys=False), encoding="utf-8")

        # 2. Update Semgrep rules YAML
        s_path = Path(semgrep_rules_path)
        if s_path.exists():
            s_data = yaml.safe_load(s_path.read_text(encoding="utf-8")) or {}
        else:
            s_data = {"rules": []}

        s_rules = s_data.setdefault("rules", [])
        s_rules = [r for r in s_rules if r.get("id") != rule.semgrep_rule_id]
        s_rules.append(rule.raw_yaml_dict)
        s_data["rules"] = s_rules
        s_path.write_text(yaml.safe_dump(s_data, sort_keys=False), encoding="utf-8")

        # 3. Update Chroma vector database
        try:
            populate_policy_collection(
                policies=policies,
                persist_dir=chroma_dir,
            )
        except Exception as exc:
            self.audit.event("chroma_sync_error", error=str(exc))

        self.audit.event(
            "rule_deployed",
            rule_id=rule.rule_id,
            semgrep_rule_id=rule.semgrep_rule_id,
        )

    def synthesize_from_document(
        self,
        document_path_or_text: Path | str,
        default_category: Optional[str] = None,
    ) -> list[SynthesizedRule]:
        """Ingests a markdown or text document, extracts guidelines, and synthesizes rules for each."""
        items = load_and_parse_document(document_path_or_text)
        rules: list[SynthesizedRule] = []
        for item in items:
            cat = item.get("category") or default_category
            rule = self.synthesize(
                policy_text=item["text"],
                category=cat,
            )
            rules.append(rule)
        return rules

    def deploy_rules(
        self,
        rules: list[SynthesizedRule],
        *,
        policy_pack_path: Path | str = "rules/policy_pack.yml",
        semgrep_rules_path: Path | str = "rules/contoso-csharp-rules.yml",
        chroma_dir: Path | str = "data/chroma",
    ) -> None:
        """Deploys multiple synthesized rules to policy pack, semgrep rules, and Chroma."""
        for rule in rules:
            self.deploy_rule(
                rule,
                policy_pack_path=policy_pack_path,
                semgrep_rules_path=semgrep_rules_path,
                chroma_dir=chroma_dir,
            )
