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
  4. Deployment is NOT done here. A human reviews each rule in the rule gate
     (rule_gate.py); only an approved rule is sent to the write MCP server's deploy_rule
     tool, which re-checks it, appends it to both YAML files and rebuilds Chroma.
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

import yaml

from .audit import AuditLog
from .llm_client import LLMClient
from .models import Category
from .semgrep_cli import SemgrepError, error_messages, require_semgrep, run_semgrep, scratch_dir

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

Test fixtures: compliant_example and non_compliant_example must each be a COMPLETE C# file
(using directives, a namespace, a class and a method), because they are run through the
real Semgrep parser exactly as written.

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
    verifier: str = "semgrep"  # the only verifier: real Semgrep, never an approximation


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
    verification_error: str = ""
    source_policy: str = ""
    # What the model suggested before code assigned the real ids (shown on the gate screen)
    proposed_rule_id: str = ""
    proposed_semgrep_rule_id: str = ""
    notes: list[str] = field(default_factory=list)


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


def _unwrap_rule_yaml(text: str) -> str:
    """Models often wrap one rule as `rules: [ ... ]`; unwrap a single-rule list."""
    try:
        data = yaml.safe_load(text or "")
    except yaml.YAMLError:
        return text or ""
    if isinstance(data, dict) and isinstance(data.get("rules"), list) and len(data["rules"]) == 1:
        return yaml.safe_dump(data["rules"][0], sort_keys=False)
    return text or ""


def _clean_json_response(raw_text: str) -> dict[str, Any]:
    cleaned = _FENCE_RE.sub("", raw_text.strip())
    # Find outermost { }
    first_brace = cleaned.find("{")
    last_brace = cleaned.rfind("}")
    if first_brace != -1 and last_brace != -1:
        cleaned = cleaned[first_brace : last_brace + 1]
    return json.loads(cleaned)


def verify_semgrep_rule(
    rule_yaml_str: str,
    compliant_code: str,
    non_compliant_code: str,
) -> VerificationResult:
    """Run the REAL Semgrep: the rule must flag non_compliant_code and must not flag
    compliant_code. There is no approximate fallback; without Semgrep this raises
    SemgrepNotInstalled, so nothing can be called "verified" that Semgrep never ran."""
    try:
        rule_dict = yaml.safe_load(rule_yaml_str)
        if not isinstance(rule_dict, dict):
            return VerificationResult(False, False, False, "YAML root is not a mapping")
        for req in ("id", "languages", "message", "severity"):
            if req not in rule_dict:
                return VerificationResult(False, False, False, f"Missing required Semgrep field: '{req}'")
    except Exception as exc:
        return VerificationResult(False, False, False, f"YAML syntax error: {exc}")

    require_semgrep()
    with scratch_dir("verify-") as tmppath:
        rules_file = tmppath / "rule.yml"
        rules_file.write_text(yaml.safe_dump({"rules": [rule_dict]}), encoding="utf-8")
        fixtures = tmppath / "fixtures"
        fixtures.mkdir()
        (fixtures / "NonCompliant.cs").write_text(non_compliant_code, encoding="utf-8")
        (fixtures / "Compliant.cs").write_text(compliant_code, encoding="utf-8")
        try:
            data = run_semgrep(rules_file, [fixtures])
        except SemgrepError as exc:
            return VerificationResult(False, False, False, f"Semgrep could not run the rule: {exc}")

    rule_errors = error_messages(data)  # invalid patterns, or fixtures Semgrep could not parse
    # Compare file NAMES exactly: "Compliant.cs" is a substring of "NonCompliant.cs".
    hit_files = {Path(r.get("path", "")).name for r in data.get("results", [])}
    matched_bad = "NonCompliant.cs" in hit_files
    matched_good = "Compliant.cs" in hit_files
    if rule_errors and not data.get("results"):
        return VerificationResult(False, False, False, "Semgrep rejected the rule: " + "; ".join(rule_errors[:3]))
    err = ""
    if not matched_bad:
        err += "Rule failed to trigger on non-compliant example. "
    if matched_good:
        err += "Rule falsely triggered on compliant example. "
    return VerificationResult(matched_bad and not matched_good, matched_bad, matched_good, err.strip())


# A rule plus two complete C# files is a long answer, and models can spend part of the
# budget before writing any JSON: with the shared 1024-token default, Haiku 5.5 returned
# an empty answer (stop_reason=max_tokens) on all three attempts. Triage and policy
# answers are short and keep the default.
SYNTH_MAX_TOKENS = 4096


class RuleSynthesizer:
    """Drafts and self-tests rules. It cannot deploy them: that is the write server's
    deploy_rule tool, reached only through the rule gate after a human approves."""

    def __init__(self, llm: LLMClient, audit: AuditLog, max_refinements: int = 2,
                 max_tokens: int = SYNTH_MAX_TOKENS):
        self.llm = llm
        self.audit = audit
        self.max_refinements = max_refinements
        self.max_tokens = max_tokens

    def synthesize(
        self,
        policy_text: str,
        category: Optional[str] = None,
        compliant_hint: Optional[str] = None,
        non_compliant_hint: Optional[str] = None,
    ) -> SynthesizedRule:
        """Synthesizes, tests (real Semgrep) and refines a rule from natural language."""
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
        last_error = ""

        for attempt in range(self.max_refinements + 1):
            iterations += 1
            response = self.llm.complete(messages, system=RULE_SYNTHESIZER_SYSTEM_PROMPT,
                                         max_tokens=self.max_tokens)
            raw_text = response.text
            if response.stop_reason in ("max_tokens", "length") and not raw_text.rstrip().endswith("}"):
                # Cut off before the JSON was finished: say so plainly instead of a JSON error.
                v_res = VerificationResult(False, False, False,
                                           f"The model's answer was cut off at its {self.max_tokens}-token limit "
                                           f"before the JSON was complete ({len(raw_text)} characters received).")
                last_error = v_res.error_message
                if attempt < self.max_refinements:
                    messages.append({"role": "assistant", "content": raw_text or "(empty)"})
                    messages.append({"role": "user", "content":
                                     "Your answer was cut off. Reply again with ONLY the JSON object, kept short: "
                                     "minimal C# files, no comments, no explanation."})
                continue
            try:
                rule_data = _clean_json_response(raw_text)
                v_res = verify_semgrep_rule(
                    _unwrap_rule_yaml(rule_data.get("semgrep_yaml", "")),
                    rule_data.get("compliant_example", ""),
                    rule_data.get("non_compliant_example", ""),
                )
            except (json.JSONDecodeError, AttributeError) as exc:
                v_res = VerificationResult(False, False, False, f"Response was not the JSON object asked for: {exc}")

            if v_res.passed:
                verified = True
                last_error = ""
                break
            last_error = v_res.error_message

            if attempt < self.max_refinements:
                messages.append({"role": "assistant", "content": raw_text or "(empty)"})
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

        semgrep_yaml = _unwrap_rule_yaml(str(rule_data.get("semgrep_yaml", "")))
        try:
            yaml_dict = yaml.safe_load(semgrep_yaml) or {}
            if not isinstance(yaml_dict, dict):
                yaml_dict = {}
        except yaml.YAMLError:
            yaml_dict = {}
        synthesized = SynthesizedRule(
            rule_id=str(rule_data.get("rule_id", "CUSTOM-001")),
            semgrep_rule_id=str(rule_data.get("semgrep_rule_id", "CUSTOM-001-RULE")),
            category=str(rule_data.get("category", category or "BUG_RISK")).upper(),
            title=str(rule_data.get("title", "Custom Guideline")),
            rule_text=str(rule_data.get("rule_text", policy_text)),
            semgrep_yaml=semgrep_yaml,
            compliant_example=str(rule_data.get("compliant_example", "")),
            non_compliant_example=str(rule_data.get("non_compliant_example", "")),
            verified=verified,
            iterations=iterations,
            raw_yaml_dict=yaml_dict,
            verification_error=last_error,
            source_policy=policy_text.strip(),
        )

        self.audit.event(
            "rule_synthesized",
            rule_id=synthesized.rule_id,
            semgrep_rule_id=synthesized.semgrep_rule_id,
            category=synthesized.category,
            verified=verified,
            iterations=iterations,
            verifier="semgrep",
            error=last_error[:300],
        )

        return synthesized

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
