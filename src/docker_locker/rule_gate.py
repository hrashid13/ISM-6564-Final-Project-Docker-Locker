"""The rule gate: a human reviews every generated Semgrep rule before it can go live.

For each rule the gate shows a screen built by code -- the rule, its two test examples,
the result of the REAL Semgrep self-test, and evidence: what the rule actually flags in
the Contoso sample code right now -- and asks:

    [A]pprove   sign this exact rule and send it to the write server's deploy_rule tool
                (unavailable while the rule fails its self-test)
    [R]eject    discard it; the reason is logged
    [E]dit      open the rule in an editor, then re-verify it with Semgrep and show it again
    [S]kip      save it to rules/pending/ to review later (rule-gen --review-pending)

Running out of input (no terminal, Ctrl-D) counts as Skip: nothing is deployed, nothing lost.

Rule ids are assigned HERE, in code, not by the model: the next free number for the
category's prefix (SEC / BUG / STYLE), counting existing and pending rules, so a model
can never overwrite an existing rule by picking its id.
"""
from __future__ import annotations

import os
import re
import shlex
import subprocess
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Optional

import yaml

from .approval import deploy_rule_arguments
from .audit import AuditLog
from .rule_synthesizer import SynthesizedRule, _unwrap_rule_yaml, verify_semgrep_rule
from .semgrep_cli import (SemgrepError, SemgrepNotInstalled, error_messages, run_semgrep, scratch_dir,
                          scratch_root)
from .toolguard import AllowListedToolClient
from .write_server import CATEGORY_PREFIX, dump_yaml

RULE_GATE_AGENT = "rule_gate"
RULE_GATE_ALLOWED_TOOLS = ("deploy_rule",)
_RULE = "=" * 72
_ID_NUM = re.compile(r"^(SEC|BUG|STYLE)-(\d{3})$")
MAX_EVIDENCE_LINES = 5


# --------------------------------------------------------------------------- ids, in code

def taken_rule_ids(policy_pack: Path, pending_dir: Path) -> set[str]:
    data = yaml.safe_load(Path(policy_pack).read_text(encoding="utf-8")) or {}
    ids = {str(p.get("rule_id")) for p in data.get("policies") or []}
    if Path(pending_dir).exists():
        for f in Path(pending_dir).glob("*.yml"):
            ids.add(f.stem)
    return ids


def _slug(text: str) -> str:
    s = re.sub(r"[^A-Z0-9]+", "-", text.upper()).strip("-")
    return "-".join(s.split("-")[:6])[:40].strip("-") or "RULE"


def assign_rule_identity(rule: SynthesizedRule, taken: set[str], default_category: Optional[str] = None) -> SynthesizedRule:
    """Give the rule the next free id for its category. Mutates and returns the rule;
    adds the new id to `taken` so several rules in one run do not collide."""
    rule.proposed_rule_id = rule.proposed_rule_id or rule.rule_id
    rule.proposed_semgrep_rule_id = rule.proposed_semgrep_rule_id or rule.semgrep_rule_id
    cat = (rule.category or "").upper()
    if cat not in CATEGORY_PREFIX:
        fallback = (default_category or "BUG_RISK").upper()
        rule.notes.append(f"model gave category {rule.category!r}; using {fallback}")
        cat = fallback
    rule.category = cat
    prefix = CATEGORY_PREFIX[cat]
    used = [int(m.group(2)) for t in taken if (m := _ID_NUM.match(t)) and m.group(1) == prefix]
    rule.rule_id = f"{prefix}-{(max(used) if used else 0) + 1:03d}"
    taken.add(rule.rule_id)

    suggested = re.sub(r"^[A-Z]+-\d+-?", "", (rule.proposed_semgrep_rule_id or "").upper())
    rule.semgrep_rule_id = f"{rule.rule_id}-{_slug(suggested or rule.title)}"
    if rule.raw_yaml_dict:
        rule.raw_yaml_dict["id"] = rule.semgrep_rule_id
        rule.semgrep_yaml = dump_yaml(rule.raw_yaml_dict)
    return rule


def rule_fields(rule: SynthesizedRule) -> dict[str, str]:
    return {"rule_id": rule.rule_id, "semgrep_rule_id": rule.semgrep_rule_id, "category": rule.category,
            "title": rule.title, "rule_text": rule.rule_text, "compliant_example": rule.compliant_example,
            "non_compliant_example": rule.non_compliant_example, "semgrep_yaml": rule.semgrep_yaml}


# --------------------------------------------------------------------------- pending

def save_pending(rule: SynthesizedRule, pending_dir: Path, *, reviewer: str) -> Path:
    pending_dir = Path(pending_dir)
    pending_dir.mkdir(parents=True, exist_ok=True)
    body = {**rule_fields(rule), "verified": rule.verified, "verification_error": rule.verification_error,
            "source_policy": rule.source_policy, "skipped_by": reviewer,
            "skipped_at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
    path = pending_dir / f"{rule.rule_id}.yml"
    path.write_text("# Generated rule awaiting review. Review with: docker-locker rule-gen --review-pending\n"
                    + dump_yaml(body), encoding="utf-8")
    return path


def load_pending(pending_dir: Path) -> list[tuple[Path, SynthesizedRule]]:
    """Pending rules keep their assigned ids; they are re-verified on load, because the
    environment (or the rule file) may have changed since they were skipped."""
    out = []
    for f in sorted(Path(pending_dir).glob("*.yml")):
        d = yaml.safe_load(f.read_text(encoding="utf-8")) or {}
        semgrep_yaml = str(d.get("semgrep_yaml", ""))
        try:
            raw = yaml.safe_load(semgrep_yaml) or {}
        except yaml.YAMLError:
            raw = {}
        rule = SynthesizedRule(
            rule_id=str(d.get("rule_id", f.stem)), semgrep_rule_id=str(d.get("semgrep_rule_id", "")),
            category=str(d.get("category", "")), title=str(d.get("title", "")),
            rule_text=str(d.get("rule_text", "")), semgrep_yaml=semgrep_yaml,
            compliant_example=str(d.get("compliant_example", "")),
            non_compliant_example=str(d.get("non_compliant_example", "")),
            verified=False, iterations=0, raw_yaml_dict=raw if isinstance(raw, dict) else {},
            source_policy=str(d.get("source_policy", "")))
        reverify(rule)
        out.append((f, rule))
    return out


def reverify(rule: SynthesizedRule) -> None:
    v = verify_semgrep_rule(rule.semgrep_yaml, rule.compliant_example, rule.non_compliant_example)
    rule.verified, rule.verification_error = v.passed, v.error_message


# --------------------------------------------------------------------------- editing

def open_in_editor(path: Path) -> None:
    """$VISUAL / $EDITOR if set, else Notepad on Windows and nano elsewhere. Blocks until closed."""
    editor = os.environ.get("VISUAL") or os.environ.get("EDITOR")
    cmd = shlex.split(editor, posix=os.name != "nt") if editor else (["notepad"] if os.name == "nt" else ["nano"])
    subprocess.run([*cmd, str(path)], check=False)


EDIT_HEADER = """# Edit this rule, save, and close the editor. It is re-verified with Semgrep afterwards.
# rule_id, semgrep_rule_id and category are assigned by code and cannot be changed here.
"""
EDITABLE = ("title", "rule_text", "semgrep_yaml", "non_compliant_example", "compliant_example")


def apply_edit_file(rule: SynthesizedRule, path: Path) -> list[str]:
    """Read the edited file back into the rule. Returns problems (empty = applied)."""
    try:
        d = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError as exc:
        return [f"the edited file is not valid YAML: {exc}"]
    if not isinstance(d, dict):
        return ["the edited file must keep its field: value layout"]
    missing = [k for k in EDITABLE if not str(d.get(k) or "").strip()]
    if missing:
        return [f"missing or empty: {', '.join(missing)}"]
    semgrep_yaml = _unwrap_rule_yaml(str(d["semgrep_yaml"]))
    try:
        raw = yaml.safe_load(semgrep_yaml)
    except yaml.YAMLError as exc:
        return [f"semgrep_yaml is not valid YAML: {exc}"]
    if not isinstance(raw, dict):
        return ["semgrep_yaml must be a single rule (a mapping)"]
    raw["id"] = rule.semgrep_rule_id  # code-owned
    rule.title, rule.rule_text = str(d["title"]), str(d["rule_text"])
    rule.compliant_example, rule.non_compliant_example = str(d["compliant_example"]), str(d["non_compliant_example"])
    rule.raw_yaml_dict, rule.semgrep_yaml = raw, dump_yaml(raw)
    return []


# --------------------------------------------------------------------------- evidence + screen

def find_matches(rule: SynthesizedRule, workspace: Path, target: str) -> tuple[list[str], Optional[str]]:
    """Run the new rule on the sample code with real Semgrep. Returns (lines, error)."""
    if not rule.raw_yaml_dict:
        return [], "no parseable rule"
    with scratch_dir("evidence-") as tmp:
        cfg = tmp / "rule.yml"
        cfg.write_text(yaml.safe_dump({"rules": [rule.raw_yaml_dict]}), encoding="utf-8")
        try:
            data = run_semgrep(cfg, [Path(workspace) / target])
        except (SemgrepError, SemgrepNotInstalled) as exc:
            return [], str(exc).splitlines()[0]
    lines = []
    for r in data.get("results", []):
        p = Path(r.get("path", ""))
        try:
            p = p.resolve().relative_to(Path(workspace).resolve())
        except ValueError:
            pass
        code = " ".join(str(r.get("extra", {}).get("lines", "")).split())[:70]
        lines.append(f"{p.as_posix()}:{r.get('start', {}).get('line', '?')}  {code}")
    errs = error_messages(data)
    return lines, (errs[0] if errs and not lines else None)


def _block(title: str, text: str) -> list[str]:
    return [title] + [f"    {l}" for l in (text or "").strip().splitlines() or ["(empty)"]]


def render_rule_screen(rule: SynthesizedRule, evidence: list[str], evidence_error: Optional[str],
                       target: str, index: int, total: int) -> str:
    renamed = (f"   (model suggested {rule.proposed_rule_id})"
               if rule.proposed_rule_id and rule.proposed_rule_id != rule.rule_id else "")
    if rule.verified:
        test = "PASS with real Semgrep: flags the bad example, not the good one"
    else:
        test = f"FAIL: {rule.verification_error or 'not verified'}"
    if evidence_error:
        found = [f"Evidence   could not run on {target}: {evidence_error}"]
    else:
        found = [f"Evidence   flags {len(evidence)} place(s) in {target}"]
        found += [f"             {e}" for e in evidence[:MAX_EVIDENCE_LINES]]
        if len(evidence) > MAX_EVIDENCE_LINES:
            found.append(f"             ... and {len(evidence) - MAX_EVIDENCE_LINES} more")
    lines = ["", _RULE, f"Generated rule {index} of {total}   {rule.rule_id}{renamed}", _RULE,
             f"Category   {rule.category}",
             f"Title      {rule.title}",
             f"Semgrep id {rule.semgrep_rule_id}",
             f"Self-test  {test}", *found]
    lines += [f"Note       {n}" for n in rule.notes]
    lines += ["", *_block("Rule text:", rule.rule_text), "",
              *_block("Semgrep rule:", rule.semgrep_yaml), "",
              *_block("Must be flagged (non-compliant example):", rule.non_compliant_example), "",
              *_block("Must NOT be flagged (compliant example):", rule.compliant_example), _RULE]
    return "\n".join(lines)


# --------------------------------------------------------------------------- the gate

@dataclass
class RuleGateResult:
    rule_id: str
    decision: str            # approved | rejected | skipped
    reason: str = ""
    deploy_status: Optional[str] = None   # deployed | refused | error
    deploy_detail: Any = None
    pending_path: Optional[str] = None

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


class RuleApprovalGate:
    def __init__(
        self,
        tools: AllowListedToolClient,
        *,
        secret: str,
        reviewer: str,
        audit: AuditLog,
        workspace: str | Path = ".",
        pending_dir: str | Path = "rules/pending",
        evidence_target: str = "contoso-sample-C#-files",
        input_fn: Callable[[str], str] = input,
        output_fn: Callable[[str], None] = print,
        edit_fn: Callable[[Path], None] = open_in_editor,
        max_bad_answers: int = 5,
    ):
        if set(tools.allowed) != set(RULE_GATE_ALLOWED_TOOLS):
            raise ValueError(f"the rule gate's tool client must allow exactly {RULE_GATE_ALLOWED_TOOLS}")
        self.tools = tools
        self.secret = secret
        self.reviewer = reviewer
        self.audit = audit
        self.workspace = Path(workspace)
        self.pending_dir = Path(pending_dir)
        self.target = evidence_target
        self._input, self._out, self._edit = input_fn, output_fn, edit_fn
        self.max_bad_answers = max_bad_answers

    def _ask(self, prompt: str) -> Optional[str]:
        try:
            return self._input(prompt)
        except (EOFError, KeyboardInterrupt):
            return None

    def _skip(self, rule: SynthesizedRule, *, no_input: bool) -> RuleGateResult:
        path = save_pending(rule, self.pending_dir, reviewer=self.reviewer)
        self.audit.event("rule_skipped", rule_id=rule.rule_id, reviewer=self.reviewer,
                         pending=path.as_posix(), no_input=no_input)
        self._out(f"  Skipped. Saved for later review: {path.as_posix()}")
        return RuleGateResult(rule.rule_id, "skipped", pending_path=path.as_posix())

    def review(self, rule: SynthesizedRule, *, index: int = 1, total: int = 1) -> RuleGateResult:
        bad = 0
        while True:
            evidence, ev_err = find_matches(rule, self.workspace, self.target)
            self._out(render_rule_screen(rule, evidence, ev_err, self.target, index, total))
            self.audit.event("rule_review_requested", rule_id=rule.rule_id, reviewer=self.reviewer,
                             verified=rule.verified, evidence_matches=len(evidence))
            approve = "[A]pprove" if rule.verified else "[A]pprove (unavailable: self-test failed)"
            answer = self._ask(f"{approve}  [R]eject  [E]dit  [S]kip: ")
            if answer is None:
                return self._skip(rule, no_input=True)
            choice = answer.strip().lower()[:1]

            if choice == "a":
                if not rule.verified:
                    self._out("  This rule failed its Semgrep self-test, so it cannot be approved. Edit it or reject it.")
                    continue
                return self._deploy(rule)
            if choice == "r":
                reason = (self._ask("Reason for rejecting (optional, Enter to skip): ") or "").strip()
                self.audit.event("rule_rejected", rule_id=rule.rule_id, reviewer=self.reviewer, reason=reason[:500])
                self._out("  Rejected. Nothing was deployed.")
                return RuleGateResult(rule.rule_id, "rejected", reason=reason)
            if choice == "s":
                return self._skip(rule, no_input=False)
            if choice == "e":
                self._edit_rule(rule)
                continue
            bad += 1
            self._out("  Please type A, R, E or S.")
            if bad >= self.max_bad_answers:
                return self._skip(rule, no_input=True)

    def _edit_rule(self, rule: SynthesizedRule) -> None:
        edit_dir = scratch_root() / "edits"
        edit_dir.mkdir(parents=True, exist_ok=True)
        path = edit_dir / f"{rule.rule_id}.yml"
        path.write_text(EDIT_HEADER + dump_yaml({k: rule_fields(rule)[k] for k in EDITABLE}), encoding="utf-8")
        self._out(f"  Opening {path} ... save and close the editor to continue.")
        self._edit(path)
        problems = apply_edit_file(rule, path)
        if problems:
            self._out("  Edit not applied: " + "; ".join(problems))
            self.audit.event("rule_edit_invalid", rule_id=rule.rule_id, problems=problems)
            return
        reverify(rule)
        self.audit.event("rule_edited", rule_id=rule.rule_id, reviewer=self.reviewer, verified=rule.verified,
                         error=rule.verification_error[:300])
        self._out("  Edited and re-verified: " + ("PASS" if rule.verified else f"FAIL ({rule.verification_error})"))

    def _deploy(self, rule: SynthesizedRule) -> RuleGateResult:
        self.audit.event("rule_approved", rule_id=rule.rule_id, reviewer=self.reviewer)
        args = deploy_rule_arguments(rule_fields(rule), self.reviewer, self.secret)
        try:
            out = self.tools.call("deploy_rule", args)
        except Exception as exc:
            self.audit.event("rule_deploy_error", rule_id=rule.rule_id, error=str(exc)[:300])
            self._out(f"  Approved, but the deploy failed: {exc}")
            return RuleGateResult(rule.rule_id, "approved", deploy_status="error", deploy_detail=str(exc))
        status = out.get("status") if isinstance(out, dict) else "error"
        if status == "deployed":
            note = "" if out.get("index") != "deferred" else " (search index will rebuild on the next scan)"
            self._out(f"  Deployed {out.get('rule_id')} / {out.get('semgrep_rule_id')}{note}")
        else:
            reasons = out.get("reasons", []) if isinstance(out, dict) else [str(out)]
            self._out("  The write server refused it: " + "; ".join(reasons))
        return RuleGateResult(rule.rule_id, "approved", deploy_status=status, deploy_detail=out)
