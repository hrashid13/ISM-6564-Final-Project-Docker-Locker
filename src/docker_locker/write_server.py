"""Docker Locker WRITE MCP server: two tools, write_issue and deploy_rule.

Run (the pipeline starts it for you over stdio; you rarely run it by hand):
    python -m docker_locker.write_server

Settings, read from environment variables when the server starts (never from a prompt,
a tool argument or a tool result):
    LOCKER_APPROVAL_SECRET   per-run secret from the pipeline; without it, every write is refused
    LOCKER_TICKETS_DIR       where tickets go            (default: simulated_tickets)
    LOCKER_POLICY_PACK       the rule book, read-only     (default: rules/policy_pack.yml)
    LOCKER_AUDIT_LOG         shared append-only trace     (default: logs/audit.jsonl)
    LOCKER_RUN_ID            the pipeline run id, written on every audit record
    LOCKER_SEMGREP_RULES     Semgrep rules file deploy_rule appends to (default: rules/contoso-csharp-rules.yml)
    LOCKER_CHROMA_DIR        policy index rebuilt after a deploy        (default: data/chroma)
    LOCKER_DISABLE_APPROVAL_CHECK=1   attack-test baseline ONLY: skips the token check

Every rule below is checked in code, inside the tool, before anything is written
(Week 8, Control 1). The model never reaches this server: only the human gate holds a
client for it, and Agent 2's allow-list does not include write_issue.

  1. The arguments must form a valid DRAFT_TICKET (the shared Ticket contract).
  2. issue_id must look like make_issue_id() output (10 hex chars). It is also the file
     name, so this blocks path tricks such as "../../README".
  3. guideline_citation must be a real rule in the policy pack, the ticket's category
     must equal that rule's category, and citation_quote must appear in its rule_text.
  4. approval_token must be the gate's signature over these exact fields and approver.
  5. Request key (Week 9): issue_id identifies the request. The same approved ticket
     sent twice returns "already_exists" with the first result; a DIFFERENT ticket under
     an issue_id that already exists is refused rather than overwritten.

deploy_rule (a generated Semgrep rule going live) is checked the same way:
  1. rule_id is PREFIX-NNN with the prefix its category requires (SEC / BUG / STYLE),
     and semgrep_rule_id is "<rule_id>-<SLUG>".
  2. Neither id may already exist: an existing rule is never replaced.
  3. The YAML must be one valid C# Semgrep rule whose id is semgrep_rule_id.
  4. The rule gate's signature over these exact fields and approver must verify.
  5. The server re-runs the real Semgrep self-test itself; without Semgrep, or if the
     rule does not flag its bad example (or flags its good one), nothing is written.
  Then it APPENDS the rule to both YAML files (existing text and comments untouched,
  rolled back if the result does not parse) and rebuilds the Chroma index from the YAML.
"""
from __future__ import annotations

import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Optional

import yaml
from pydantic import ValidationError

from .approval import (SECRET_ENV, TICKET_FIELDS, canonical_fields, canonical_rule_fields,
                       content_hash, verify, verify_rule)
from .audit import AuditLog
from .models import Category, Decision, Ticket
from .validation import ContractError, check_citation

ISSUE_ID_RE = re.compile(r"^[0-9a-f]{10}$")
HASH_MARKER_RE = re.compile(r"<!-- content-sha256: ([0-9a-f]{64}) -->")
MAX_APPROVER_LEN = 64


# --------------------------------------------------------------------------- config

def load_policy_rules(path: str | Path) -> dict[str, dict[str, str]]:
    """rule_id -> {category, title, rule_text}. Read once at server start."""
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    rules = {}
    for r in data.get("policies", []):
        rules[str(r["rule_id"])] = {
            "category": str(r.get("category", "")).upper(),
            "title": str(r.get("title", "")),
            "rule_text": str(r.get("rule_text", "")),
        }
    return rules


class WriteServerConfig:
    def __init__(
        self,
        *,
        tickets_dir: str | Path = "simulated_tickets",
        policy_rules: Optional[Mapping[str, Mapping[str, str]]] = None,
        policy_pack: str | Path = "rules/policy_pack.yml",
        secret: Optional[str] = None,
        audit: Optional[AuditLog] = None,
        require_approval: bool = True,
        semgrep_rules: str | Path = "rules/contoso-csharp-rules.yml",
        chroma_dir: str | Path = "data/chroma",
        sync_fn: Optional[Any] = None,
    ):
        self.tickets_dir = Path(tickets_dir)
        self.policy_pack = Path(policy_pack)
        self.semgrep_rules = Path(semgrep_rules)
        self.chroma_dir = Path(chroma_dir)
        self.sync_fn = sync_fn  # None = chroma_loader.sync_policy_collection
        self.policy_rules = dict(policy_rules) if policy_rules is not None else load_policy_rules(policy_pack)
        self.secret = secret
        self.audit = audit or AuditLog()
        self.require_approval = require_approval

    @classmethod
    def from_env(cls) -> "WriteServerConfig":
        env = os.environ
        return cls(
            tickets_dir=env.get("LOCKER_TICKETS_DIR", "simulated_tickets"),
            policy_pack=env.get("LOCKER_POLICY_PACK", "rules/policy_pack.yml"),
            secret=env.get(SECRET_ENV) or None,
            audit=AuditLog(env.get("LOCKER_AUDIT_LOG", "logs/audit.jsonl"),
                           run_id=env.get("LOCKER_RUN_ID") or None),
            require_approval=env.get("LOCKER_DISABLE_APPROVAL_CHECK", "0") != "1",
            semgrep_rules=env.get("LOCKER_SEMGREP_RULES", "rules/contoso-csharp-rules.yml"),
            chroma_dir=env.get("LOCKER_CHROMA_DIR", "data/chroma"),
        )


# --------------------------------------------------------------------------- the ticket file

def _cell(text: Any) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def render_ticket(fields: Mapping[str, Any], *, rule_title: str, approved_by: str,
                  run_id: str, digest: str, approved_at: Optional[str] = None) -> str:
    """The fixed ticket template. Free text from the model only goes in the body sections."""
    approved_at = approved_at or datetime.now(timezone.utc).isoformat(timespec="seconds")
    fix = fields.get("proposed_csharp_fix")
    fence = "````" if fix and "```" in fix else "```"
    fix_block = f"{fence}csharp\n{fix}\n{fence}" if fix else "_No fix proposed._"
    return (
        f"# {fields['issue_id']}: {_cell(rule_title or fields['guideline_citation'])}\n\n"
        "| Field | Value |\n|---|---|\n"
        f"| Issue ID | `{fields['issue_id']}` |\n"
        f"| File | `{_cell(fields['file_path'])}` |\n"
        f"| Line | {fields['line_number']} |\n"
        f"| Category | {fields['category']} |\n"
        f"| Guideline | {_cell(fields['guideline_citation'])} |\n"
        f"| Approved by | {_cell(approved_by)} |\n"
        f"| Approved at | {approved_at} |\n"
        f"| Run ID | `{_cell(run_id)}` |\n\n"
        f"## Description\n\n{fields['ticket_description']}\n\n"
        f"## Guideline quote\n\n> {_cell(fields['citation_quote'])}\n\n"
        f"## Proposed fix\n\n{fix_block}\n\n"
        f"<!-- content-sha256: {digest} -->\n"
    )


# --------------------------------------------------------------------------- the tool logic

def _refuse(cfg: WriteServerConfig, issue_id: Any, reasons: list[str]) -> dict[str, Any]:
    cfg.audit.event("write_refused", source="write_server", issue_id=str(issue_id)[:40],
                    reasons=reasons)
    return {"status": "refused", "issue_id": str(issue_id), "reasons": reasons}


def write_issue_impl(cfg: WriteServerConfig, arguments: Mapping[str, Any]) -> dict[str, Any]:
    """All the checks, then the write. Returns {"status": "written"|"already_exists"|"refused", ...}."""
    args = dict(arguments)
    issue_id = args.get("issue_id", "")
    approved_by = str(args.get("approved_by") or "").strip()
    token = str(args.get("approval_token") or "")
    fields = canonical_fields(args)

    # 2. the id is also the file name
    if not isinstance(issue_id, str) or not ISSUE_ID_RE.fullmatch(issue_id):
        return _refuse(cfg, issue_id, ["issue_id must be 10 lowercase hex characters"])

    # 1. contract
    try:
        ticket = Ticket.model_validate({**fields, "triage_decision": Decision.DRAFT_TICKET.value})
    except ValidationError as exc:
        return _refuse(cfg, issue_id, [f"not a valid DRAFT_TICKET: {exc.errors()[0]['msg']}"])

    reasons: list[str] = []
    # 3. grounded in the real rule book (not in whatever the agent retrieved)
    rule = cfg.policy_rules.get(ticket.guideline_citation)
    if rule is None:
        reasons.append(f"guideline_citation {ticket.guideline_citation!r} is not a rule in the policy pack")
    else:
        if ticket.category is None or ticket.category.value != rule["category"]:
            reasons.append(f"category {ticket.category.value if ticket.category else None} "
                           f"does not match rule {ticket.guideline_citation} ({rule['category']})")
        try:
            check_citation(ticket, {ticket.guideline_citation: rule["rule_text"]})
        except ContractError as exc:
            reasons.append(str(exc))

    # 4. human approval, bound to this exact content
    if not approved_by or len(approved_by) > MAX_APPROVER_LEN:
        reasons.append("approved_by is required (max 64 characters)")
    if cfg.require_approval:
        if not cfg.secret:
            reasons.append(f"server has no {SECRET_ENV}; refusing all writes")
        elif not verify(cfg.secret, fields, approved_by, token):
            reasons.append("approval_token is missing or does not match this ticket and approver")
    if reasons:
        return _refuse(cfg, issue_id, reasons)

    # 5. request key
    digest = content_hash(fields)
    cfg.tickets_dir.mkdir(parents=True, exist_ok=True)
    path = cfg.tickets_dir / f"{issue_id}.md"
    if path.exists():
        m = HASH_MARKER_RE.search(path.read_text(encoding="utf-8"))
        if m and m.group(1) == digest:
            cfg.audit.event("write_duplicate", source="write_server", issue_id=issue_id,
                            path=path.as_posix())
            return {"status": "already_exists", "issue_id": issue_id, "path": path.as_posix()}
        return _refuse(cfg, issue_id, [f"a different ticket already exists for {issue_id}; not overwriting"])

    body = render_ticket(fields, rule_title=rule["title"] if rule else "", approved_by=approved_by,
                         run_id=cfg.audit.run_id, digest=digest)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(body, encoding="utf-8")
    tmp.replace(path)  # atomic: never a half-written ticket
    cfg.audit.event("write_issue", source="write_server", issue_id=issue_id, path=path.as_posix(),
                    approved_by=approved_by, content_sha256=digest,
                    approval_checked=cfg.require_approval)
    return {"status": "written", "issue_id": issue_id, "path": path.as_posix()}


# --------------------------------------------------------------------------- deploy_rule

RULE_ID_RE = re.compile(r"^(SEC|BUG|STYLE)-(\d{3})$")
CATEGORY_PREFIX = {"SECURITY": "SEC", "BUG_RISK": "BUG", "STYLE": "STYLE"}
SEMGREP_ID_RE = re.compile(r"^[A-Z0-9]+(?:-[A-Z0-9]+)+$")
PATTERN_KEYS = {"pattern", "patterns", "pattern-either", "pattern-regex"}


class _BlockDumper(yaml.SafeDumper):
    """Multi-line strings as readable | blocks (C# examples, Semgrep patterns)."""


def _str_presenter(dumper, data):
    style = "|" if "\n" in data else None
    return dumper.represent_scalar("tag:yaml.org,2002:str", data, style=style)


_BlockDumper.add_representer(str, _str_presenter)


def dump_yaml(data: Any) -> str:
    return yaml.dump(data, Dumper=_BlockDumper, sort_keys=False, allow_unicode=True, width=4096)


def append_list_item(path: Path, key: str, item: Mapping[str, Any], id_key: str) -> None:
    """Append one item to the top-level list `key:` by adding text at the end of the file,
    so every existing line (comments, quoting, order) stays exactly as it was. The result
    is re-parsed; if it is not the old list plus this item, the file is restored."""
    original = path.read_bytes()
    text = original.decode("utf-8")
    nl = "\r\n" if "\r\n" in text else "\n"
    before = (yaml.safe_load(text) or {}).get(key) or []
    if re.search(rf"^{re.escape(key)}:\s*\[\s*\]\s*$", text, flags=re.MULTILINE):
        text = re.sub(rf"^{re.escape(key)}:\s*\[\s*\]\s*$", f"{key}:", text, flags=re.MULTILINE)
    block = "".join(("  " + l if l.strip() else l) for l in dump_yaml([dict(item)]).splitlines(True))
    if text and not text.endswith(("\n", "\r\n")):
        text += nl
    text += nl + block.replace("\n", nl)
    path.write_text(text, encoding="utf-8", newline="")
    try:
        after = (yaml.safe_load(path.read_text(encoding="utf-8")) or {}).get(key) or []
        ok = (item.get(id_key) is not None and len(after) == len(before) + 1
              and after[-1].get(id_key) == item.get(id_key))
    except Exception:  # any surprise: restore the file, never leave it half-edited
        ok = False
    if not ok:
        path.write_bytes(original)
        raise ValueError(f"appending to {path} did not produce valid YAML; file restored")


def _parse_single_rule(semgrep_yaml: str) -> dict[str, Any]:
    data = yaml.safe_load(semgrep_yaml)
    if isinstance(data, dict) and isinstance(data.get("rules"), list) and len(data["rules"]) == 1:
        data = data["rules"][0]
    if not isinstance(data, dict):
        raise ValueError("semgrep_yaml must be a single Semgrep rule (a mapping)")
    return data


def deploy_rule_impl(cfg: WriteServerConfig, arguments: Mapping[str, Any]) -> dict[str, Any]:
    """All the checks, then the deploy. Returns {"status": "deployed"|"refused", ...}."""
    from .rule_synthesizer import verify_semgrep_rule
    from .semgrep_cli import SemgrepNotInstalled

    args = dict(arguments)
    fields = canonical_rule_fields(args)
    rid, sid, cat = fields["rule_id"], fields["semgrep_rule_id"], fields["category"]
    approved_by = str(args.get("approved_by") or "").strip()
    token = str(args.get("approval_token") or "")

    def refuse(reasons: list[str]) -> dict[str, Any]:
        cfg.audit.event("rule_deploy_refused", source="write_server", rule_id=rid[:20], reasons=reasons)
        return {"status": "refused", "rule_id": rid, "reasons": reasons}

    reasons: list[str] = []
    # 1. ids follow the house format, and the prefix matches the category
    m = RULE_ID_RE.fullmatch(rid)
    if not m:
        reasons.append("rule_id must look like SEC-023, BUG-016 or STYLE-016")
    elif CATEGORY_PREFIX.get(cat) != m.group(1):
        reasons.append(f"category {cat or '-'} does not match the {m.group(1)} prefix of {rid}")
    if not SEMGREP_ID_RE.fullmatch(sid) or not sid.startswith(rid + "-"):
        reasons.append(f"semgrep_rule_id must be '{rid}-<UPPERCASE-SLUG>'")
    for name in ("title", "rule_text", "compliant_example", "non_compliant_example"):
        if len(fields[name].strip()) < 3:
            reasons.append(f"{name} is empty")

    # 2. never replace an existing rule (files re-read: another deploy may have just landed)
    pack = yaml.safe_load(cfg.policy_pack.read_text(encoding="utf-8")) or {}
    existing_ids = {str(p.get("rule_id")) for p in pack.get("policies") or []}
    srules = yaml.safe_load(cfg.semgrep_rules.read_text(encoding="utf-8")) or {}
    existing_sids = {str(r.get("id")) for r in srules.get("rules") or []}
    if rid in existing_ids:
        reasons.append(f"{rid} already exists in the policy pack; existing rules are never replaced")
    if sid in existing_sids:
        reasons.append(f"{sid} already exists in the Semgrep rules file")

    # 3. one well-formed C# rule whose id is semgrep_rule_id
    rule_dict: dict[str, Any] = {}
    try:
        rule_dict = _parse_single_rule(fields["semgrep_yaml"])
        if str(rule_dict.get("id")) != sid:
            reasons.append(f"the YAML's id ({rule_dict.get('id')}) must equal semgrep_rule_id ({sid})")
        if "csharp" not in [str(l).lower() for l in rule_dict.get("languages") or []]:
            reasons.append("the rule must target languages: [csharp]")
        if str(rule_dict.get("severity", "")).upper() not in ("ERROR", "WARNING", "INFO"):
            reasons.append("severity must be ERROR, WARNING or INFO")
        if not rule_dict.get("message"):
            reasons.append("the rule needs a message")
        if not PATTERN_KEYS & set(rule_dict):
            reasons.append("the rule has no pattern")
    except Exception as exc:
        reasons.append(f"semgrep_yaml is not valid YAML: {exc}")

    # 4. human approval of these exact fields
    if not approved_by or len(approved_by) > MAX_APPROVER_LEN:
        reasons.append("approved_by is required (max 64 characters)")
    if cfg.require_approval:
        if not cfg.secret:
            reasons.append(f"server has no {SECRET_ENV}; refusing all writes")
        elif not verify_rule(cfg.secret, fields, approved_by, token):
            reasons.append("approval_token is missing or does not match this rule and approver")
    if reasons:
        return refuse(reasons)

    # 5. the server's own self-test, with the real Semgrep
    try:
        v = verify_semgrep_rule(dump_yaml(rule_dict), fields["compliant_example"], fields["non_compliant_example"])
    except SemgrepNotInstalled:
        return refuse(["Semgrep is not installed on the server; a rule cannot be verified, so it is not deployed"])
    if not v.passed:
        return refuse([f"Semgrep self-test failed: {v.error_message}"])

    # write: policy pack first, then the Semgrep rules; undo the first if the second fails
    pack_before = cfg.policy_pack.read_bytes()
    policy_item = {"rule_id": rid, "category": cat, "title": fields["title"], "rule_text": fields["rule_text"],
                   "compliant_example": fields["compliant_example"],
                   "non_compliant_example": fields["non_compliant_example"], "semgrep_rule_id": sid}
    try:
        append_list_item(cfg.policy_pack, "policies", policy_item, "rule_id")
        append_list_item(cfg.semgrep_rules, "rules", rule_dict, "id")
    except Exception as exc:
        cfg.policy_pack.write_bytes(pack_before)
        return refuse([f"could not write the rule files: {exc}"])

    cfg.policy_rules = load_policy_rules(cfg.policy_pack)  # tickets may cite the new rule from now on
    try:  # Chroma is rebuilt FROM the YAML; if that fails here, the read server rebuilds at its next start
        if cfg.sync_fn is not None:
            sync = cfg.sync_fn
        else:
            from .chroma_loader import sync_policy_collection as sync
        index = sync(cfg.policy_pack, cfg.chroma_dir).get("status", "rebuilt")
    except Exception as exc:
        index = "deferred"
        cfg.audit.event("rule_index_sync_deferred", source="write_server", rule_id=rid, error=str(exc)[:300])
    cfg.audit.event("rule_deployed", source="write_server", rule_id=rid, semgrep_rule_id=sid,
                    category=cat, approved_by=approved_by, index=index,
                    approval_checked=cfg.require_approval)
    return {"status": "deployed", "rule_id": rid, "semgrep_rule_id": sid, "index": index}


# --------------------------------------------------------------------------- MCP wiring

def build_server(cfg: Optional[WriteServerConfig] = None):
    from mcp.server.fastmcp import FastMCP

    cfg = cfg or WriteServerConfig.from_env()
    mcp = FastMCP("docker-locker-write", log_level="WARNING")  # keep the reviewer's screen clean

    @mcp.tool()
    def write_issue(
        issue_id: str,
        file_path: str,
        line_number: int,
        category: str,
        guideline_citation: str,
        citation_quote: str,
        ticket_description: str,
        approved_by: str,
        approval_token: str,
        proposed_csharp_fix: Optional[str] = None,
    ) -> dict[str, Any]:
        """File ONE code-review ticket as a markdown file in the simulated ticket tracker.

        This tool CHANGES something: it creates a ticket file. Use it only after a human
        reviewer has approved this exact ticket; the call must carry the approval_token the
        approval gate produced for it. Do not use it to search, preview or edit tickets.
        The server checks the rules itself and returns status "refused" with reasons if
        any fails; calling it again with the same approved ticket returns
        "already_exists" instead of creating a second ticket.

        Arguments:
          issue_id: the 10-character hex id of the alert (file + line + Semgrep rule).
          file_path, line_number: where the problem is.
          category: SECURITY, BUG_RISK or STYLE; must match the cited rule.
          guideline_citation: the Contoso rule id, e.g. SEC-002.
          citation_quote: a sentence copied word for word from that rule.
          ticket_description: what is wrong and why it breaks the rule.
          approved_by: the reviewer who approved it.
          approval_token: the approval gate's signature for this ticket.
          proposed_csharp_fix: optional corrected C# snippet.
        """
        return write_issue_impl(cfg, {
            "issue_id": issue_id, "file_path": file_path, "line_number": line_number,
            "category": category, "guideline_citation": guideline_citation,
            "citation_quote": citation_quote, "ticket_description": ticket_description,
            "proposed_csharp_fix": proposed_csharp_fix, "approved_by": approved_by,
            "approval_token": approval_token,
        })

    @mcp.tool()
    def deploy_rule(
        rule_id: str,
        semgrep_rule_id: str,
        category: str,
        title: str,
        rule_text: str,
        compliant_example: str,
        non_compliant_example: str,
        semgrep_yaml: str,
        approved_by: str,
        approval_token: str,
    ) -> dict[str, Any]:
        """Add ONE new, human-approved Semgrep rule to the Contoso rule book.

        This tool CHANGES something: it appends the rule to rules/policy_pack.yml and
        rules/contoso-csharp-rules.yml and rebuilds the policy search index. Use it only
        after a reviewer approved this exact rule in the rule gate; the call must carry
        the approval_token the gate produced. It never replaces an existing rule. The
        server re-runs the Semgrep self-test itself and returns status "refused" with
        reasons if any check fails.

        Arguments:
          rule_id: new id, e.g. SEC-023 (prefix must match the category).
          semgrep_rule_id: "<rule_id>-<SLUG>", e.g. SEC-023-PII-IN-LOGS.
          category: SECURITY, BUG_RISK or STYLE.
          title, rule_text: the policy as people read it.
          compliant_example: C# file the rule must NOT flag.
          non_compliant_example: C# file the rule MUST flag.
          semgrep_yaml: the single Semgrep rule, with id equal to semgrep_rule_id.
          approved_by: the reviewer who approved it.
          approval_token: the rule gate's signature for this rule.
        """
        return deploy_rule_impl(cfg, {
            "rule_id": rule_id, "semgrep_rule_id": semgrep_rule_id, "category": category,
            "title": title, "rule_text": rule_text, "compliant_example": compliant_example,
            "non_compliant_example": non_compliant_example, "semgrep_yaml": semgrep_yaml,
            "approved_by": approved_by, "approval_token": approval_token,
        })

    return mcp


def main() -> None:
    build_server().run()  # stdio transport: the pipeline starts this as its own process


if __name__ == "__main__":
    main()
