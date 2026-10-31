"""Docker Locker WRITE MCP server: one tool, write_issue.

Run (the pipeline starts it for you over stdio; you rarely run it by hand):
    python -m docker_locker.write_server

Settings, read from environment variables when the server starts (never from a prompt,
a tool argument or a tool result):
    LOCKER_APPROVAL_SECRET   per-run secret from the pipeline; without it, every write is refused
    LOCKER_TICKETS_DIR       where tickets go            (default: simulated_tickets)
    LOCKER_POLICY_PACK       the rule book, read-only     (default: rules/policy_pack.yml)
    LOCKER_AUDIT_LOG         shared append-only trace     (default: logs/audit.jsonl)
    LOCKER_RUN_ID            the pipeline run id, written on every audit record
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
"""
from __future__ import annotations

import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Optional

import yaml
from pydantic import ValidationError

from .approval import SECRET_ENV, TICKET_FIELDS, canonical_fields, content_hash, verify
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
    ):
        self.tickets_dir = Path(tickets_dir)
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

    return mcp


def main() -> None:
    build_server().run()  # stdio transport: the pipeline starts this as its own process


if __name__ == "__main__":
    main()
