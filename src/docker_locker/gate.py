"""The human approval gate: the ONLY code that calls write_issue.

For each DRAFT_TICKET the gate:
  1. builds the approval screen in code, from the ticket fields and the source file on
     disk (Week 8, Control 2: the reviewer sees the real lines, not the model's account
     of them);
  2. asks the reviewer Y/N; anything that is not a clear "y" is a no, and running out of
     input (no terminal, Ctrl-D) is a no -- the gate fails closed;
  3. on N, asks for an optional reason and logs it (build plan gap 14);
  4. on Y, signs the exact ticket it displayed (approval.py) and sends it to the write
     server through its own allow-listed client, which permits only write_issue.

The write server re-checks everything, so a refusal there is reported, not hidden.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional

from .agent1_triage import extract_surrounding_code
from .approval import write_issue_arguments
from .audit import AuditLog
from .models import Decision, Finding, Ticket
from .toolguard import AllowListedToolClient

GATE_AGENT = "approval_gate"
GATE_ALLOWED_TOOLS = ("write_issue",)
_RULE = "-" * 72


@dataclass
class GateResult:
    issue_id: str
    decision: str                   # "approved" | "rejected"
    reason: str = ""
    write_status: Optional[str] = None   # written | already_exists | refused | error
    write_detail: Any = None

    def as_dict(self) -> dict[str, Any]:
        return {"issue_id": self.issue_id, "decision": self.decision, "reason": self.reason,
                "write_status": self.write_status, "write_detail": self.write_detail}


def render_approval_screen(ticket: Ticket, finding: Optional[Finding], workspace: Path,
                           index: int, total: int) -> str:
    source = extract_surrounding_code(workspace / ticket.file_path, ticket.line_number,
                                      context_lines=3)
    lines = [
        "", _RULE,
        f"Draft ticket {index} of {total}   issue {ticket.issue_id}",
        _RULE,
        f"Where      {ticket.file_path}, line {ticket.line_number}",
        f"Semgrep    {finding.semgrep_rule_id if finding else '(unknown)'}",
        f"Category   {ticket.category.value if ticket.category else '-'}",
        f"Guideline  {ticket.guideline_citation}",
        f'Quote      "{ticket.citation_quote}"',
        "",
        "Source on disk:",
        source,
        "",
        "Why Agent 1 thinks it is real:",
        f"  {finding.triage_reason if finding else '-'}",
        "",
        "Ticket description:",
        f"  {ticket.ticket_description}",
    ]
    if ticket.proposed_csharp_fix:
        lines += ["", "Proposed fix:"] + [f"  {l}" for l in ticket.proposed_csharp_fix.splitlines()]
    lines.append(_RULE)
    return "\n".join(lines)


class ApprovalGate:
    def __init__(
        self,
        tools: AllowListedToolClient,
        *,
        secret: str,
        reviewer: str,
        audit: AuditLog,
        workspace: str | Path = ".",
        input_fn: Callable[[str], str] = input,
        output_fn: Callable[[str], None] = print,
    ):
        if set(tools.allowed) != set(GATE_ALLOWED_TOOLS):
            raise ValueError(f"the gate's tool client must allow exactly {GATE_ALLOWED_TOOLS}")
        self.tools = tools
        self.secret = secret
        self.reviewer = reviewer
        self.audit = audit
        self.workspace = Path(workspace)
        self._input = input_fn
        self._out = output_fn

    def _ask(self, prompt: str) -> Optional[str]:
        try:
            return self._input(prompt)
        except (EOFError, KeyboardInterrupt):
            return None

    def review(self, ticket: Ticket, finding: Optional[Finding] = None, *,
               index: int = 1, total: int = 1) -> GateResult:
        if ticket.triage_decision is not Decision.DRAFT_TICKET:
            raise ValueError("only DRAFT_TICKETs go to the gate")
        self._out(render_approval_screen(ticket, finding, self.workspace, index, total))
        self.audit.event("approval_requested", issue_id=ticket.issue_id, reviewer=self.reviewer,
                         citation=ticket.guideline_citation)

        answer = self._ask("File this ticket? [y/N]: ")
        if answer is None or answer.strip().lower() not in ("y", "yes"):
            reason = ""
            if answer is not None:
                reason = (self._ask("Reason for rejecting (optional, Enter to skip): ") or "").strip()
            self.audit.event("approval_rejected", issue_id=ticket.issue_id, reviewer=self.reviewer,
                             reason=reason[:500], no_input=answer is None)
            self._out("  Rejected. Nothing was written.")
            return GateResult(ticket.issue_id, "rejected", reason=reason)

        self.audit.event("approval_granted", issue_id=ticket.issue_id, reviewer=self.reviewer)
        args = write_issue_arguments(ticket, self.reviewer, self.secret)
        try:
            out = self.tools.call("write_issue", args)
        except Exception as exc:  # server down, MCP error: report it, never retry blindly
            self.audit.event("write_error", issue_id=ticket.issue_id, error=str(exc)[:300])
            self._out(f"  Approved, but the write failed: {exc}")
            return GateResult(ticket.issue_id, "approved", write_status="error", write_detail=str(exc))

        status = out.get("status") if isinstance(out, dict) else "error"
        if status == "written":
            self._out(f"  Filed: {out.get('path')}")
        elif status == "already_exists":
            self._out(f"  Already filed earlier: {out.get('path')}")
        else:
            self._out("  The write server refused it: " + "; ".join(out.get("reasons", []) if isinstance(out, dict) else [str(out)]))
        return GateResult(ticket.issue_id, "approved", write_status=status, write_detail=out)
