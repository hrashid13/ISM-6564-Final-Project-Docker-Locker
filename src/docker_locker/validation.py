"""Output-contract validation: parse, check the citation, retry once, then fail closed.

get_valid_ticket() is what both agents' outputs go through. A ticket that cannot be
validated after one retry is dropped and logged; it never reaches the gate.
"""
from __future__ import annotations

import json
import re
from typing import Callable, Mapping, Optional

from pydantic import ValidationError

from .audit import AuditLog
from .models import Decision, Ticket


class ContractError(Exception):
    """Agent output did not satisfy the contract."""


_FENCE = re.compile(r"^```(?:json)?\s*|\s*```$", re.IGNORECASE)


def _normalise(text: str) -> str:
    """Collapse whitespace and case so a quote survives line wrapping."""
    return re.sub(r"\s+", " ", text).strip().lower()


def parse_ticket(raw: str) -> Ticket:
    body = _FENCE.sub("", raw.strip())
    try:
        data = json.loads(body)
    except json.JSONDecodeError as exc:
        raise ContractError(f"output is not valid JSON: {exc}") from exc
    try:
        return Ticket.model_validate(data)
    except ValidationError as exc:
        raise ContractError(f"output does not match the ticket contract: {exc}") from exc


def check_citation(ticket: Ticket, retrieved_rules: Mapping[str, str]) -> None:
    """A DRAFT_TICKET must cite a rule that was actually retrieved, and the quoted
    text must appear in that rule. 'Quote the rule' is only a request to the model;
    this is the code check behind it (build plan gap 7)."""
    if ticket.triage_decision is not Decision.DRAFT_TICKET:
        return
    rule_text = retrieved_rules.get(ticket.guideline_citation)
    if rule_text is None:
        raise ContractError(
            f"citation {ticket.guideline_citation!r} was not among the retrieved rules "
            f"({', '.join(sorted(retrieved_rules)) or 'none'})"
        )
    if _normalise(ticket.citation_quote) not in _normalise(rule_text):
        raise ContractError(
            f"citation_quote does not appear in rule {ticket.guideline_citation!r}"
        )


def get_valid_ticket(
    ask: Callable[[Optional[str]], str],
    retrieved_rules: Mapping[str, str],
    audit: AuditLog,
    *,
    issue_id: str = "",
    max_retries: int = 1,
) -> Optional[Ticket]:
    """ask(None) gets the first answer; ask(error_message) gets the retry.
    Returns a valid Ticket, or None after failing closed (logged)."""
    error: Optional[str] = None
    for attempt in range(max_retries + 1):
        raw = ask(error)
        try:
            ticket = parse_ticket(raw)
            check_citation(ticket, retrieved_rules)
            audit.event("contract_ok", issue_id=issue_id or ticket.issue_id, attempt=attempt)
            return ticket
        except ContractError as exc:
            error = str(exc)
            audit.event("contract_invalid", issue_id=issue_id, attempt=attempt, error=error[:500])
    audit.event("fail_closed", issue_id=issue_id, reason=error[:500] if error else "")
    return None
