"""Shared contract models. Both agents, the pipeline and the eval import from here.

Design decisions baked in (see build plan, gaps 1, 2, 5):
  * Finding        - Agent 1 -> Agent 2 handoff (gap 1).
  * TriageRecord   - Agent 1 emits one per alert, including dismissed ones, so the
                     eval can score every alert (gap 2). Never goes to the gate.
  * Ticket         - the final output contract from the proposal, validated on every
                     agent answer.
  * issue_id       - sha1(file:line:semgrep_rule)[:10], so runs line up with labels (gap 5).
"""
from __future__ import annotations

import hashlib
from enum import Enum
from typing import Optional

from pydantic import BaseModel, ConfigDict, Field, model_validator


class Category(str, Enum):
    STYLE = "STYLE"
    BUG_RISK = "BUG_RISK"
    SECURITY = "SECURITY"


class Decision(str, Enum):
    DRAFT_TICKET = "DRAFT_TICKET"
    IGNORE_FALSE_POSITIVE = "IGNORE_FALSE_POSITIVE"


def make_issue_id(file_path: str, line_number: int, semgrep_rule_id: str) -> str:
    """Stable id for one alert. Normalises path separators so Windows and Linux agree."""
    norm = file_path.replace("\\", "/")
    raw = f"{norm}:{line_number}:{semgrep_rule_id}"
    return hashlib.sha1(raw.encode("utf-8")).hexdigest()[:10]


class _Strict(BaseModel):
    # extra="forbid" means an injected or hallucinated extra field fails validation.
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class Finding(_Strict):
    """Agent 1 -> Agent 2 handoff: one alert Agent 1 judged to be real."""

    file_path: str = Field(min_length=1)
    line_number: int = Field(ge=1)
    semgrep_rule_id: str = Field(min_length=1)
    code_snippet: str = Field(min_length=1)
    triage_reason: str = Field(min_length=1)

    @property
    def issue_id(self) -> str:
        return make_issue_id(self.file_path, self.line_number, self.semgrep_rule_id)


class TriageRecord(_Strict):
    """Agent 1's verdict on one alert. Emitted for every alert, kept in log + eval."""

    issue_id: str = Field(min_length=1)
    file_path: str = Field(min_length=1)
    line_number: int = Field(ge=1)
    semgrep_rule_id: str = Field(min_length=1)
    decision: Decision
    reason: str = Field(min_length=1)


class Ticket(_Strict):
    """The output contract. A DRAFT_TICKET must carry a category, a rule_id citation
    and a verbatim quote from that rule; the quote is checked in validation.py."""

    issue_id: str = Field(min_length=1)
    file_path: str = Field(min_length=1)
    line_number: int = Field(ge=1)
    # Optional only because an IGNORE with no matching rule has no policy category.
    category: Optional[Category] = None
    triage_decision: Decision
    guideline_citation: str = ""
    citation_quote: str = ""
    ticket_description: str = Field(min_length=1)
    proposed_csharp_fix: Optional[str] = None

    @model_validator(mode="after")
    def _draft_needs_grounding(self) -> "Ticket":
        if self.triage_decision is Decision.DRAFT_TICKET:
            missing = [
                name
                for name, value in (
                    ("category", self.category),
                    ("guideline_citation", self.guideline_citation),
                    ("citation_quote", self.citation_quote),
                )
                if not value
            ]
            if missing:
                raise ValueError(
                    "DRAFT_TICKET requires " + ", ".join(missing)
                    + " (no matching guideline means IGNORE_FALSE_POSITIVE)"
                )
        return self
