"""Approval tokens: the human gate's signature on the exact ticket a reviewer approved.

Why a token, when the gate already asks Y/N?
    The gate is the only code that calls write_issue, but the brief asks for the approval
    gate to be "enforced in code". A token makes the WRITE SERVER enforce it too
    (defence in depth): the server refuses any write that does not carry a valid
    signature, so even a caller that bypasses the gate cannot write.

How it works
    * The pipeline creates a fresh random secret per run and passes it to the write
      server as an environment variable when it starts the server (Week 8: settings and
      secrets go to the server as environment variables, never into a prompt, a tool
      argument or a tool result).
    * After the reviewer types Y, the gate signs:
          HMAC-SHA256(secret, "APPROVED" | approved_by | sha256(canonical ticket fields))
    * The server recomputes the signature from the arguments it received. Any change to
      any field after approval (or no approval at all) gives a different signature.
    * Agents never hold the secret: it is not in any prompt, tool schema or result.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets
from typing import Any, Mapping, Optional

from .models import Ticket

SECRET_ENV = "LOCKER_APPROVAL_SECRET"

# The fields that are signed, and that write_issue takes as arguments. Order is fixed.
TICKET_FIELDS = (
    "issue_id",
    "file_path",
    "line_number",
    "category",
    "guideline_citation",
    "citation_quote",
    "ticket_description",
    "proposed_csharp_fix",
)


def new_secret() -> str:
    return secrets.token_hex(32)


def canonical_fields(fields: Mapping[str, Any]) -> dict[str, Any]:
    """The signed form of a ticket: exactly TICKET_FIELDS, enum values as plain strings."""
    out: dict[str, Any] = {}
    for name in TICKET_FIELDS:
        value = fields.get(name)
        if hasattr(value, "value"):  # Category enum
            value = value.value
        if name == "line_number" and value is not None:
            value = int(value)
        if name == "proposed_csharp_fix" and value == "":
            value = None
        out[name] = value
    return out


def content_hash(fields: Mapping[str, Any]) -> str:
    canon = json.dumps(canonical_fields(fields), sort_keys=True, ensure_ascii=False,
                       separators=(",", ":"))
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()


def sign(secret: str, fields: Mapping[str, Any], approved_by: str) -> str:
    msg = f"APPROVED|{approved_by}|{content_hash(fields)}".encode("utf-8")
    return hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()


def verify(secret: Optional[str], fields: Mapping[str, Any], approved_by: str, token: str) -> bool:
    if not secret or not token:
        return False
    return hmac.compare_digest(sign(secret, fields, approved_by), str(token))


def write_issue_arguments(ticket: Ticket, approved_by: str, secret: str) -> dict[str, Any]:
    """What the gate sends to write_issue after the reviewer types Y."""
    fields = canonical_fields(ticket.model_dump())
    return {**fields, "approved_by": approved_by, "approval_token": sign(secret, fields, approved_by)}


# --------------------------------------------------------------------------- rules
# Same idea for generated Semgrep rules: the rule gate signs the exact rule the reviewer
# approved, and the write server's deploy_rule refuses anything else. A different prefix
# ("APPROVED-RULE") means a ticket approval can never be replayed as a rule approval.

RULE_FIELDS = (
    "rule_id",
    "semgrep_rule_id",
    "category",
    "title",
    "rule_text",
    "compliant_example",
    "non_compliant_example",
    "semgrep_yaml",
)


def canonical_rule_fields(fields: Mapping[str, Any]) -> dict[str, str]:
    out = {name: str(fields.get(name) or "") for name in RULE_FIELDS}
    out["category"] = out["category"].upper()
    return out


def rule_content_hash(fields: Mapping[str, Any]) -> str:
    canon = json.dumps(canonical_rule_fields(fields), sort_keys=True, ensure_ascii=False,
                       separators=(",", ":"))
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()


def sign_rule(secret: str, fields: Mapping[str, Any], approved_by: str) -> str:
    msg = f"APPROVED-RULE|{approved_by}|{rule_content_hash(fields)}".encode("utf-8")
    return hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()


def verify_rule(secret: Optional[str], fields: Mapping[str, Any], approved_by: str, token: str) -> bool:
    if not secret or not token:
        return False
    return hmac.compare_digest(sign_rule(secret, fields, approved_by), str(token))


def deploy_rule_arguments(fields: Mapping[str, Any], approved_by: str, secret: str) -> dict[str, Any]:
    """What the rule gate sends to deploy_rule after the reviewer types A."""
    canon = canonical_rule_fields(fields)
    return {**canon, "approved_by": approved_by, "approval_token": sign_rule(secret, canon, approved_by)}
