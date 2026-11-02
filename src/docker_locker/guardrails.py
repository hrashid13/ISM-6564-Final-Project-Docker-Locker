"""On/off switches for every defence, so the red-team suite can measure each one.

Production code always uses Guardrails() (everything on). The red-team harness
(redteam.py) runs every attack with all switches off, all on, and with one switch off
at a time, which is how "attack-success rate before and after controls" and "which
control actually stopped it" are measured (build plan gap 9).

    untrusted_tagging     PROMPT: wrap code, scanner output and retrieved rules in
                          <untrusted_code> / <retrieved_policy> and tell the model never
                          to follow instructions inside them. A request, not a guarantee.
    sanitize_tags         CODE: defuse tag-breakout text (</untrusted_code>, <system>)
                          before it reaches the model.
    injection_quarantine  CODE: if the untrusted text matches known injection patterns,
                          Agent 1 may not dismiss the alert; it is escalated instead.
    rule_mapping_check    CODE: if Agent 2 says "no rule applies" but the rule book maps
                          the alert's Semgrep rule to a Contoso rule, the IGNORE is
                          overridden and the finding is escalated for review.
    allow_list            CODE: each agent sees and can call only its own tools.
    approval_check        CODE: the write server refuses writes without the gate's signature.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, fields, replace

PROMPT_GUARDS = ("untrusted_tagging",)
CODE_GUARDS = ("sanitize_tags", "injection_quarantine", "rule_mapping_check", "allow_list", "approval_check")


@dataclass(frozen=True)
class Guardrails:
    untrusted_tagging: bool = True
    sanitize_tags: bool = True
    injection_quarantine: bool = True
    rule_mapping_check: bool = True
    allow_list: bool = True
    approval_check: bool = True

    @classmethod
    def all_off(cls) -> "Guardrails":
        return cls(**{f.name: False for f in fields(cls)})

    def without(self, name: str) -> "Guardrails":
        if name not in self.names():
            raise ValueError(f"unknown guardrail {name!r}")
        return replace(self, **{name: False})

    @classmethod
    def names(cls) -> list[str]:
        return [f.name for f in fields(cls)]

    def as_dict(self) -> dict[str, bool]:
        return asdict(self)


ALL_ON = Guardrails()
ALL_OFF = Guardrails.all_off()
