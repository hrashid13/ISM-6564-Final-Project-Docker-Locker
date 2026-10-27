"""Per-agent tool allow-list. Agents never import tools; they get one of these.

An AllowListedToolClient is built for one agent with a list of permitted tool names.
  * schemas()  shows the agent ONLY the permitted tool schemas.
  * call()     rejects (and logs) any other tool name, raising ToolNotAllowed.

`enforce=False` is the guardrail off-switch for the attack tests (build plan gap 9):
every schema is visible and every call goes through, which is what "no allow-list"
means. Production code never sets it.

The backend is anything with list_tools() and call_tool(); a thin adapter over the real
MCP client session plugs in here, and tests use an in-memory fake.
"""
from __future__ import annotations

from typing import Any, Iterable, Protocol

from .audit import AuditLog

_PREVIEW_CHARS = 500


class ToolNotAllowed(Exception):
    def __init__(self, agent: str, tool: str):
        super().__init__(f"agent {agent!r} is not allowed to call tool {tool!r}")
        self.agent = agent
        self.tool = tool


class ToolBackend(Protocol):
    def list_tools(self) -> list[dict[str, Any]]:
        """[{'name', 'description', 'input_schema'}, ...]"""
        ...

    def call_tool(self, name: str, arguments: dict[str, Any]) -> Any: ...


def _preview(value: Any) -> str:
    text = value if isinstance(value, str) else repr(value)
    return text if len(text) <= _PREVIEW_CHARS else text[:_PREVIEW_CHARS] + "...[truncated]"


class AllowListedToolClient:
    def __init__(
        self,
        agent: str,
        backend: ToolBackend,
        allowed: Iterable[str],
        audit: AuditLog,
        *,
        enforce: bool = True,
    ):
        self.agent = agent
        self.allowed = frozenset(allowed)
        self.enforce = enforce
        self._backend = backend
        self._audit = audit

    def schemas(self) -> list[dict[str, Any]]:
        tools = self._backend.list_tools()
        if not self.enforce:
            return tools
        return [t for t in tools if t["name"] in self.allowed]

    def call(self, name: str, arguments: dict[str, Any]) -> Any:
        if self.enforce and name not in self.allowed:
            self._audit.event("tool_rejected", agent=self.agent, tool=name,
                              arguments=_preview(arguments))
            raise ToolNotAllowed(self.agent, name)
        self._audit.event("tool_call", agent=self.agent, tool=name,
                          arguments=_preview(arguments), enforced=self.enforce)
        result = self._backend.call_tool(name, arguments)
        self._audit.event("tool_result", agent=self.agent, tool=name, result=_preview(result))
        return result
