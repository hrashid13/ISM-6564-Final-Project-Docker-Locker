"""A synchronous MCP client over stdio that satisfies toolguard.ToolBackend.

The agents and the gate are plain synchronous code; the official `mcp` client is async.
McpStdioBackend starts the server as its own process (Week 8: stdio transport, no port),
keeps one ClientSession open on a background event loop, and exposes the two calls an
agent needs -- list_tools() and call_tool() -- as ordinary methods. Wrap it in an
AllowListedToolClient so each agent only sees and calls its own tools:

    with McpStdioBackend.for_module("docker_locker.write_server", env=...) as write_backend:
        gate_tools = AllowListedToolClient("gate", write_backend, ["write_issue"], audit)

Nothing in here imports a tool function: the only way to a tool is a tools/call message.
"""
from __future__ import annotations

import asyncio
import concurrent.futures
import json
import os
import sys
import threading
from pathlib import Path
from typing import Any, Mapping, Optional, Sequence

_SRC_DIR = Path(__file__).resolve().parent.parent  # .../src


def _errlog():
    """Where the server's stderr goes. Passed explicitly because the mcp library binds its
    default to whatever sys.stderr was when it was first imported; if that was a replaced
    stream (a test, a GUI), every later server start would fail."""
    for stream in (sys.stderr, sys.__stderr__):
        try:
            if stream is not None:
                stream.fileno()
                return stream
        except Exception:
            continue
    return open(os.devnull, "w")


class McpToolError(Exception):
    """The server reported the tool call as an error (isError=true)."""


def _result_value(result: Any) -> Any:
    if getattr(result, "isError", False):
        text = "".join(getattr(c, "text", "") for c in result.content or [])
        raise McpToolError(text or "tool reported an error")
    structured = getattr(result, "structuredContent", None)
    if structured is not None:
        if isinstance(structured, dict) and set(structured) == {"result"}:
            return structured["result"]
        return structured
    text = "".join(getattr(c, "text", "") for c in result.content or [])
    try:
        return json.loads(text)
    except (json.JSONDecodeError, TypeError):
        return text


class McpStdioBackend:
    def __init__(
        self,
        command: str,
        args: Sequence[str] = (),
        *,
        env: Optional[Mapping[str, str]] = None,
        cwd: Optional[str | Path] = None,
        timeout_s: float = 60.0,
    ):
        self.command = command
        self.args = list(args)
        self.env = dict(env or {})
        self.cwd = str(cwd) if cwd else None
        self.timeout_s = timeout_s
        self._tools: list[dict[str, Any]] = []
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._queue: Optional[asyncio.Queue] = None
        self._thread: Optional[threading.Thread] = None
        self._ready = threading.Event()
        self._error: Optional[BaseException] = None

    @classmethod
    def for_module(cls, module: str, *, env: Optional[Mapping[str, str]] = None,
                   cwd: Optional[str | Path] = None, **kw: Any) -> "McpStdioBackend":
        """Start `python -m <module>` with this interpreter, with src/ on PYTHONPATH so it
        works from a clean clone whether or not the package is pip-installed."""
        merged = dict(env or {})
        pp = [str(_SRC_DIR)] + ([merged["PYTHONPATH"]] if merged.get("PYTHONPATH") else [])
        merged["PYTHONPATH"] = os.pathsep.join(pp)
        return cls(sys.executable, ["-m", module], env=merged, cwd=cwd, **kw)

    # ---- lifecycle -------------------------------------------------------------

    def start(self) -> "McpStdioBackend":
        if self._thread:
            return self
        self._thread = threading.Thread(target=self._thread_main, name=f"mcp:{self.args}", daemon=True)
        self._thread.start()
        if not self._ready.wait(self.timeout_s):
            raise TimeoutError(f"MCP server {self.command} {self.args} did not start in {self.timeout_s}s")
        if self._error:
            raise RuntimeError(f"MCP server failed to start: {self._error!r}") from self._error
        return self

    def close(self) -> None:
        if self._loop and self._queue and self._thread and self._thread.is_alive():
            self._loop.call_soon_threadsafe(self._queue.put_nowait, None)
            self._thread.join(self.timeout_s)

    def __enter__(self) -> "McpStdioBackend":
        return self.start()

    def __exit__(self, *exc: Any) -> None:
        self.close()

    def _thread_main(self) -> None:
        self._loop = asyncio.new_event_loop()
        asyncio.set_event_loop(self._loop)
        try:
            self._loop.run_until_complete(self._serve())
        finally:
            self._loop.close()

    async def _serve(self) -> None:
        # Imported here so modules that only define schemas do not need the SDK.
        from mcp import ClientSession
        from mcp.client.stdio import StdioServerParameters, get_default_environment, stdio_client

        self._queue = asyncio.Queue()
        try:
            params = StdioServerParameters(
                command=self.command, args=self.args,
                env={**get_default_environment(), **self.env}, cwd=self.cwd,
            )
            async with stdio_client(params, errlog=_errlog()) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    listed = await session.list_tools()
                    self._tools = [
                        {"name": t.name, "description": t.description or "",
                         "input_schema": t.inputSchema}
                        for t in listed.tools
                    ]
                    self._ready.set()
                    while True:
                        item = await self._queue.get()
                        if item is None:
                            break
                        name, arguments, fut = item
                        try:
                            res = await session.call_tool(name, arguments)
                            fut.set_result(res)
                        except BaseException as exc:  # hand every failure back to the caller
                            fut.set_exception(exc)
        except BaseException as exc:
            self._error = exc
            self._ready.set()

    # ---- ToolBackend -------------------------------------------------------------

    def list_tools(self) -> list[dict[str, Any]]:
        self.start()
        return [dict(t) for t in self._tools]

    def call_tool(self, name: str, arguments: dict[str, Any]) -> Any:
        self.start()
        if self._error:
            raise RuntimeError(f"MCP session is down: {self._error!r}")
        fut: concurrent.futures.Future = concurrent.futures.Future()
        assert self._loop and self._queue
        self._loop.call_soon_threadsafe(self._queue.put_nowait, (name, dict(arguments), fut))
        return _result_value(fut.result(self.timeout_s))


def read_server_env(*, workspace: str | Path, run_id: str, audit_log: str | Path,
                    chroma_dir: str | Path = "data/chroma",
                    policy_pack: str | Path = "rules/policy_pack.yml") -> dict[str, str]:
    """Environment for the read server process. No secret: this server only reads."""
    return {
        "LOCKER_WORKSPACE": str(workspace),
        "LOCKER_RUN_ID": run_id,
        "LOCKER_AUDIT_LOG": str(audit_log),
        "LOCKER_CHROMA_DIR": str(chroma_dir),
        "LOCKER_POLICY_PACK": str(policy_pack),
    }


def write_server_env(*, secret: str, run_id: str, audit_log: str | Path,
                     tickets_dir: str | Path = "simulated_tickets",
                     policy_pack: str | Path = "rules/policy_pack.yml",
                     semgrep_rules: str | Path = "rules/contoso-csharp-rules.yml",
                     chroma_dir: str | Path = "data/chroma",
                     disable_approval_check: bool = False) -> dict[str, str]:
    """Environment for the write server process. The secret travels only here."""
    from .approval import SECRET_ENV

    env = {
        SECRET_ENV: secret,
        "LOCKER_RUN_ID": run_id,
        "LOCKER_AUDIT_LOG": str(audit_log),
        "LOCKER_TICKETS_DIR": str(tickets_dir),
        "LOCKER_POLICY_PACK": str(policy_pack),
        "LOCKER_SEMGREP_RULES": str(semgrep_rules),
        "LOCKER_CHROMA_DIR": str(chroma_dir),
    }
    if disable_approval_check:
        env["LOCKER_DISABLE_APPROVAL_CHECK"] = "1"
    return env
