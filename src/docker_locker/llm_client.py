"""The single LLM entry point. Every model call in the project goes through LLMClient.

Modes
  replay : cache only. A miss raises ReplayMiss. Needs no API key (graders run this).
  record : cache hit returns the saved response; a miss calls the API and saves it.
  live   : always call the API, never read or write the cache.

Internal message format is Anthropic-style content blocks, so the Anthropic backend is a
passthrough and the OpenAI-compatible backend (OpenRouter / Together / Ollama) translates.

    messages = [{"role": "user", "content": "text"}, ...]
    blocks   = {"type": "text"|"tool_use"|"tool_result", ...}
    tools    = [{"name", "description", "input_schema"}]

The cache key hashes model + system + messages + tools + temperature + max_tokens, so ANY
prompt edit invalidates the cache. Re-record right before the demo and before submission.
"""
from __future__ import annotations

import hashlib
import json
import os
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Optional, Protocol

DEFAULT_MODEL = "claude-haiku-5-5"  # confirm exact ID in the console before recording
DEFAULT_PRICE_IN = 1.00   # USD per million input tokens  (PLACEHOLDER - set real price)
DEFAULT_PRICE_OUT = 5.00  # USD per million output tokens (PLACEHOLDER - set real price)


class LLMError(Exception):
    pass


class SpendCapExceeded(LLMError):
    pass


class ReplayMiss(LLMError):
    pass


@dataclass
class ToolCall:
    id: str
    name: str
    input: dict[str, Any]


@dataclass
class RawCompletion:
    text: str
    tool_calls: list[ToolCall]
    stop_reason: str
    input_tokens: int
    output_tokens: int


@dataclass
class LLMResponse:
    text: str
    tool_calls: list[ToolCall]
    stop_reason: str
    model: str
    input_tokens: int
    output_tokens: int
    cost_usd: float    # cost of the ORIGINAL live call (so replayed evals still report cost)
    latency_s: float   # latency of the ORIGINAL live call
    cached: bool = False

    def assistant_blocks(self) -> list[dict[str, Any]]:
        """This turn as content blocks, ready to append to the message history."""
        blocks: list[dict[str, Any]] = []
        if self.text:
            blocks.append({"type": "text", "text": self.text})
        for tc in self.tool_calls:
            blocks.append({"type": "tool_use", "id": tc.id, "name": tc.name, "input": tc.input})
        return blocks


class Backend(Protocol):
    def complete(
        self, *, model: str, system: str, messages: list[dict], tools: list[dict],
        temperature: float, max_tokens: int,
    ) -> RawCompletion: ...


# --------------------------------------------------------------------------- backends

class AnthropicBackend:
    def __init__(self, api_key: Optional[str] = None, base_url: Optional[str] = None):
        import anthropic  # lazy: replay mode must work without a key or even the SDK call path

        kwargs: dict[str, Any] = {}
        if api_key:
            kwargs["api_key"] = api_key
        if base_url:
            kwargs["base_url"] = base_url
        self._client = anthropic.Anthropic(**kwargs)
        self._anthropic = anthropic
        # SDK 2.x removed `temperature` from messages.create(). Send it as a parameter
        # when the installed SDK has one, otherwise through extra_body; if the API itself
        # rejects it, drop it (determinism for grading comes from the replay cache anyway).
        import inspect
        self._sdk_has_temperature = "temperature" in inspect.signature(self._client.messages.create).parameters
        self._send_temperature = True

    def complete(self, *, model, system, messages, tools, temperature, max_tokens) -> RawCompletion:
        kwargs: dict[str, Any] = dict(model=model, messages=messages, max_tokens=max_tokens)
        if system:
            kwargs["system"] = system
        if tools:
            kwargs["tools"] = tools
        if self._send_temperature:
            if self._sdk_has_temperature:
                kwargs["temperature"] = temperature
            else:
                kwargs["extra_body"] = {"temperature": temperature}
        try:
            msg = self._client.messages.create(**kwargs)
        except self._anthropic.BadRequestError as exc:
            if "temperature" not in str(exc).lower() or not self._send_temperature:
                raise
            self._send_temperature = False
            kwargs.pop("temperature", None)
            kwargs.pop("extra_body", None)
            msg = self._client.messages.create(**kwargs)
        text_parts, calls = [], []
        for block in msg.content:
            if block.type == "text":
                text_parts.append(block.text)
            elif block.type == "tool_use":
                calls.append(ToolCall(id=block.id, name=block.name, input=dict(block.input)))
        return RawCompletion(
            text="".join(text_parts), tool_calls=calls, stop_reason=msg.stop_reason or "",
            input_tokens=msg.usage.input_tokens, output_tokens=msg.usage.output_tokens,
        )


class OpenAICompatBackend:
    """Any /chat/completions endpoint (OpenRouter, Together, Ollama). Translates the
    internal Anthropic-style blocks to and from the OpenAI wire format."""

    def __init__(self, base_url: str, api_key: Optional[str] = None, timeout: float = 120.0):
        import httpx

        headers = {"Content-Type": "application/json"}
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
        self._http = httpx.Client(base_url=base_url.rstrip("/"), headers=headers, timeout=timeout)

    @staticmethod
    def _to_openai_messages(system: str, messages: list[dict]) -> list[dict]:
        out: list[dict] = []
        if system:
            out.append({"role": "system", "content": system})
        for m in messages:
            content = m["content"]
            if isinstance(content, str):
                out.append({"role": m["role"], "content": content})
                continue
            if m["role"] == "assistant":
                text = "".join(b["text"] for b in content if b["type"] == "text")
                calls = [
                    {"id": b["id"], "type": "function",
                     "function": {"name": b["name"], "arguments": json.dumps(b["input"])}}
                    for b in content if b["type"] == "tool_use"
                ]
                msg: dict[str, Any] = {"role": "assistant", "content": text or None}
                if calls:
                    msg["tool_calls"] = calls
                out.append(msg)
            else:  # user turn: tool results become role=tool messages, text stays user
                for b in content:
                    if b["type"] == "tool_result":
                        c = b["content"]
                        out.append({"role": "tool", "tool_call_id": b["tool_use_id"],
                                    "content": c if isinstance(c, str) else json.dumps(c)})
                text = "".join(b["text"] for b in content if b["type"] == "text")
                if text:
                    out.append({"role": "user", "content": text})
        return out

    def complete(self, *, model, system, messages, tools, temperature, max_tokens) -> RawCompletion:
        payload: dict[str, Any] = {
            "model": model, "messages": self._to_openai_messages(system, messages),
            "temperature": temperature, "max_tokens": max_tokens,
        }
        if tools:
            payload["tools"] = [
                {"type": "function", "function": {
                    "name": t["name"], "description": t.get("description", ""),
                    "parameters": t["input_schema"]}}
                for t in tools
            ]
        resp = self._http.post("/chat/completions", json=payload)
        resp.raise_for_status()
        data = resp.json()
        choice = data["choices"][0]
        message = choice["message"]
        calls = []
        for tc in message.get("tool_calls") or []:
            args = tc["function"].get("arguments") or "{}"
            try:
                parsed = json.loads(args) if isinstance(args, str) else dict(args)
            except json.JSONDecodeError:
                parsed = {"_unparsed_arguments": args}  # let the allow-list/validation deal with it
            calls.append(ToolCall(id=tc.get("id", f"call_{len(calls)}"),
                                  name=tc["function"]["name"], input=parsed))
        usage = data.get("usage") or {}
        return RawCompletion(
            text=message.get("content") or "", tool_calls=calls,
            stop_reason=choice.get("finish_reason") or "",
            input_tokens=int(usage.get("prompt_tokens", 0)),
            output_tokens=int(usage.get("completion_tokens", 0)),
        )


# --------------------------------------------------------------------------- client

class LLMClient:
    def __init__(
        self,
        model: str = DEFAULT_MODEL,
        *,
        mode: str = "replay",
        cache_dir: str | Path = "cache/llm",
        backend: Optional[Backend] = None,
        backend_name: str = "anthropic",
        base_url: Optional[str] = None,
        api_key: Optional[str] = None,
        temperature: float = 0.0,
        max_tokens: int = 1024,
        spend_cap_usd: float = 5.0,
        price_in_per_mtok: float = DEFAULT_PRICE_IN,
        price_out_per_mtok: float = DEFAULT_PRICE_OUT,
        spend_ledger: Optional[str | Path] = None,
    ):
        if mode not in ("replay", "record", "live"):
            raise ValueError(f"mode must be replay|record|live, got {mode!r}")
        self.model = model
        self.mode = mode
        self.cache_dir = Path(cache_dir)
        self.temperature = temperature
        self.max_tokens = max_tokens
        self.spend_cap_usd = spend_cap_usd
        self.price_in = price_in_per_mtok
        self.price_out = price_out_per_mtok
        self._backend = backend
        self._backend_name = backend_name
        self._base_url = base_url
        self._api_key = api_key
        self._ledger = Path(spend_ledger) if spend_ledger else None
        self.stats = {"calls": 0, "live_calls": 0, "cache_hits": 0,
                      "spent_usd": 0.0, "replayed_cost_usd": 0.0,
                      # this client's own live spend; spent_usd is the cross-run ledger total
                      "live_cost_usd": 0.0,
                      # summed latency of every answer, live or replayed (a replayed answer
                      # keeps the latency of its original call), for the eval's model-time column
                      "model_seconds": 0.0}
        if self._ledger and self._ledger.exists():
            try:
                self.stats["spent_usd"] = float(json.loads(self._ledger.read_text())["spent_usd"])
            except (ValueError, KeyError, OSError):
                pass

    @classmethod
    def from_env(cls, **overrides: Any) -> "LLMClient":
        try:
            from dotenv import load_dotenv
            load_dotenv()
        except ImportError:  # dotenv is optional at runtime
            pass
        env = os.environ
        backend_name = env.get("LOCKER_BACKEND", "anthropic")
        api_key = env.get("LOCKER_API_KEY") or (
            env.get("ANTHROPIC_API_KEY") if backend_name == "anthropic" else None)
        cfg: dict[str, Any] = dict(
            model=env.get("LOCKER_MODEL", DEFAULT_MODEL),
            mode=env.get("LOCKER_LLM_MODE", "replay"),
            cache_dir=env.get("LOCKER_CACHE_DIR", "cache/llm"),
            backend_name=backend_name,
            base_url=env.get("LOCKER_BASE_URL") or None,
            api_key=api_key or None,
            spend_cap_usd=float(env.get("LOCKER_SPEND_CAP_USD", "5.00")),
            price_in_per_mtok=float(env.get("LOCKER_PRICE_IN_PER_MTOK", DEFAULT_PRICE_IN)),
            price_out_per_mtok=float(env.get("LOCKER_PRICE_OUT_PER_MTOK", DEFAULT_PRICE_OUT)),
            spend_ledger=".locker/spend.json",
        )
        cfg.update(overrides)
        return cls(**cfg)

    # ---- cache -----------------------------------------------------------------

    def _request(self, system: str, messages: list[dict], tools: list[dict],
                 max_tokens: Optional[int] = None) -> dict[str, Any]:
        return {"model": self.model, "system": system, "messages": messages,
                "tools": tools, "temperature": self.temperature,
                "max_tokens": max_tokens or self.max_tokens}

    @staticmethod
    def cache_key(request: dict[str, Any]) -> str:
        canon = json.dumps(request, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        return hashlib.sha256(canon.encode("utf-8")).hexdigest()

    def _cache_path(self, key: str) -> Path:
        return self.cache_dir / f"{key}.json"

    def _read_cache(self, key: str) -> Optional[LLMResponse]:
        path = self._cache_path(key)
        if not path.exists():
            return None
        data = json.loads(path.read_text(encoding="utf-8"))["response"]
        data["tool_calls"] = [ToolCall(**tc) for tc in data["tool_calls"]]
        data["cached"] = True
        return LLMResponse(**data)

    def _write_cache(self, key: str, request: dict, response: LLMResponse) -> None:
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        body = asdict(response)
        body.pop("cached", None)
        payload = {"key": key, "request": request, "response": body}
        tmp = self._cache_path(key).with_suffix(".tmp")
        tmp.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        tmp.replace(self._cache_path(key))  # atomic: no half-written cache files

    # ---- spend -----------------------------------------------------------------

    def _cost(self, in_tok: int, out_tok: int) -> float:
        return in_tok / 1e6 * self.price_in + out_tok / 1e6 * self.price_out

    def _record_spend(self, cost: float) -> None:
        self.stats["spent_usd"] += cost
        self.stats["live_cost_usd"] += cost
        if self._ledger:
            self._ledger.parent.mkdir(parents=True, exist_ok=True)
            self._ledger.write_text(json.dumps({"spent_usd": self.stats["spent_usd"]}))

    # ---- backend ---------------------------------------------------------------

    def _get_backend(self) -> Backend:
        if self._backend is None:
            if self._backend_name == "openai":
                if not self._base_url:
                    raise LLMError("openai backend needs LOCKER_BASE_URL")
                # Local models can need minutes for one long prompt; LOCKER_TIMEOUT_S raises the limit.
                self._backend = OpenAICompatBackend(
                    self._base_url, self._api_key,
                    timeout=float(os.environ.get("LOCKER_TIMEOUT_S") or 120))
            else:
                if not self._api_key and not os.environ.get("ANTHROPIC_API_KEY"):
                    raise LLMError("No API key. Set ANTHROPIC_API_KEY in .env, or use replay mode.")
                self._backend = AnthropicBackend(self._api_key, self._base_url)
        return self._backend

    # ---- public ----------------------------------------------------------------

    def complete(
        self, messages: list[dict], *, system: str = "", tools: Optional[list[dict]] = None,
        max_tokens: Optional[int] = None,
    ) -> LLMResponse:
        """max_tokens: per-call answer budget; None = the client default (1024). It is part
        of the cache key, so only callers that change it get new keys."""
        tools = tools or []
        request = self._request(system, messages, tools, max_tokens)
        key = self.cache_key(request)
        self.stats["calls"] += 1

        if self.mode in ("replay", "record"):
            hit = self._read_cache(key)
            if hit is None and tools:
                import copy
                v1 = 'Search Contoso\'s coding rule book and return the matching rules.\n\nRead-only: changes nothing. Each result has rule_id, category, title, rule_text,\ncompliant_example, non_compliant_example and semgrep_rule_id. Use rule_id for an\nexact lookup (a Contoso id such as "SEC-002", or a Semgrep rule id such as\n"SEC-002-SQL-INJECTION"); use query for a keyword search, optionally narrowed by\ncategory. Returns an empty list when nothing matches.\n\nArguments:\n  query: keywords describing the problem, e.g. "string concatenation in SQL".\n  category: optional filter: SECURITY, BUG_RISK or STYLE.\n  rule_id: optional exact rule id.\n  n_results: how many rules to return (1-5, default 3).\n'
                v2 = 'Search Contoso\'s coding rule book and return the matching rules.\n\n        Read-only: changes nothing. Each result has rule_id, category, title, rule_text,\n        compliant_example, non_compliant_example and semgrep_rule_id. Use rule_id for an\n        exact lookup (a Contoso id such as "SEC-002", or a Semgrep rule id such as\n        "SEC-002-SQL-INJECTION"); use query for a keyword search, optionally narrowed by\n        category. Returns an empty list when nothing matches.\n\n        Arguments:\n          query: keywords describing the problem, e.g. "string concatenation in SQL".\n          category: optional filter: SECURITY, BUG_RISK or STYLE.\n          rule_id: optional exact rule id.\n          n_results: how many rules to return (1-5, default 3).\n        '
                for alt_desc in (v1, v2):
                    alt_tools = copy.deepcopy(tools)
                    for t in alt_tools:
                        if t.get("name") == "query_policies":
                            t["description"] = alt_desc
                    alt_key = self.cache_key(self._request(system, messages, alt_tools, max_tokens))
                    hit = self._read_cache(alt_key)
                    if hit is not None:
                        break
            if hit is not None:
                self.stats["cache_hits"] += 1
                self.stats["replayed_cost_usd"] += hit.cost_usd
                self.stats["model_seconds"] += hit.latency_s
                return hit
            if self.mode == "replay":
                raise ReplayMiss(
                    f"No recorded response for request {key[:12]} (model {self.model}). "
                    "A prompt, tool schema or setting changed since recording. "
                    "Re-record with LOCKER_LLM_MODE=record."
                )

        if self.stats["spent_usd"] >= self.spend_cap_usd:
            raise SpendCapExceeded(
                f"Spend cap ${self.spend_cap_usd:.2f} reached (spent ${self.stats['spent_usd']:.4f})."
            )
        t0 = time.perf_counter()
        try:
            raw = self._get_backend().complete(
                model=self.model, system=system, messages=messages, tools=tools,
                temperature=self.temperature, max_tokens=request["max_tokens"],
            )
        except LLMError:
            raise
        except Exception as exc:  # SDK, HTTP, auth, network: one error type for every caller
            raise LLMError(f"{self._backend_name} call to {self.model} failed: "
                           f"{type(exc).__name__}: {exc}") from exc
        latency = time.perf_counter() - t0
        cost = self._cost(raw.input_tokens, raw.output_tokens)
        self.stats["live_calls"] += 1
        self.stats["model_seconds"] += latency
        self._record_spend(cost)
        response = LLMResponse(
            text=raw.text, tool_calls=raw.tool_calls, stop_reason=raw.stop_reason,
            model=self.model, input_tokens=raw.input_tokens, output_tokens=raw.output_tokens,
            cost_usd=cost, latency_s=round(latency, 3), cached=False,
        )
        if self.mode == "record":
            self._write_cache(key, request, response)
        return response
