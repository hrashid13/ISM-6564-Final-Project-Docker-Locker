# Docker Locker

ISM 6564 final project. Takes a C# file or saved PR diff plus Semgrep alerts, drops the noise, and turns each real finding into a guideline-cited ticket draft that a human approves (Y/N) before anything is written.

## Status

Foundation only. Built so far: shared models, `LLMClient` (record/replay, spend cap, configurable endpoint), per-agent tool allow-list, output-contract validation (retry once, then fail closed), JSONL audit log.

| File | What it is |
|---|---|
| `src/docker_locker/models.py` | `Finding` (Agent 1 to Agent 2 handoff), `TriageRecord`, `Ticket` (output contract), `make_issue_id` |
| `src/docker_locker/llm_client.py` | The only way to call a model. `replay` / `record` / `live` modes |
| `src/docker_locker/toolguard.py` | `AllowListedToolClient`: agents see only their schemas, other calls are rejected and logged |
| `src/docker_locker/validation.py` | Parse, citation-quote check, one retry, fail closed |
| `src/docker_locker/audit.py` | Append-only JSONL trace |

## Setup

```
pip install -e ".[dev]"
cp .env.example .env     # replay mode needs no key
pytest
```

## LLM modes

Set `LOCKER_LLM_MODE` in `.env`:

- `replay` (default): cached responses only, no API key, no cost. A miss raises `ReplayMiss`.
- `record`: use the cache, call the API on a miss and save it. Commit `cache/llm/`.
- `live`: always call the API, ignore the cache.

Any change to a prompt, tool schema, model ID or setting changes the cache key. Re-record right before the demo and before submission.
