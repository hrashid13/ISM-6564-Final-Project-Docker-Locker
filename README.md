# Docker Locker

ISM 6564 final project. A neuro-symbolic developer governance and PR security triage system. Autonomously compiles natural language security policies into verifiable Semgrep AST rules, scans PR diffs, filters false-positive noise with untrusted-code isolation, grounds findings in company guidelines via Chroma vector search, and enforces human-in-the-loop cryptographic approval before tickets are filed.

**Detailed Architecture & Demo Guide:** See [SYSTEM_DIFFERENTIATION_AND_DEMO_GUIDE.md](file:///C:/Users/Zach/docker_locker_text_analytics/ISM-6564-Final-Project-Docker-Locker/SYSTEM_DIFFERENTIATION_AND_DEMO_GUIDE.md).  
**Concise System Design & Architecture:** See [system_design.md](file:///C:/Users/Zach/docker_locker_text_analytics/ISM-6564-Final-Project-Docker-Locker/system_design.md).  
**Complete End-to-End User Flow:** See [flow.md](file:///C:/Users/Zach/docker_locker_text_analytics/ISM-6564-Final-Project-Docker-Locker/flow.md).

## Quick Start (Demo Mode)

The system ships with full replay cache coverage. You can run the live demo immediately without an API key:

```bash
# Run the complete end-to-end demo (Policy Synthesis -> PR Scan -> Gate Approval -> Ticket Writing)
py -m docker_locker.pipeline demo

# Ingest an entire corporate policy document (multi-rule batch synthesis):
py -m docker_locker.pipeline rule-gen --file contoso-sample-C#-files/sample_company_policies.md

# Or synthesize an ad-hoc guideline directly from English:
py -m docker_locker.pipeline rule-gen --policy "Avoid blocking Task.Wait() or Task.Result in async methods; use await." --category BUG_RISK

# Or run PR scan on sample files with unified diff:
py -m docker_locker.pipeline scan contoso-sample-C#-files --diff contoso-sample-C#-files/diffs/pr_payment_update.diff
```

## Architecture & Components

| File | What it is |
|---|---|
| `src/docker_locker/rule_synthesizer.py` | **Rule Synthesizer Agent:** Compiles English policies to Semgrep AST rules with self-testing fixtures |
| `src/docker_locker/agent1_triage.py` | **Agent 1 (Triage):** Filters static analysis noise and test fixtures with `<untrusted_code>` isolation |
| `src/docker_locker/agent2_policy.py` | **Agent 2 (Policy Researcher):** Grounds findings in internal standards via Chroma vector search |
| `src/docker_locker/gate.py` | **Interactive Human Gate:** Terminal approval gate requiring human sign-off with HMAC secret |
| `src/docker_locker/models.py` | Pydantic contracts: `Finding`, `TriageRecord`, `Ticket`, `make_issue_id` |
| `src/docker_locker/llm_client.py` | Unified LLM interface: `replay` / `record` / `live` modes with hard spend caps |
| `src/docker_locker/toolguard.py` | Least-privilege allow-list: agents only see and call their permitted tool schemas |
| `src/docker_locker/read_server.py` | MCP read server: `get_pr_diff`, `run_semgrep_scan`, `query_policies` |
| `src/docker_locker/write_server.py` | MCP write server: `write_issue` (only accessible with valid Gate HMAC signature) |
| `src/docker_locker/audit.py` | Append-only JSONL audit trace recording all tool calls, decisions, and approvals |
| `.github/workflows/docker-locker.yml` | **GitHub Actions CI/CD:** Automatically scans PR diffs and publishes audit artifacts |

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
