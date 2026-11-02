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

## Evaluation Harness & Model Benchmarks

Docker Locker includes a rigorous evaluation harness (`docker_locker.eval_harness` / `docker-locker eval`) and a curated **27-alert Golden Set** (`data/golden_set.json`) covering:
- **13 True Positives** across `SECURITY`, `BUG_RISK`, and `STYLE` categories in real production code.
- **12 False Positives / Noise** (mock test secrets, test tear-down catch blocks, safe ISO-8601 string operations, public properties).
- **2 Unmapped Dependencies** (`DEP-001-VULNERABLE-NEWTONSOFT`, `DEP-002-VULNERABLE-LOG4NET`) with no matching guideline, verifying that Agent 2 fails closed to `IGNORE_FALSE_POSITIVE`.

### Running the Evaluation

The evaluation runs offline out-of-the-box via recorded replay caches (zero API keys required):

```bash
# Evaluate Docker Locker on the Golden Set:
docker-locker eval

# Run side-by-side comparison across baselines and open-weight models:
docker-locker eval --compare

# Run vector retrieval recall@k benchmark (Setting A vs Setting B):
docker-locker eval --retrieval-test

# Run full evaluation with comparison table and retrieval tests:
docker-locker eval --compare --retrieval-test
```

### Side-by-Side Model Comparison (Golden Set: 27 Alerts)

| Metric | Raw Semgrep (Flag-All) | Single Prompt (No Tools) | Docker Locker (Llama-3.1-8B) | Docker Locker (Claude Haiku) |
| :--- | :--- | :--- | :--- | :--- |
| **Total Alerts** | 27 | 27 | 27 | 27 |
| **Decision Accuracy** | 48.1% | 66.7% | 81.5% | **92.6%** |
| **Precision (DRAFT_TICKET)** | 48.1% | 59.1% | 75.0% | **92.3%** |
| **Recall (DRAFT_TICKET)** | 100.0% | 100.0% | 92.3% | **92.3%** |
| **F1-Score** | 65.0% | 74.3% | 82.8% | **92.3%** |
| **Category Accuracy** | 100.0% | 100.0% | 92.3% | **92.3%** |
| **Exact Rule ID Match** | 100.0% | 0.0% | 84.6% | **92.3%** |
| **Citation Quote Check** | 0.0% | 0.0% | 100.0% | **100.0%** |
| **Total Cost (USD)** | $0.0000 | $0.0062 | $0.0031 | $0.0232 |
| **Latency (s)** | 0.00s | 4.52s | 5.84s | 2.87s |

### Vector Retrieval Recall@k Benchmark (12 Canonical Queries)

| Setting | Recall@1 | Recall@3 | Recall@5 |
| :--- | :--- | :--- | :--- |
| **Setting A: Pure Semantic Search** | 91.7% | 100.0% | 100.0% |
| **Setting B: Category-Filtered Search** | 91.7% | 100.0% | 100.0% |

*Key Takeaway:* While pure semantic search achieves 100% recall@3, category metadata filtering eliminates cross-category semantic drift and guarantees that high-severity security findings are never misclassified under benign style rules.
