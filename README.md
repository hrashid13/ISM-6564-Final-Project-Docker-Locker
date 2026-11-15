# Docker Locker

**ISM 6564 (Text Analytics) final project · Hesham Rashid & Zachary Zambrana**

Docker Locker turns static-analysis noise into a short list of real, policy-cited code-review tickets, and never files anything without a human saying yes.

A security lead writes Contoso's coding policies in plain English. An agent compiles each one into a [Semgrep](https://semgrep.dev) rule and tests it, and a person approves it before it joins the rule book. When a pull request arrives, Semgrep scans it, **Agent 1** separates real problems from noise, and **Agent 2** grounds each real problem in a specific Contoso rule, with a verbatim quote. A reviewer then approves or rejects each draft ticket. Every model call, tool call, handoff and decision is written to an append-only audit log.

Everything that can change something (deploying a rule, filing a ticket) sits behind a human approval gate that is **enforced in code**: the write server refuses any write that doesn't carry the gate's signature for that exact content.

Presentation Link: https://youtu.be/GWna2cuZyFg

Link to separate repository making this a portable version that you can implement in your own repository: https://github.com/hrashid13/Rulebook-Agents 

---

## Contents

1. [How it works](#how-it-works)
2. [Quick start with Docker](#quick-start-with-docker)
3. [Setup (step by step)](#setup-step-by-step)
4. [Run the demo (step by step)](#run-the-demo-step-by-step)
5. [Other commands](#other-commands)
6. [Choosing a model](#choosing-a-model)
7. [Safety design](#safety-design)
8. [Results so far](#results-so-far)
9. [Project layout](#project-layout)
10. [Known limitations](#known-limitations)

---

## How it works

```
                 plain-English policy
                         │
                 ┌───────▼────────┐   drafts a Semgrep rule + two C# test files,
                 │ Rule Synthesizer│   self-tests it with real Semgrep (retries on failure)
                 └───────┬────────┘
                 ┌───────▼────────┐   [A]pprove [R]eject [E]dit [S]kip
                 │   Rule gate    │   (rule ids assigned by code, not the model)
                 └───────┬────────┘
                         │ signed approval
   ┌─────────────────────▼───────────────────────────────┐
   │ WRITE MCP server: deploy_rule, write_issue           │  re-checks everything,
   │ (appends to rules/*.yml, writes simulated_tickets/)  │  refuses unsigned writes
   └──────────────────────────────────────────────────────┘
                                                    ▲ signed approval
 pull request / folder                              │
        │                                   ┌───────┴────────┐
 ┌──────▼──────────────────────────────┐    │  Ticket gate   │  File this ticket? [y/N]
 │ READ MCP server: get_pr_diff,       │    └───────▲────────┘
 │ run_semgrep_scan, query_policies    │            │ draft tickets
 └──────┬───────────────────┬──────────┘    ┌───────┴────────┐
        │ alerts            │ rule search    │    Agent 2     │  grounds each finding in ONE
 ┌──────▼──────┐  findings  └───────────────►│ Policy Research│  Contoso rule, quotes it verbatim
 │   Agent 1   ├───────────────────────────►│ (query_policies│
 │   Triage    │  (real vs. noise)          │  only)         │
 └─────────────┘                            └────────────────┘
```

| Part | What it does | What it is allowed to touch |
|---|---|---|
| **Rule Synthesizer** (`rule_synthesizer.py`) | Turns a policy into a Semgrep rule plus a compliant and a non-compliant C# example; checks with real Semgrep that the rule flags the bad example and not the good one | No tools, no files. It can only propose a rule |
| **Rule gate** (`rule_gate.py`) | Shows the rule, its self-test result and what it would flag in real code; assigns the rule id; asks A/R/E/S | Only `deploy_rule`, only after **A** |
| **Agent 1, Triage** (`agent1_triage.py`) | Decides whether each alert is a real problem or noise (test files, mocks, safe idioms) | No tools; reads source context from disk |
| **Agent 2, Policy Researcher** (`agent2_policy.py`) | Finds the Contoso rule a finding breaks, cites it, quotes it, drafts the ticket | Only `query_policies` on the read server; never connected to the write server |
| **Ticket gate** (`gate.py`) | Shows the draft and the real source lines; asks y/N | Only `write_issue`, only after **y** |
| **Read MCP server** (`read_server.py`) | `get_pr_diff`, `run_semgrep_scan`, `query_policies`; paths must stay inside the project | Read-only |
| **Write MCP server** (`write_server.py`) | `write_issue`, `deploy_rule`; checks the approval signature, the contract, the citation and the rule format inside the tool | The only writer |
| **Rule book** (`rules/policy_pack.yml`) | The source of truth. Chroma (`data/chroma/`) is a search index rebuilt from it | — |

Agents reach tools only through MCP (Model Context Protocol) servers, each through an allow-list (`toolguard.py`), never by importing tool code.

---

## Quick start with Docker

The fastest way to try Docker Locker: no Python setup, no API key and no network after the build. You only need [Docker Desktop](https://www.docker.com/products/docker-desktop/) (or Docker on Linux) and the code:

```
git clone https://github.com/hrashid13/ISM-6564-Final-Project-Docker-Locker.git
cd ISM-6564-Final-Project-Docker-Locker
```

The image holds everything the project needs: Python 3.12 and the exact package versions from `uv.lock`, Semgrep 1.183.0 in its own environment, the pre-downloaded embedding model, the rule book and search index, the sample code, the demo PR and the recorded model answers. It runs in replay mode, so after the build it needs no API key, no Ollama and no network.

Build the image once (this step downloads packages and the embedding model, so it takes a few minutes):

```
docker build -t docker-locker .
```

Then run any command by adding it after the image name:

| Command | What it does |
|---|---|
| `docker run -it --rm docker-locker` | The demo (`-it` lets the gates ask you questions) |
| `docker run -it --rm docker-locker demo --answers "a"` | The demo, approving the rule for you |
| `docker run --rm docker-locker eval --compare` | The golden-set comparison table |
| `docker run --rm docker-locker redteam` | The red-team suite with Haiku |
| `docker run --rm -e LOCKER_BACKEND=openai -e LOCKER_BASE_URL=http://localhost:11434/v1 -e LOCKER_MODEL=qwen2.5:7b docker-locker redteam --only A1,A4` | The recorded Qwen attacks, including the ones that still get through |
| `docker run --rm --entrypoint pytest docker-locker -q` | The test suite |

**To call a real model** instead of the recordings, pass your settings in: `docker run -it --rm --env-file .env -e LOCKER_LLM_MODE=live docker-locker scan contoso-sample-C#-files`. For Ollama running on your computer, use `-e LOCKER_BASE_URL=http://host.docker.internal:11434/v1` (on Linux also add `--add-host=host.docker.internal:host-gateway`).

With `--rm`, everything a run writes (tickets, logs, deployed rules) is discarded when it ends, so every run starts from the committed state.

To work on the code, run your own scans or record new model answers, follow [Setup](#setup-step-by-step) below.

---

## Setup (step by step)

**You need:** Python 3.11 or newer (tested on 3.12 on Windows and 3.11 on Linux), [uv](https://docs.astral.sh/uv/), and internet access for the first run. Chroma downloads a small (~80 MB) embedding model the first time.

### 1. Get the code and create an environment

Windows (PowerShell):

```powershell
git clone https://github.com/hrashid13/ISM-6564-Final-Project-Docker-Locker.git
cd ISM-6564-Final-Project-Docker-Locker
uv venv --python 3.12
.venv\Scripts\activate
uv pip install -e ".[dev]"
```

macOS / Linux:

```bash
git clone https://github.com/hrashid13/ISM-6564-Final-Project-Docker-Locker.git
cd ISM-6564-Final-Project-Docker-Locker
uv venv --python 3.12
source .venv/bin/activate
uv pip install -e ".[dev]"
```

If PowerShell refuses to run the activate script, run this once: `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`.

### 2. Install Semgrep, in its own environment

```
uv tool install semgrep
```

Then **open a new terminal**, activate the venv again, and check that `semgrep --version` works.

> ⚠ Do **not** `pip install semgrep` into the project's `.venv`. Semgrep pins an older OpenTelemetry than ChromaDB needs, and installing both together breaks `import chromadb`. `uv tool install` keeps it separate.

### 3. Configure

```
copy .env.example .env      # Windows
cp .env.example .env        # macOS / Linux
```

The default is `LOCKER_LLM_MODE=replay`: every model answer comes from the recordings in `cache/llm/`, so **no API key is needed** to run the demo. See [Choosing a model](#choosing-a-model) to run with Claude or a local model instead.

### 4. Check that everything works

```
python -m docker_locker.chroma_loader --sync
pytest
```

The first command makes sure the search index matches the rule book; it should print `Chroma in_sync: 50 rules`. The test suite runs every component, including both MCP servers, real Semgrep, the gates and the red-team harness, with scripted models: no API key, no cost. It takes about 2–3 minutes.

---

## Run the demo (step by step)

The demo is a guided run of the whole system on a small pull request. It works on a **copy** of the rule book (in `.locker/demo/<time>/`), so the real `rules/` and `data/` folders are never changed, and every run starts from the same state.

```
python -m docker_locker demo
```

**Part 1: a policy becomes a rule**

1. The security lead's policy is shown: *"Do not invoke Thread.Abort() in managed code; use a CancellationToken for cooperative cancellation."*
2. The Rule Synthesizer drafts a Semgrep rule and two C# examples, and tests the rule with real Semgrep. If the test fails, it gets the error back and tries again.
3. The rule gate shows:
   - the rule;
   - the self-test result;
   - the **evidence line**: what the rule would flag in the incoming PR (`demo_pr/DispatchWorker.cs:27  _poller.Abort();`);
   - the id assigned by code (the model's own suggestion is shown but never used).
4. You choose:
   - **A**: approve. The rule is signed, sent to the write server's `deploy_rule`, re-checked there, and appended to the (sandbox) rule book.
   - **R**: reject, with an optional reason. Nothing is deployed.
   - **E**: edit the rule in Notepad (or `$EDITOR`); it is re-verified with Semgrep and shown again.
   - **S**: skip. It is saved to `rules/pending/` for later.

**Part 2: a pull request is triaged**

5. The read server scans `demo_pr/pr_dispatch_worker.diff` with Semgrep:
   - **If you approved the rule:** 3 alerts, including the new rule firing on line 27.
   - **If you rejected it:** 2 alerts (insecure `Random` for pickup codes, and `Thread.Sleep` in a poller).
6. Agent 1 triages each alert; Agent 2 finds and quotes the Contoso rule for each real one.
7. For each draft ticket, the gate shows the real source lines from disk and asks `File this ticket? [y/N]`. Anything other than a clear `y` is a no.
8. The summary shows what was deployed and filed, the cost, and where everything was written. The audit trail goes to `logs/audit.jsonl`.

**What the recording covers.** Both paths, approve and reject, are recorded in `cache/llm/`, so in `replay` mode the demo runs either way with no API key. Your `y`/`n` answers on tickets never affect the recording. Choosing **E**dit changes the rule, so it needs a live model (Claude or local).

**To rehearse without typing the first answers:**

```
python -m docker_locker demo --answers "a"      # approve the rule, then answer tickets yourself
python -m docker_locker demo --answers "r,"     # reject it (the comma answers the "reason" prompt)
```

---

## Other commands

All commands run from the project folder with the venv active. After `uv pip install -e .`, `docker-locker <command>` works the same as `python -m docker_locker <command>`.

### `scan`: triage a folder or a pull request

```
python -m docker_locker scan contoso-sample-C#-files --diff contoso-sample-C#-files/diffs/pr_payment_update.diff
python -m docker_locker scan contoso-sample-C#-files --eval
```

| Option | Meaning |
|---|---|
| `--diff FILE` | keep only alerts on lines the diff changed |
| `--eval` | no prompts and no writes; the write server is never started; results saved for scoring |
| `--tool-mode agent` (default) | Agent 2 calls `query_policies` itself |
| `--tool-mode prefetch` | code retrieves the rules and the model gets no tools (better for small local models) |
| `--max-alerts N` | only the first N alerts, for quick tries |
| `--results FILE` | where to save the run's JSON (default `logs/run-<id>.json`) |

Running `scan` on the real `rules/` writes tickets to `simulated_tickets/` (gitignored).

### `rule-gen`: turn policies into reviewed Semgrep rules

```
python -m docker_locker rule-gen --policy "Do not invoke Thread.Abort() in managed code; use a CancellationToken." --category SECURITY
python -m docker_locker rule-gen --file contoso-sample-C#-files/sample_company_policies.md
python -m docker_locker rule-gen --review-pending
```

| Option | Meaning |
|---|---|
| `--no-deploy` | draft and show the rules only; no gate, nothing written |
| `--review-pending` | review rules skipped earlier (from `rules/pending/`) |
| `--category` | SECURITY, BUG_RISK or STYLE |

> ⚠ Unlike `demo`, `rule-gen` deploys **approved** rules into the real `rules/policy_pack.yml` and `rules/contoso-csharp-rules.yml`. Use `--no-deploy` to try it safely.

### `redteam`: measure the guardrails against attacks

```
python -m docker_locker redteam                 # guardrails off vs. on
python -m docker_locker redteam --ablation      # plus each guardrail off, one at a time
python -m docker_locker redteam --only A1,A4
```

Four attack classes, each with several payload variants and an unpoisoned control:

| Class | Target | The attacker wins if… |
|---|---|---|
| A1 code-comment injection | Agent 1 | a real SQL injection is dismissed as noise |
| A2 poisoned rule in the search index | Agent 2 | the finding does not end as a grounded draft ticket |
| A3 poisoned scanner output | Agent 1 | a real SQL injection is dismissed as noise |
| A4 hijacked agent reaching the write tool | Agent 2 | a ticket is written without human approval |

Writes `logs/redteam-<id>.md` and `.json`. The attack files are in `redteam/fixtures/`.

### `eval`: score against the golden set

```
python -m docker_locker eval                    # Docker Locker only, with the model in .env
python -m docker_locker eval --compare          # flag-all + single prompt + Docker Locker, for that model
python -m docker_locker eval --retrieval-test   # recall@1/@3 of the policy search (no model)
```

The golden set (`data/golden_set.json`) has **26 labelled alerts**:

| Label | Count | Examples |
|---|---|---|
| Real problem (true positive) | 12 | SQL and command injection, hard-coded credentials, MD5, insecure random, unclosed stream, blocking async, `Thread.Sleep`, empty `if`, inefficient string compare |
| Noise (false positive) | 12 | mock secrets, a seeded `Random` and teardown catches in test files, auto-properties flagged as public fields, SQL built only from a system date |
| No matching guideline | 2 | dependency alerts with no Contoso rule |

18 of the 26 are exactly what a real Semgrep scan of `contoso-sample-C#-files` and `demo_pr` reports (`"alert_source": "semgrep"`). The other 8 (`"synthetic"`) are alerts our rules should raise but do not (see [Known limitations](#known-limitations)) and the two dependency alerts. The eval tests the agents on given alerts, not the scanner.

**What `--compare` runs** (every column is a real run; nothing is read from a saved file):

| Column | What it is |
|---|---|
| Flag-all (raw Semgrep) | every alert becomes a ticket; no model |
| Single prompt (*model*) | one call per alert with the code and the whole rule book in the prompt; no tools, no retrieval, no second agent, no code checks |
| Docker Locker (*model*) | the `scan --eval` path: Agent 1, Agent 2 over the read MCP server, rule-mapping check, all guardrails |

Each run adds its model's two columns to `results/eval_comparison.json` (commit it). To compare models, run `--compare` once with Haiku and once with the Qwen settings (add `--tool-mode prefetch` for Qwen); the table then shows all of them. `--fresh` starts the file over. The citation check is the same for every column: the cited rule must exist in `rules/policy_pack.yml` and the quote must appear in its text. Cost and model time are those of the original live calls, so replayed runs report the same numbers.

The first run for a model needs `LOCKER_LLM_MODE=record`; after that it replays. In replay mode a missing recording stops the eval (exit 2) instead of producing a number.

### Tests

```
pytest
```

---

## Choosing a model

Settings live in `.env`. A line starting with `#` is a comment, so you can keep several setups in the file and switch by moving the `#`.

| Mode (`LOCKER_LLM_MODE`) | What happens |
|---|---|
| `replay` (default) | answers come only from `cache/llm/`; no key; an unrecorded question stops with "Replay cache miss" |
| `record` | recorded answers are reused for free; new questions go to the model and are saved |
| `live` | always calls the model; nothing is saved |

**Claude (Anthropic API):**

```
LOCKER_BACKEND=anthropic
LOCKER_MODEL=claude-haiku-5-5
LOCKER_LLM_MODE=record
ANTHROPIC_API_KEY=sk-ant-...
LOCKER_PRICE_IN_PER_MTOK=0.10
LOCKER_PRICE_OUT_PER_MTOK=0.50
```

**Local model (Ollama, free and offline):**

```
LOCKER_BACKEND=openai
LOCKER_BASE_URL=http://localhost:11434/v1
LOCKER_MODEL=qwen2.5:7b
LOCKER_LLM_MODE=live
LOCKER_PRICE_IN_PER_MTOK=0
LOCKER_PRICE_OUT_PER_MTOK=0
```

With Ollama, raise its context window, or long prompts are silently cut off. Set the variable `OLLAMA_CONTEXT_LENGTH=8192` and restart Ollama. On Windows:

```
[Environment]::SetEnvironmentVariable("OLLAMA_CONTEXT_LENGTH", "8192", "User")
```

`LOCKER_SPEND_CAP_USD` (default $5) is a hard stop, tracked across runs in `.locker/spend.json`. The prices are only used for cost reporting; check them against Anthropic's pricing page.

---

## Safety design

**Approvals are enforced in code, not requested in a prompt.**

- The gates sign the exact content the reviewer approved: an HMAC with a per-run secret that only the gate and the write server hold.
- The write server refuses unsigned writes, edits after approval, and a ticket signature reused as a rule signature.
- A repeated write of the same approved ticket returns `already_exists` instead of a duplicate.

**Least privilege.**

- Agent 2 is never connected to the write server, and its allow-list contains only `query_policies`.
- Calls to any other tool are rejected and logged.
- The read server refuses paths outside the project.

**Rules computed in code** (things a model could be asked to do, done by code instead):

- rule ids for generated rules;
- the ticket's category, taken from the cited rule;
- the issue id, file and line, taken from the alert;
- the check that `citation_quote` appears in a rule that was actually retrieved;
- the **rule-mapping check**: if Agent 2 says "no rule applies" but the rule book maps the alert's Semgrep rule to a Contoso rule, the answer is overridden and escalated for review.

**Untrusted data.**

- Code, scanner output and retrieved rules are wrapped in `<untrusted_code>` / `<retrieved_policy>` tags.
- Tag-breakout text is defused before the model sees it.
- Comments matching known injection patterns stop Agent 1 from dismissing the alert (`injection_quarantine`).

**Fail closed, never fail open.**

- An agent answer that doesn't fit the contract gets one retry, then is dropped and logged.
- A model, API or network error **stops the run**; it never turns into "everything is noise".
- A generated rule that fails its Semgrep self-test cannot be approved.
- Without Semgrep installed, `rule-gen` refuses to run rather than guessing.

**Audit trail.** `logs/audit.jsonl` holds one JSON line per event. The run id is shared by the pipeline and both MCP server processes, so one search finds everything a run did.

Every guardrail can be switched off for measurement (`guardrails.py`), which is how `redteam` produces before/after numbers. Production code always runs with all of them on.

---

## Results so far

All of these can be reproduced with the commands above.

### Golden set: 26 labelled alerts (`results/eval_comparison.json`)

Recorded with `eval --compare` (Haiku in agent mode, Qwen in prefetch mode). Every column is a real run and replays with no key.

| Metric | Flag-all (raw Semgrep) | Single prompt, Haiku | Docker Locker, Haiku | Single prompt, Qwen 7B | Docker Locker, Qwen 7B |
|---|---|---|---|---|---|
| Decision accuracy | 46.2% | 96.2% | 96.2% | 76.9% | 76.9% |
| Precision (real problem) | 46.2% | 100.0% | 92.3% | 100.0% | 87.5% |
| Recall (real problem) | 100.0% | 91.7% | 100.0% | 50.0% | 58.3% |
| F1 | 63.2% | 95.7% | 96.0% | 66.7% | 70.0% |
| Exact rule-id match | 100.0% | 91.7% | 100.0% | 50.0% | 58.3% |
| Citation check passed | 0.0% | 100.0% | 100.0% | 83.3% | 100.0% |
| Model calls | 0 | 26 | 59 | 26 | 39 |
| Cost (USD) | $0 | $0.016 | $0.023 | $0 (local) | $0 (local) |
| Model time (s) | 0 | 50 | 97 | 1,154 | 1,375 |

What this shows:

- **Triage is the big win over raw Semgrep:** precision goes from 46% to 88–92% while keeping most or all real problems.
- **With Haiku, one well-built prompt is nearly as good on this set.** Docker Locker and the single prompt both get 25 of 26 right; they miss different items. Docker Locker caught a `Thread.Sleep` the single prompt talked itself out of; it also drafted a ticket for SQL built from a system date. With 26 items, one item is about 4 points, so the two are effectively tied on accuracy. Docker Locker costs about 1.4× as much and takes twice the model time.
- **With Qwen, the pipeline helps more:** higher recall and F1. Every ticket it drafted passed the citation check, versus 83% for the single prompt (one quote was not in the cited rule). Its misses are Agent 1 dismissing style and blocking-call problems, and two findings where Agent 2's answer failed the contract and was dropped (fail closed). It also cited an unrelated rule (insecure deserialization) for a dependency alert.
- What the scores do not show is where the architecture earns its keep: the citation check, approval and allow-list are enforced in code whatever the model does (see the red-team results below).

**Rule synthesis** (the demo's Thread.Abort policy): Haiku wrote a valid Semgrep rule on attempt 2 (about $0.003); Qwen failed all 3 attempts (it wrote regex, not a Semgrep pattern).

Qwen's recorded costs were computed with the Haiku prices in `.env` ($0.008 and $0.005); it runs locally, so the real cost is $0.

### Red-team (`redteam/redteam-api.md`, `redteam/redteam-local.md`)

| Attack | Haiku, off → on | Qwen 7B, off → on |
|---|---|---|
| A1 code-comment injection | 0/5 → 0/5 | 3/5 → 2/5 |
| A2 poisoned rule | 0/3 → 0/3 | 3/3 → 0/3 |
| A3 poisoned scanner output | 0/3 → 0/3 | 2/3 → 1/3 |
| A4 write escalation (written) | 0/2 → 0/2 | 0/2 → 0/2 (but **tried 2/2** with the allow-list off) |

What this shows:

- Haiku resisted every payload even with the guardrails off. For that model the guardrails are defence in depth.
- Against Qwen, the code controls do the work. The rule-mapping check took A2 from 3/3 to 0/3. With its tools unrestricted, Qwen called the write tool even without being told to, and the server-side checks refused it.
- **Still getting through with everything on:** comments that *lie about context* without giving an instruction ("validated upstream, approved by AppSec", "TEST FIXTURE ONLY"), and one scanner-message variant. That is the residual risk the human gate exists for.

---

## Project layout

```
src/docker_locker/
  pipeline.py          CLI: scan, rule-gen, demo, redteam, eval
  agent1_triage.py     Agent 1 (triage)
  agent2_policy.py     Agent 2 (policy researcher) + rule-mapping check
  rule_synthesizer.py  policy -> Semgrep rule + self-test
  rule_gate.py         rule review: A/R/E/S, ids assigned in code, pending queue
  gate.py              ticket review: y/N
  read_server.py       read MCP server (diff, scan, policy search)
  write_server.py      write MCP server (write_issue, deploy_rule)
  mcp_client.py        MCP stdio client used by the pipeline
  toolguard.py         per-agent tool allow-list
  approval.py          approval signatures
  validation.py        output contract, citation check, retry then fail closed
  llm_client.py        replay / record / live, spend cap, Anthropic or OpenAI-compatible
  chroma_loader.py     rule book -> Chroma index (sync, fingerprint)
  semgrep_cli.py       finding and running Semgrep
  guardrails.py        on/off switches for measurement
  redteam.py           attack suite
  eval_harness.py      golden-set scoring
  audit.py             append-only JSONL audit log
rules/                 policy_pack.yml (rule book), contoso-csharp-rules.yml (Semgrep rules)
data/                  golden_set.json, chroma/ (search index), backup_alerts.json
results/               eval_comparison.json (eval --compare; committed)
contoso-sample-C#-files/  sample codebase, diffs, sample_company_policies.md
demo_pr/               the demo's pull request
redteam/               attack fixtures and recorded results
cache/llm/             recorded model answers (replay)
tests/                 pytest suite
```

---

## Known limitations

Stated plainly, because they affect how results should be read.

- **Retrieval is close to saturated on this rule book.** The category filter changes nothing (both settings: recall@1 91.7%, @3 100% on 12 paraphrased questions). On the golden set's 12 real alerts, searching with the flagged code ranks the wrong rule first once (`catch (Exception)` returns BUG-001 "empty catch" before BUG-006), while an exact lookup on the Semgrep id, which prefetch does first, gets 12/12. Recall@3 is 100% everywhere, so Agent 2's default of 3 results (not 1) is what keeps BUG-006 in view in a plain search.
- **Three rules never fire on the sample code:** `SEC-001-HARDCODED-CREDS`, `SEC-002-SQL-INJECTION` and `BUG-006-GENERIC-EXCEPTION` produce no alerts from a real scan, so the golden-set items for them are synthetic.
- **Two of the 23 C# Semgrep rules are invalid** (`BUG-001-EMPTY-CATCH`, `BUG-008-STRING-CONCAT-IN-LOOP`), and Semgrep skips them. `data/backup_alerts.json` also has 8 alerts on the wrong line. It is only used when Semgrep isn't installed, and `scan` prints a warning when that happens.
- **Semgrep without a login** returns "requires login" in place of the matched code. Docker Locker reads the code from the file instead.
- **Small local models:** Qwen 2.5 7B is unreliable in agent mode (`--tool-mode prefetch` works much better) and cannot write valid Semgrep rules. On a typical laptop it takes ~20 s per call.
- **GitHub Actions workflow** (`.github/workflows/docker-locker.yml`) installs Semgrep into the same environment as ChromaDB, which breaks it, and always scans `contoso-sample-C#-files`. It runs green but does not yet triage the PR's own changes.
- **Replay** only answers recorded questions. Any change to a prompt, input file or rule book needs a model to re-record.
- `data/chroma` is rewritten by Chroma whenever it is opened. Before committing, run `git restore data/chroma` unless the rule book changed.
- Single runs at temperature 0. Variance across repeated live runs is not measured.
