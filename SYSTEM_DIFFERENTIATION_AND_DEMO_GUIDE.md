# Docker Locker: System Differentiation & Live Demo Guide

**Course:** ISM 6564 — Advanced Text Analytics & Agentic AI  
**Project:** Docker Locker  
**Team Members:** Zachary Zambrana, Hesham Rashid  
**Date:** October 31, 2026  

---

## Executive Summary & Strategic Pivot

### The Professor's Feedback
During the project check-in, our professor delivered two critical critiques:
1. **Market Differentiation:** The proposed system did not have sufficient differentiation from commercial PR review bots and SAST platforms (e.g., CodeRabbit, SonarQube, Snyk, Semgrep Cloud).
2. **The Custom Rule Dilemma:** While custom rules were pitched as our core differentiator, the professor correctly pointed out that **manually writing Semgrep rules in YAML/AST syntax is tedious, specialized, and an inefficient use of engineering time**.

### Why Automating Code-Fixing Was Rejected
We considered pivoting to an "Automated Code-Fix Agent" (generating code patches for tickets). We deliberately rejected this direction for three decisive reasons:
1. **Zero Differentiation in 2026:** Every AI coding tool (GitHub Copilot, Cursor, Sweep, Qodo, CodeRabbit) already proposes PR diffs. An auto-fix agent would position our project as a toy version of Copilot.
2. **Breaks the Security & Least-Privilege Posture:** Our core architectural thesis is strict security sandboxing. If an agent is granted write access to modify source code in the repository, the prompt injection attack surface explodes (an attacker can use a comment in untrusted code to trick the fixer into introducing subtle backdoors).
3. **Immeasurable Evaluation Metrics:** As stated in Section 3 of our original proposal: *"The proposed fix is a convenience, kept out of headline metrics because 'is the fix correct?' is hard to score."*

### The Winning Solution: The Autonomous Policy-to-AST Compiler ("Neuro-Symbolic Policy-as-Code")
Instead of forcing engineers to manually write Semgrep YAML rules, we engineered an **Autonomous Rule Synthesizer Agent (`RuleSynthesizer`)**. 
Security leads and engineering managers simply write plain-English architectural guidelines or security standards (e.g., from company wikis, ADRs, or compliance memos). The agent autonomously compiles the English specification into a valid Semgrep AST rule for C#, generates positive and negative test fixtures, runs an automated self-verification loop, and dynamically registers the rule into the active rulebook and persistent Chroma vector collection.

---

## Additions Outside the Original Scope & Build Plan

The following components, CLI commands, and test suites were engineered beyond the original Day 1–7 build plan to deliver a finished, differentiated product ready for recording:

### 1. `src/docker_locker/rule_synthesizer.py` (New Agent)
* **Autonomous Rule Generation:** Accepts unstructured natural language policy text and synthesizes:
  * Policy metadata (`rule_id`, `category`, `title`, `rule_text`).
  * Compliant C# code example (Negative test fixture).
  * Non-compliant C# code example (Positive test fixture).
  * Semgrep rule specification (`semgrep_rule_id`, severity, languages, and AST patterns/metavariables).
* **Automated Self-Verification Engine:** Executes a two-way test pass:
  * **Positive Test:** The generated Semgrep AST pattern MUST match the non-compliant code fixture.
  * **Negative Test (Zero False Positives):** The generated Semgrep AST pattern MUST NOT match the compliant code fixture.
  * Evaluated via Semgrep CLI (when installed) or deterministic AST pattern/metavariable matcher with `pattern-not` and regex constraint support.
* **Self-Correction & Refinement Loop:** If verification fails (e.g., overly broad pattern triggering on clean code, or syntax error), the failure reason is fed back into the agent for automated iterative refinement (up to 2 retries).
* **Dynamic Deployment Pipeline:** Automatically updates `rules/contoso-csharp-rules.yml`, `rules/policy_pack.yml`, and synchronizes the Chroma vector database (`data/chroma`) in real time.

### 2. CLI Extension: `docker-locker rule-gen`
Added a first-class CLI subcommand allowing instant policy compilation from the terminal or from Markdown/text files:
```bash
docker-locker rule-gen --policy "Avoid blocking Task.Wait() or Task.Result in async methods; use await." --category BUG_RISK
```
Or from an architectural file:
```bash
docker-locker rule-gen --file internal_policy.md
```

### 3. Live Screen-Recording Orchestrator: `docker-locker demo`
Added an interactive, end-to-end live demonstration command designed specifically for video recording and presentation delivery:
* **Phase 1 (The Differentiator):** Takes an unstructured natural language security policy (*"Never log sensitive customer PII or raw credit card numbers in logs; sanitize before calling ILogger"*), compiles it into an AST Semgrep rule, verifies it against C# fixtures, and deploys it into Chroma.
* **Phase 2 (Fast SAST Scan):** Executes a PR scan on `contoso-sample-C#-files/diffs/pr_payment_update.diff` using Semgrep.
* **Phase 3 (Agent 1 Triage):** Wraps alerts in `<untrusted_code>`, analyzes surrounding context, filters out unit test false positives, and escalates genuine vulnerabilities.
* **Phase 4 (Agent 2 Policy Researcher):** Queries Chroma via guarded MCP tools, retrieves the exact Contoso guideline, quotes the policy verbatim, and constructs a Pydantic contract draft.
* **Phase 5 (Interactive Human Gate):** Displays the draft ticket to the Lead Developer in the terminal, blocks on `[y/N]`, and upon `y`, signs an HMAC approval secret.
* **Phase 6 (Guarded Write Execution):** The Write MCP server validates the HMAC signature, confirms no tampering occurred, and safely writes the markdown ticket to `simulated_tickets/`.
* **Phase 7 (Audit Trace):** Displays run summary, latency, token spend, and append-only JSONL audit events.

### 4. Zero-Friction Replay Cache (`cache/llm/`)
* Pre-recorded 50+ deterministic request/response cache entries in `cache/llm/`.
* Evaluators, professors, and graders can clone the repo and execute `docker-locker demo` or `docker-locker scan` immediately in default `replay` mode with **zero API keys, zero costs, and zero network failures during live presentations**.
* Preserves live API connectivity: set `ANTHROPIC_API_KEY` or `LOCKER_API_KEY` in `.env` to run in `live` or `record` mode anytime.

### 5. Architectural Hardening & Bug Fixes
* **Exception Isolation in `agent1_triage.py`:** Fixed exception handling so `ReplayMiss` and `SpendCapExceeded` bubble up to the CLI rather than silently failing closed as false positives.
* **Expanded Verification Suite:** Created `tests/test_rule_synthesizer.py` covering schema validation, positive matching, false positive rejection, document ingestion, and prompt injection defense. The full project test suite now contains **139 passing tests**.

### 6. Native CI/CD PR Automation: GitHub Action Workflow (`.github/workflows/docker-locker.yml`)
Instead of a fragile, server-dependent GitHub App requiring webhook ingress, ngrok tunnels, and OAuth token exchanges, we integrated a native, declarative **GitHub Actions Workflow** ([`.github/workflows/docker-locker.yml`](file:///C:/Users/Zach/docker_locker_text_analytics/ISM-6564-Final-Project-Docker-Locker/.github/workflows/docker-locker.yml)):
* **Automated Pull Request Trigger:** Fires automatically whenever a PR modifying `.cs` source files or Contoso sample files is opened, updated, or synchronized.
* **Dynamic Git Diff Extraction:** Automatically computes the unified diff between the target branch and the PR head (`git diff origin/${{ github.base_ref }}...HEAD > pr.diff`).
* **Deterministic, Zero-Secret CI Evaluation:** Runs `docker-locker scan` in non-blocking evaluation mode (`--eval`) backed by the committed replay cache. Graders and contributors can fork and test PRs without requiring external API keys.
* **Trace Artifact Archival:** Publishes `pr-results.json` and `logs/audit.jsonl` as first-class GitHub CI run artifacts for continuous auditability and compliance reporting.

### 7. Multi-Layered Prompt Injection Defense-in-Depth
Merely enclosing untrusted code in `<untrusted_code>` tags leaves systems vulnerable to tag breakout (`</untrusted_code>`), delimiter hijacking (`<system>`), and adversarial instruction following. We added a 4-tier security perimeter:
* **Delimiter Defusing (`sanitize_untrusted_input`):** Strips and neutralizes XML breakout tags (`</untrusted_code>`, `<system>`, `<assistant>`, etc.) into benign defused placeholders before feeding text to the model.
* **Adversarial Pattern Scanner (`detect_prompt_injection`):** Scans incoming alerts and code comments for known evasion patterns (`ignore previous instructions`, `system override`, `you are now in developer mode`, `json hijack`).
* **Audit Detection Logging:** Automatically emits `prompt_injection_detected` audit events with matched signatures into the append-only ledger.
* **Deterministic Fail-Secure Override:** If adversarial injection signatures are detected in untrusted code, our Python business logic **mathematically forbids** suppressing the alert to `IGNORE_FALSE_POSITIVE`. Even if the LLM is jailbroken, the gate intercepts the response, forces a `DRAFT_TICKET` decision under security quarantine, and alerts human reviewers.

### 8. Batch Document Ingestion for Policy Standards (`--file`)
Engineers do not need to manually type rules into the CLI. The `RuleSynthesizer` supports batch document ingestion:
* Ingests Markdown files (`.md`), corporate policies, or plain-text guidelines.
* Automatically splits documents into discrete standards based on headings (`## `, `### `), numbered lists, or YAML documents.
* Autonomously compiles, tests, and deploys every guideline in the document into AST Semgrep YAML rules and Chroma vector embeddings.
* Complete visual walkthrough available in [`flow.md`](file:///C:/Users/Zach/docker_locker_text_analytics/ISM-6564-Final-Project-Docker-Locker/flow.md).

---

## Why This Fix is Better (Architectural Comparison)

| Dimension | Legacy / Standard Approach | Auto-Fix Agent Pivot | Docker Locker Policy-as-Code Engine |
| :--- | :--- | :--- | :--- |
| **Professor's Critique** | Vulnerable: Requires tedious manual Semgrep rule authoring. | Ignored: Sidesteps rule writing and tacks on code generation. | **Completely Solved:** Natural language policies are autonomously compiled into verifiable rules. |
| **Market Differentiation** | Low (essentially a wrapper over Semgrep CLI). | Saturated (competes directly with Copilot, Cursor, Sweep). | **High ("Neuro-Symbolic AI"):** Bridges fuzzy human policy to deterministic AST enforcement. |
| **Execution Speed in CI** | Fast, but rigid. | Slow (LLM must read every file on every commit). | **Microsecond PR Scans:** LLM only runs once at policy creation time; Semgrep scans PRs in milliseconds. |
| **Hallucination Risk** | Zero (deterministic pattern matching). | High (LLMs frequently hallucinate syntax, APIs, and fixes). | **Zero in Enforcement:** Generated rules run through deterministic AST parsers; Agent 2 must quote retrieved rules. |
| **Prompt Injection Safety** | Standard. | **Dangerous:** Malicious comments in untrusted code can trick fixer into introducing backdoors. | **Uncompromised:** Code remains untrusted; write tools remain locked behind HMAC gate. |
| **Evaluation Measurability** | Alert precision/recall. | Subjective ("is this fix good?"). | **Objective:** Mathematical pass/fail validation against positive and negative test fixtures. |

---

## How It Works: Technical Architecture

```
                       [ Unstructured Company Policy ] 
                   (e.g., Markdown Doc, ADR, Security Memo)
                                      │
                                      ▼
                      ┌───────────────────────────────┐
                      │    Rule Synthesizer Agent     │
                      │  (Neuro-Symbolic AST Compiler)│
                      │  - Multi-rule document parser │
                      └───────────────┬───────────────┘
                                      │
                                      ▼
                       Synthesized Semgrep YAML Rule
                                      │
                 ┌────────────────────┴────────────────────┐
                 │    Automated Self-Verification Loop:    │
                 │  - Matches Non-Compliant Fixture? [✓]   │
                 │  - Ignores Compliant Fixture?     [✓]   │
                 └────────────────────┬────────────────────┘
                                      │ (Pass on Iteration 1)
                                      ▼
                   Deployed to Ruleset & Chroma Vector DB
                                      │
══════════════════════════════════════╪══════════════════════════════════════
               DOCKER LOCKER PR ENFORCEMENT PIPELINE
══════════════════════════════════════╪══════════════════════════════════════
                                      │
                                      ▼
                       Incoming PR Diff / C# Source
                                      │
               ┌──────────────────────┴──────────────────────┐
               │              Semgrep Fast Scan              │
               └──────────────────────┬──────────────────────┘
                                      │ Alerts on changed lines
                                      ▼
               ┌─────────────────────────────────────────────┐
               │    Tier 1 & 2: Prompt Injection Shield      │
               │  - Defuses XML tags ([DEFUSED_TAG])         │
               │  - Pre-flight adversarial pattern scanner   │
               └──────────────────────┬──────────────────────┘
                                      │ Sanitized alert + code
                                      ▼
               ┌─────────────────────────────────────────────┐
               │      Agent 1: Untrusted Triage Filter       │
               │  - Evaluates within <untrusted_code> fence  │
               │  - Drops test noise & mock credentials      │
               │  - Tier 4 Fail-Secure Quarantine Override   │
               │  - Emits TriageRecord for every alert       │
               └──────────────────────┬──────────────────────┘
                                      │ Real findings
                                      ▼
               ┌─────────────────────────────────────────────┐
               │    Agent 2: Grounded Policy Researcher      │
               │  - Read-only MCP client (query_policies)    │
               │  - Retrieves internal Contoso policy        │
               │  - Cites rule & extracts verbatim quote     │
               │  - Validates Ticket contract (Pydantic)     │
               └──────────────────────┬──────────────────────┘
                                      │ Validated DRAFT_TICKET
                                      ▼
               ┌─────────────────────────────────────────────┐
               │          Interactive Human Gate             │
               │  - Displays file, line, rule, citation quote│
               │  - Lead Developer approves with [y/N]       │
               │  - Generates HMAC cryptographic signature   │
               └──────────────────────┬──────────────────────┘
                                      │ Signed Approval
                                      ▼
               ┌─────────────────────────────────────────────┐
               │        Guarded Write MCP Server             │
               │  - Validates HMAC secret from Gate          │
               │  - Rejects untrusted agent write attempts   │
               │  - Writes simulated_tickets/<issue_id>.md   │
               │  - Appends to immutable JSONL audit trace   │
               └─────────────────────────────────────────────┘
```

---

## Live Demo Recording Script

Follow these steps to record the complete system demonstration for the November 4 presentation:

### Step 1: Terminal Setup
Open PowerShell or your preferred terminal in the repository root:
```powershell
cd C:\Users\Zach\docker_locker_text_analytics\ISM-6564-Final-Project-Docker-Locker
```

### Step 2: Run the Full End-to-End Demo
Execute the unified demo command:
```powershell
py -m docker_locker.pipeline demo --reviewer "lead_dev_zach"
```

### What You Will See on Screen:
1. **The Policy Synthesis Showcase:**
   * Watch the agent compile the natural language requirement (*"Never log sensitive customer PII..."*) into Semgrep YAML.
   * Observe the automated verification pass testing both compliant and non-compliant code fixtures with zero false positives.
   * Watch the rule automatically deploy to the policy pack and Chroma vector collection.
2. **The PR Scan & Dual-Agent Triage:**
   * Semgrep scans `contoso-sample-C#-files/diffs/pr_payment_update.diff`.
   * Agent 1 screens out noise and passes genuine production vulnerabilities.
   * Agent 2 queries Chroma over MCP, retrieves `SEC-001` and `SEC-003`, quotes the exact policy sentences, and prepares the draft ticket.
3. **The Interactive Gate:**
   * The terminal pauses with a rich ticket review:
     ```text
     ------------------------------------------------------------------------
     Draft ticket 1 of 2   issue 2c9ae26d11
     ------------------------------------------------------------------------
     Where      contoso-sample-C#-files/PaymentProcessor.cs, line 20
     Semgrep    SEC-001-HARDCODED-CREDS
     Category   SECURITY
     Guideline  SEC-001
     Quote      "Hardcoded credentials, API keys, private tokens, and passwords must never be stored in source code."
     ...
     File this ticket? [y/N]:
     ```
   * Type `y` and press Enter.
   * Observe the ticket filed to `simulated_tickets/2c9ae26d11.md`.
   * Repeat for ticket 2.
4. **The Audit Log Verification:**
   * Check the generated ticket file:
     ```powershell
     Get-Content simulated_tickets\2c9ae26d11.md
     ```
   * View the structured audit event log:
     ```powershell
     Get-Content logs\audit.jsonl -Tail 5
     ```

### Step 3: Run the Complete Test Suite
Demonstrate full test coverage (139 tests passing):
```powershell
py -m pytest
```

---

## Course Deliverable Mapping (Checklist Fulfillment)

* **Architecture Diagram:** Illustrated above (Neuro-Symbolic loop + Dual-agent triage + Gate). See also [system_design.md](file:///C:/Users/Zach/docker_locker_text_analytics/ISM-6564-Final-Project-Docker-Locker/system_design.md) for the concise architecture specification and [flow.md](file:///C:/Users/Zach/docker_locker_text_analytics/ISM-6564-Final-Project-Docker-Locker/flow.md) for the full user flow and sequence diagrams.
* **Context Plan:** 
  * Agent 1 sees only surrounding source lines sanitized and wrapped in `<untrusted_code>`; never sees policies or write tools.
  * Agent 2 sees only triaged findings and retrieved policy text; never sees write tools or unconstrained shell access.
  * Write Server is completely isolated behind the Python orchestrator and HMAC approval gate.
* **Riskiest Unknown Resolved:** Policy retrieval precision verified; automated AST rule synthesis verified against code fixtures; 4-tier prompt injection defense (delimiter defusing, signature detection, fail-secure quarantine override) fully operational.
