# Docker Locker: System Design & Architecture

Docker Locker is a neuro-symbolic DevSecOps system designed to solve the two biggest failure modes of static application security testing (SAST) and AI coding assistants: **the burden of manual rule authoring** and **unguarded, hallucinated automated code modifications**.

It combines autonomous **Policy-as-Code compilation** (converting plain-English guidelines and corporate documents into verified Semgrep AST rules) with a **least-privilege, dual-agent PR triage pipeline** governed by a cryptographic human-in-the-loop approval gate.

---

## 1. System Architecture Diagram

```mermaid
flowchart TD
    subgraph Layer_A ["1. Policy Synthesis & Ingestion Layer"]
        A1["Company Standards (.md / .txt / CLI)"] --> A2["Rule Synthesizer Agent"]
        A2 --> A3["Generate AST Rule & C# Fixtures (Compliant + Non-Compliant)"]
        A3 --> A4{"Self-Verification Loop"}
        A4 -- "Fail (Syntax/FP)" --> A2
        A4 -- "Pass (Verified)" --> A5["Ruleset (.yml) & Chroma Vector DB"]
    end

    subgraph Layer_B ["2. PR Ingestion & SAST Layer"]
        B1["Git PR Diff (.diff / .patch)"] --> B2["Diff Scoping Engine"]
        B2 --> B3["Semgrep Fast AST Scan"]
        A5 -. "Ruleset" .-> B3
        B3 --> B4["Raw Code Alerts"]
    end

    subgraph Layer_C ["3. Adversarial Sanitization & Triage Layer"]
        B4 --> C1["Tier 1 & 2: Delimiter Defusing & Regex Signature Scanner"]
        C1 --> C2["Agent 1 (Triage Analyst: Isolated <untrusted_code>)"]
        C2 --> C3{"Triage Evaluation"}
        C3 -- "Noise / Test Mock" --> C4["Drop Alert & Log TriageRecord"]
        C3 -- "Real Flaw / Injection Evasion" --> C5["Tier 4 Fail-Secure Quarantine -> DRAFT_TICKET"]
    end

    subgraph Layer_D ["4. Policy Grounding & Remediation Layer"]
        C5 --> D1["Agent 2 (Policy Researcher)"]
        A5 -. "RAG Query" .-> D2[("Chroma DB")]
        D2 --> D1
        D1 --> D3["Pydantic Ticket Contract (Violation, Cited Policy, Code Fix)"]
    end

    subgraph Layer_E ["5. Governance & Guarded Execution Layer"]
        D3 --> E1{"Interactive Human Gate [A/R/E]"}
        E1 -- "Rejected" --> E2["Abort Action"]
        E1 -- "Approved" --> E3["Single-Use HMAC Token (token-xyz)"]
        E3 --> E4["Guarded MCP Write Server"]
        E4 --> E5["Tickets Written to Disk (simulated_tickets/)"]
        E4 --> E6[("Append-Only Audit Ledger (data/audit.jsonl)")]
    end
```

---

## 2. Core Subsystems

### Subsystem 1: Policy-to-AST Synthesizer ([`rule_synthesizer.py`](file:///C:/Users/Zach/docker_locker_text_analytics/ISM-6564-Final-Project-Docker-Locker/src/docker_locker/rule_synthesizer.py))
* **Document Ingestion**: Accepts unstructured Markdown policies (`--file <path>`), numbered guidelines, or CLI strings. Automatically parses sections into discrete standards.
* **AST Compilation**: The LLM compiles the English standard into a Semgrep C# YAML rule using AST metavariables (`$VAR`, `$EXPR`) and operators (`pattern-either`, `pattern-not`).
* **Closed-Loop Self-Verification**: Generates both compliant (negative) and non-compliant (positive) C# test fixtures. Verifies that the positive fixture fires and the negative fixture produces zero alerts. Auto-refines up to 2 times on verification failure.
* **Dynamic Registration**: Automatically commits verified rules to [rules/contoso-csharp-rules.yml](file:///C:/Users/Zach/docker_locker_text_analytics/ISM-6564-Final-Project-Docker-Locker/rules/contoso-csharp-rules.yml), [rules/policy_pack.yml](file:///C:/Users/Zach/docker_locker_text_analytics/ISM-6564-Final-Project-Docker-Locker/rules/policy_pack.yml), and Chroma DB embeddings.

### Subsystem 2: PR Diff Scoping & SAST Engine ([`pipeline.py`](file:///C:/Users/Zach/docker_locker_text_analytics/ISM-6564-Final-Project-Docker-Locker/src/docker_locker/pipeline.py))
* **Microsecond CI Scoping**: Parses unified diffs (`git diff origin/main...HEAD`) to isolate modified line ranges. Alerts on unchanged legacy lines are discarded before reaching LLM layers, eliminating alert fatigue.
* **Deterministic Execution**: Semgrep executes locally against the AST rule pack in milliseconds.

### Subsystem 3: 4-Tier Prompt Injection Shield & Agent 1 Triage ([`agent1_triage.py`](file:///C:/Users/Zach/docker_locker_text_analytics/ISM-6564-Final-Project-Docker-Locker/src/docker_locker/agent1_triage.py))
* **Tier 1 (Tag Defusing)**: Sanitizes XML escape tags (`</untrusted_code>`, `<system>`) into harmless tokens (`[DEFUSED_UNTRUSTED_TAG]`), neutralizing delimiter-escape exploits.
* **Tier 2 (Pre-Flight Pattern Scanner)**: Evaluates code against regex evasion signatures (`ignore previous instructions`, `system override`, `you are now in developer mode`, `json hijack`).
* **Tier 3 (Sandboxed Prompt)**: Wraps all code in `<untrusted_code>` with strict system directives to evaluate context (dropping test mocks, empty teardown catches, benign string concats).
* **Tier 4 (Deterministic Fail-Secure Override)**: If untrusted code contains evasion patterns and the LLM returns `IGNORE_FALSE_POSITIVE`, Python code guardrail intercepts and overrides the decision to `DRAFT_TICKET` under security quarantine.

### Subsystem 4: Policy Researcher & Grounding Agent ([`agent2_policy.py`](file:///C:/Users/Zach/docker_locker_text_analytics/ISM-6564-Final-Project-Docker-Locker/src/docker_locker/agent2_policy.py))
* **Read-Only MCP Client**: Agent 2 has zero write access and can only execute `query_policies` via the read-only MCP server.
* **RAG Retrieval**: Queries Chroma DB vector embeddings to retrieve the exact Contoso policy definition.
* **Zero-Hallucination Contract**: Formulates a validated Pydantic `Ticket` requiring the exact guideline ID, verbatim rule quote, severity level, and compliant remediation snippet.

### Subsystem 5: Cryptographic Human Gate & MCP Write Server ([`gate.py`](file:///C:/Users/Zach/docker_locker_text_analytics/ISM-6564-Final-Project-Docker-Locker/src/docker_locker/gate.py) & [`write_server.py`](file:///C:/Users/Zach/docker_locker_text_analytics/ISM-6564-Final-Project-Docker-Locker/src/docker_locker/write_server.py))
* **Interactive Terminal Gate**: Formats the ticket and proposed remediation for the lead developer with clear `[A]pprove / [R]eject / [E]dit / [S]kip` options.
* **Single-Use Cryptographic Token**: Approvals generate a cryptographically secure, single-use token (`new_secret()`).
* **Guarded MCP Write Boundary**: The Write MCP server verifies the token against `GATE_SECRET`. Unapproved writes are strictly rejected.
* **Tamper-Evident Ledger**: Appends SHA-256 HMAC event signatures to [data/audit.jsonl](file:///C:/Users/Zach/docker_locker_text_analytics/ISM-6564-Final-Project-Docker-Locker/data/audit.jsonl).

---

## 3. Trust Boundaries & Security Invariants

| Boundary | Invariant Enforced | Failure Behavior |
|---|---|---|
| **Untrusted Code -> LLM** | Code comments/identifiers cannot escape XML tags or inject system commands. | Tag defused; evasion patterns trigger fail-secure `DRAFT_TICKET` quarantine. |
| **Agent Tool Scoping** | Agent 1 and Agent 2 cannot see or invoke file system write tools. | Tool schemas omitted via [`ToolGuard`](file:///C:/Users/Zach/docker_locker_text_analytics/ISM-6564-Final-Project-Docker-Locker/src/docker_locker/toolguard.py); server-side capability check blocks unpermitted calls. |
| **Write Execution** | No ticket or code patch can be written to disk without an active human approval token. | Write MCP server checks HMAC secret; rejects invalid/reused tokens. |
| **Audit Traceability** | Every scan, triage decision, quarantine override, and write event is immutable. | Append-only JSONL log with structured metadata. |
| **Offline Evaluation** | Deterministic local evaluation with zero API dependencies. | Replay cache (`cache/llm/`) guarantees 100% test reproducibility. |

---

## 4. Key CLI Commands

```bash
# 1. Synthesize rules from an entire corporate policy document:
docker-locker rule-gen --file contoso-sample-C#-files/sample_company_policies.md

# 2. Run PR scan scoped strictly to unified diff lines:
docker-locker scan contoso-sample-C#-files --diff contoso-sample-C#-files/diffs/pr_payment_update.diff

# 3. Execute live end-to-end recorded demonstration:
docker-locker demo

# 4. Run automated test suite:
py -m pytest
```
