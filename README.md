# SentinelAI

**A multi-agent platform for authorised bug-bounty and security research.**

SentinelAI discovers eligible public bug-bounty programs, assesses only authorised in-scope targets, independently validates findings, and prepares professional reports — with a human approval gate before anything is ever submitted.

Its guiding principle: **an LLM never decides that a vulnerability is real.** Every finding is proven deterministically by a per-vulnerability-class *oracle* that reproduces the behaviour with safe, non-destructive requests and compares it against controls. Anything that can't be proven is rejected before it reaches a report.

---

## Why it's different

Most automated scanners flood you with low-confidence findings. SentinelAI is built around four principles:

1. **Contextual intelligence** — understands a program's policy and an application's business logic, not just signatures.
2. **Independent verification** — one agent's finding is reproduced and checked by a separate validation step.
3. **Zero false positives by design** — unverified findings never reach a client.
4. **Professional disclosure** — every report is reproducible, evidence-backed and remediation-focused.

## Architecture

A central orchestrator coordinates specialised agents. Agents can research independently, but they **cannot expand scope or submit reports** on their own.

| Layer | Responsibility |
|-------|----------------|
| Intelligence | Discover public bug-bounty programs |
| Scope governance | Verify authorised targets and restrictions |
| Research | Perform permitted, non-destructive assessments |
| Validation | Eliminate false positives via deterministic oracles |
| Reporting | Prepare technical vulnerability reports |
| Human control | Review and approve every disclosure |

### Security boundaries (non-negotiable)

- A language model is **not** a security boundary — scope is enforced by deterministic code outside the LLM.
- Every outbound request is checked against an exact approved-asset list, with destinations re-resolved at connection time (DNS-rebinding, redirect, private-IP and metadata-endpoint protection).
- Default mode is **passive**; active tests run only where a program's policy allows.
- No submission, escalation or policy exception without explicit human approval.

## Validation engine

The heart of the system. Example — the **IDOR / BOLA oracle** proves a broken-object-level-authorisation bug using four read-only requests from the researcher's own test accounts:

| Request | Purpose |
|---------|---------|
| control_a_own | Account A reads A's own object — endpoint scopes per user |
| truth_b_own | Account B reads B's own object — what B's private data looks like |
| attack_a_to_b | Account A reads B's object — the suspected violation |
| unauth_b | No auth reads B's object — rules out "it's just public" |

A finding is proven **only if** the attack returns 2xx, carries data unique to B, differs from A's own data (this kills the most common false positive), and the resource is access-controlled. Evidence is redacted before storage.

## Tech stack

- **Python**, **FastAPI**, **PostgreSQL**, **Docker**
- **LangGraph** for agent orchestration and human-approval checkpoints
- Local LLMs via **Ollama** — interpret policies, correlate findings, write reports; never replace a scanner
- Scanners: OWASP ZAP, Nuclei, Semgrep, Trivy

## Status

Early development. The deterministic validation engine (IDOR / BOLA oracle) is implemented and tested against deliberately vulnerable applications — OWASP Juice Shop, WebGoat and crAPI.

> Research is only ever performed against targets explicitly authorised by a public bug-bounty program's policy.
