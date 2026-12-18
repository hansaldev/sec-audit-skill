# Master Security Audit Skill — Implementation Plan

**Goal:** One CLI command (`sec-audit --target <url>`) that loops through all detectors (browser logs, SQLi, XSS, headers, misc, and expanded attack classes) and produces a prioritized remediation report.

**Architecture:** Python package `sec_audit` with plugin detector registry. Each detector is an independent sub-plan with its own test cycle. A loop orchestrator runs enabled detectors sequentially against the target and aggregates findings.

**Tech Stack:** Python 3.10+, Playwright, requests, pydantic, rich, typer, pytest, beautifulsoup4.

## Global Constraints

- Every detector implements `Detector` protocol: `scan(target: str) -> List[Finding]`
- `Finding` fields: id, title, severity, category, evidence, remediation, target_url, confidence
- Severity: low, medium, high, critical
- CLI flags: `--target`, `--include`, `--exclude`, `--format` (json|text), `--output`, `--loop` (max iterations)
- No third-party network calls; all analysis local
- Browser log capture respects same-origin/CSP; no credential harvesting

## Sub-plan list

1. `scaffold` — project scaffolding, shared types, CLI skeleton
2. `browser-logs` — browser log collector & analyzer
3. `sqli` — SQL injection detector
4. `xss` — XSS detector (reflected, stored, DOM-based)
5. `headers-misc` — security headers + misc exposure
6. `injection-expanded` — command injection, path traversal, NoSQL, XXE, SSRF
7. `auth-access` — broken auth, IDOR, CSRF, open redirect
8. `client-side` — clickjacking, CORS, prototype pollution
9. `orchestrator` — loop runner, report generator, CLI wiring
10. `e2e-docs` — synthetic app, E2E tests, README, spec

## Execution mode

Subagent-driven: each sub-plan implemented by a fresh agent, reviewed before next starts.

Please confirm which sub-plan to start with, or confirm the full master plan and I will begin with sub-plan 1 (`scaffold`).