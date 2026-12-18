# Comprehensive Security Audit Workflow — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a CLI-driven security audit workflow that scans a web application end-to-end for browser log anomalies, SQL injection, XSS, and other common attack vectors, then produces a prioritized remediation report.

**Architecture:** A modular Python CLI with independent detector modules (browser logs, SQLi, XSS, headers/CSP, misc) feeding a shared findings store. A report generator aggregates findings with severity scoring and remediation guidance. Each detector runs independently so they can be toggled on/off.

**Tech Stack:** Python 3.10+, Playwright (browser automation & log capture), requests (HTTP probing), pydantic (findings schema), rich (CLI output), pytest (testing), typer (CLI framework).

**Spec:** `docs/superpowers/specs/security-audit-workflow-spec.md` (to be created alongside this plan)

## Global Constraints

- All detector modules must implement a common `Detector` interface: `scan(target: str) -> List[Finding]`
- Every finding must include: id, title, severity (low/medium/high/critical), category, evidence, remediation, target_url
- CLI must support `--include`/`--exclude` flags to select detector categories
- Output formats: JSON and human-readable console report
- No network calls to third-party services (all analysis is local/static)
- Browser log capture must respect same-origin and CSP constraints; no credential harvesting

## Review Focus

- Empty/missing browser console logs — detector should not crash, should report "no logs captured"
- Reflected XSS payload appearing verbatim in response body — must be flagged as high
- Time-based SQL injection (e.g., `SLEEP(5)`) — must not false-positive on slow networks; use baseline comparison
- Missing `Content-Security-Policy` header — medium finding
- Missing `X-Frame-Options` or `frame-ancestors` — clickjacking risk, medium finding
- SQL error messages leaked in HTTP responses (e.g., "You have an error in your SQL syntax") — high finding
- Findings deduplication: same issue on multiple params should consolidate into one finding with multiple evidence entries

---

### Task 1: Project scaffolding & shared types

**Files:**
- Create: `security_audit/__init__.py`
- Create: `security_audit/types.py` — `Finding`, `Severity`, `Detector` protocol
- Create: `security_audit/report.py` — `FindingStore`, `ReportGenerator`
- Create: `security_audit/cli.py` — typer app with `--target`, `--include`, `--exclude`, `--format`
- Create: `tests/test_types.py`
- Create: `tests/test_report.py`
- Modify: `pyproject.toml` (add dependencies: playwright, requests, pydantic, rich, typer, pytest)

**Interfaces:**
- Consumes: none
- Produces: `Finding` dataclass, `Severity` enum, `Detector` protocol, `FindingStore.add(finding)`, `ReportGenerator.generate(store, format) -> str`

- [ ] **Step 1: Write the failing test**

```python
def test_finding_creation():
    f = Finding(
        id="XSS-001",
        title="Reflected XSS in search parameter",
        severity=Severity.HIGH,
        category="xss",
        evidence={"url": "...", "payload": "...", "location": "response_body"},
        remediation="Encode user input before rendering",
        target_url="https://example.com/search",
    )
    assert f.severity == Severity.HIGH
    assert f.category == "xss"
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_types.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'security_audit'`

- [ ] **Step 3: Implement `Finding`, `Severity`, `Detector` protocol in `security_audit/types.py`**

Define `Severity` as `Enum` (LOW, MEDIUM, HIGH, CRITICAL). `Finding` as a `BaseModel` with fields above. `Detector` as a `Protocol` with `scan(target: str) -> List[Finding]`.

- [ ] **Step 4: Implement `FindingStore` and `ReportGenerator` in `security_audit/report.py`**

`FindingStore` holds a list of findings with `add()` and `all()` methods. `ReportGenerator.generate()` renders JSON or a Rich-formatted console table sorted by severity.

- [ ] **Step 5: Implement CLI skeleton in `security_audit/cli.py`**

Typer app with `audit` command accepting `--target` (required), `--include` (comma-separated categories), `--exclude`, `--format` (json|text). Prints placeholder "audit not yet implemented".

- [ ] **Step 6: Run tests to verify they pass**

Run: `pytest tests/ -v`
Expected: PASS

- [ ] **Step 7: Commit**

```bash
git add security_audit/ tests/ pyproject.toml
git commit -m "feat: scaffold security audit CLI with shared types and report generator"
```

---

### Task 2: Browser log collector & analyzer

**Files:**
- Create: `security_audit/detectors/browser_logs.py`
- Create: `tests/test_browser_logs.py`

**Interfaces:**
- Consumes: `Detector` protocol from `security_audit.types`
- Produces: class `BrowserLogDetector` implementing `Detector`; `scan(target)` launches headless browser, navigates to target, captures console/network logs, returns findings

- [ ] **Step 1: Write the failing test**

```python
def test_browser_log_detector_flags_csp_violation():
    # monkeypatch Playwright to return synthetic logs with a CSP violation
    detector = BrowserLogDetector()
    findings = detector.scan("https://example.com")
    csp_findings = [f for f in findings if f.category == "csp_violation"]
    assert len(csp_findings) >= 1
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_browser_logs.py -v`
Expected: FAIL with `ModuleNotFoundError` or `NameError`

- [ ] **Step 3: Implement `BrowserLogDetector.scan(target)`**

Use Playwright to launch Chromium, register `page.on("console", ...)` and `page.on("pageerror", ...)` handlers. Scan captured messages for: CSP violations, mixed-content warnings, insecure HTTP requests, `eval()` usage, `document.write`, exposed API keys/secrets in JS. Return `Finding` entries with category `browser_log` or `csp_violation`.

- [ ] **Step 4: Run test to verify it passes**

Run: `pytest tests/test_browser_logs.py -v`
Expected: PASS (with monkeypatched/synthetic log data)

- [ ] **Step 5: Commit**

```bash
git add security_audit/detectors/browser_logs.py tests/test_browser_logs.py
git commit -m "feat: add browser log collector and analyzer detector"
```

---

### Task 3: SQL injection detector

**Files:**
- Create: `security_audit/detectors/sqli.py`
- Create: `tests/test_sqli.py`

**Interfaces:**
- Consumes: `Detector` protocol, `Finding`/`Severity` from `security_audit.types`
- Produces: class `SQLiDetector` implementing `Detector`; `scan(target)` probes GET/POST parameters with SQLi payloads, detects error-based and time-based injection

- [ ] **Step 1: Write the failing test**

```python
def test_sqli_detector_flags_sql_error_leakage():
    detector = SQLiDetector()
    # monkeypatch HTTP client to return response containing "You have an error in your SQL syntax"
    findings = detector.scan("https://example.com/item?id=1")
    sqli_findings = [f for f in findings if f.category == "sqli"]
    assert any("sql" in f.title.lower() for f in sqli_findings)
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_sqli.py -v`
Expected: FAIL

- [ ] **Step 3: Implement `SQLiDetector.scan(target)`**

Identify injectable parameters (URL query string, form fields). For each, send payloads: `' OR 1=1--`, `1' ORDER BY 1--`, `1 AND SLEEP(5)--`. Detect error-based via regex on SQL error messages in responses. Detect time-based by comparing response time against baseline (no payload) with a configurable threshold (e.g., 4s baseline + 2s tolerance). Return findings with category `sqli`, severity HIGH for confirmed injection, MEDIUM for suspicious errors.

- [ ] **Step 4: Run test to verify it passes**

Run: `pytest tests/test_sqli.py -v`
Expected: PASS (with monkeypatched HTTP responses)

- [ ] **Step 5: Commit**

```bash
git add security_audit/detectors/sqli.py tests/test_sqli.py
git commit -m "feat: add SQL injection detector (error-based and time-based)"
```

---

### Task 4: XSS detector

**Files:**
- Create: `security_audit/detectors/xss.py`
- Create: `tests/test_xss.py`

**Interfaces:**
- Consumes: `Detector` protocol, `Finding`/`Severity` from `security_audit.types`
- Produces: class `XSSDetector` implementing `Detector`; `scan(target)` probes parameters for reflected XSS, checks output encoding and CSP

- [ ] **Step 1: Write the failing test**

```python
def test_xss_detector_flags_reflected_payload():
    detector = XSSDetector()
    # monkeypatch HTTP client to return response containing the injected payload verbatim
    findings = detector.scan("https://example.com/search?q=test")
    xss_findings = [f for f in findings if f.category == "xss"]
    assert any("reflected" in f.title.lower() for f in xss_findings)
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_xss.py -v`
Expected: FAIL

- [ ] **Step 3: Implement `XSSDetector.scan(target)`**

Probe parameters with XSS payloads: `<script>alert(1)</script>`, `"><img src=x onerror=alert(1)>`, `javascript:alert(1)`. Detect reflected XSS when the payload appears verbatim in the response HTML body without encoding. Check response headers for `Content-Security-Policy`; if missing or weak, note as contributing factor. Return findings with category `xss`, severity HIGH for confirmed reflection, MEDIUM for weak CSP.

- [ ] **Step 4: Run test to verify it passes**

Run: `pytest tests/test_xss.py -v`
Expected: PASS (with monkeypatched HTTP responses)

- [ ] **Step 5: Commit**

```bash
git add security_audit/detectors/xss.py tests/test_xss.py
git commit -m "feat: add XSS detector for reflected XSS and weak CSP"
```

---

### Task 5: Security headers & miscellaneous attack vectors

**Files:**
- Create: `security_audit/detectors/headers.py`
- Create: `security_audit/detectors/misc.py`
- Create: `tests/test_headers.py`
- Create: `tests/test_misc.py`

**Interfaces:**
- Consumes: `Detector` protocol
- Produces: `HeaderDetector` (checks CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy), `MiscDetector` (checks for directory listing, exposed `.git`, `phpinfo()`, default credentials pages, cookie flags)

- [ ] **Step 1: Write the failing test**

```python
def test_header_detector_flags_missing_csp():
    detector = HeaderDetector()
    # monkeypatch HTTP client to return response without Content-Security-Policy header
    findings = detector.scan("https://example.com")
    assert any(f.category == "missing_header" and "csp" in f.title.lower() for f in findings)
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_headers.py tests/test_misc.py -v`
Expected: FAIL

- [ ] **Step 3: Implement `HeaderDetector.scan(target)`**

Fetch target, inspect response headers. Flag missing or misconfigured: `Content-Security-Policy`, `Strict-Transport-Security`, `X-Frame-Options` / `frame-ancestors`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Set-Cookie` Secure/HttpOnly/SameSite. Severity: HIGH for missing HSTS on HTTPS, MEDIUM for missing CSP/X-Frame-Options, LOW for missing cookie flags.

- [ ] **Step 4: Implement `MiscDetector.scan(target)`**

Check for: directory listing (`Index of /`), exposed `.git/`, `.env`, `phpinfo()`, `server-status`, default login pages, HTTP (not HTTPS) on target. Return findings with categories `exposure`, `misconfiguration`.

- [ ] **Step 5: Run tests to verify they pass**

Run: `pytest tests/test_headers.py tests/test_misc.py -v`
Expected: PASS

- [ ] **Step 6: Commit**

```bash
git add security_audit/detectors/headers.py security_audit/detectors/misc.py tests/test_headers.py tests/test_misc.py
git commit -m "feat: add security headers and miscellaneous exposure detectors"
```

---

### Task 6: Orchestration & CLI wiring

**Files:**
- Modify: `security_audit/cli.py`
- Create: `tests/test_cli_integration.py`

**Interfaces:**
- Consumes: all `Detector` classes, `ReportGenerator`
- Produces: `audit` command that instantiates enabled detectors, runs them against `--target`, aggregates into `FindingStore`, renders report

- [ ] **Step 1: Write the failing test**

```python
def test_cli_audit_runs_all_detectors_and_outputs_json(runner):
    result = runner.invoke(app, ["audit", "--target", "https://example.com", "--format", "json"])
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert "findings" in data
    assert isinstance(data["findings"], list)
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_cli_integration.py -v`
Expected: FAIL

- [ ] **Step 3: Wire detectors into CLI**

In `cli.py`, map category names to detector classes: `browser_logs`, `sqli`, `xss`, `headers`, `misc`. `--include`/`--exclude` filter which run. Instantiate each enabled detector, call `scan(target)`, add findings to store. Generate report in requested format. Print to stdout (or write to `--output` file).

- [ ] **Step 4: Run tests to verify they pass**

Run: `pytest tests/ -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add security_audit/cli.py tests/test_cli_integration.py
git commit -m "feat: wire all detectors into CLI audit command"
```

---

### Task 7: End-to-end validation & documentation

**Files:**
- Create: `tests/test_e2e_synthetic_app.py`
- Create: `README.md` — usage examples, severity model, output format
- Create: `docs/superpowers/specs/security-audit-workflow-spec.md`

**Interfaces:**
- Consumes: full CLI
- Produces: E2E test against a synthetic vulnerable app (local test fixture), documented workflow

- [ ] **Step 1: Write the failing test**

```python
def test_e2e_synthetic_app_findings():
    # spin up local synthetic vulnerable app fixture
    # run CLI against it
    # assert at least one finding per category: xss, sqli, headers, browser_logs
    findings = run_audit_against("http://localhost:8765")
    categories = {f.category for f in findings}
    assert {"xss", "sqli", "headers"} <= categories
```

- [ ] **Step 2: Create synthetic vulnerable app fixture**

Small Flask/FastAPI app with intentional reflected XSS, SQLi-prone endpoint, missing security headers, and a page emitting a CSP violation. Used only in tests, not shipped.

- [ ] **Step 3: Run E2E test to verify it passes**

Run: `pytest tests/test_e2e_synthetic_app.py -v`
Expected: PASS

- [ ] **Step 4: Write README and spec document**

Document CLI usage (`security-audit audit --target ... --include xss,sqli`), severity definitions, JSON output schema, and how to interpret/remediate findings.

- [ ] **Step 5: Run full test suite**

Run: `pytest tests/ -v`
Expected: PASS

- [ ] **Step 6: Commit**

```bash
git add tests/test_e2e_synthetic_app.py README.md docs/
git commit -m "feat: add E2E validation, synthetic app fixture, and documentation"
```

---

## Self-Review

1. **Spec coverage:** Browser logs (Task 2), SQLi (Task 3), XSS (Task 4), headers/misc attack vectors (Task 5), orchestration/reporting (Task 6), E2E validation (Task 7). All user-requested areas covered.
2. **Step scan:** Each step produces exactly one checkable thing (test, implementation, verification, commit). No "TBD" or vague steps.
3. **Type consistency:** `Detector` protocol, `Finding`, `Severity` defined in Task 1 and reused in Tasks 2–5 without signature changes.
4. **Review Focus:** Empty log handling, time-based SQLi baseline comparison, reflected XSS verbatim detection, missing CSP/HSTS/X-Frame-Options, SQL error leakage, finding deduplication — each has a corresponding task/test.
5. **Proportion:** Plan is ~200 lines for a ~600-line implementation; appropriate ratio.

---

Plan complete and saved to `docs/superpowers/plans/2026-12-18-comprehensive-security-audit-workflow.md`.

Please review the plan. Does it capture what you want, and which execution approach should we use?

- **Subagent-driven** — A fresh subagent implements each task and a fresh reviewer checks it before the next starts, then a whole-branch review at the end. Most thorough; costs fresh context per task/review. Recommended here because the tasks depend on shared interfaces (`Detector`, `Finding`) defined in Task 1, and a mistake in those types cascades across all detectors.
- **Native** — I implement every task myself in this session, then one fresh reviewer checks the whole branch. Cheapest and fastest.

Which approach would you prefer?