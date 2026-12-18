# Sub-plan 2: Browser Logs Detector

**Files:**
- Create: `sec_audit/detectors/__init__.py`
- Create: `sec_audit/detectors/browser_logs.py`
- Create: `tests/test_browser_logs.py`

**Interfaces:**
- Consumes: `Detector` protocol, `Finding`, `Severity` from `sec_audit.types`
- Produces: `BrowserLogDetector` class with `scan(target: str) -> List[Finding]`

**Detector logic:**
- Launch headless Chromium via Playwright
- Navigate to target, wait for load
- Capture `page.on("console")`, `page.on("pageerror")`, `page.on("requestfailed")`
- Scan messages for: CSP violations, mixed-content warnings, insecure HTTP requests, `eval()` usage, `document.write`, potential secrets (API key patterns)
- Return findings with categories: `csp_violation`, `mixed_content`, `insecure_request`, `dangerous_js`, `exposed_secret`
- Severity: HIGH for CSP violations/exposed secrets, MEDIUM for mixed content, LOW for insecure requests

**Tasks:**
1. Write failing tests (monkeypatch Playwright with synthetic logs)
2. Implement `BrowserLogDetector.scan()`
3. Run tests, verify pass
4. Commit

Confirm to proceed with sub-plan 2 implementation.