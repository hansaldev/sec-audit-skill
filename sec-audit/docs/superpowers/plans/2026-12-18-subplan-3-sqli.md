# Sub-plan 3: SQL Injection Detector

**Files:**
- Create: `sec_audit/detectors/sqli.py`
- Create: `tests/test_sqli.py`

**Interfaces:**
- Consumes: `Detector` protocol, `Finding`, `Severity`
- Produces: `SQLiDetector` class with `scan(target: str) -> List[Finding]`

**Detector logic:**
- Parse target URL for query parameters
- For each param, send payloads: `' OR 1=1--`, `1' ORDER BY 1--`, `1 AND SLEEP(5)--`
- Error-based: regex match SQL error messages in response body
- Time-based: compare response time with payload vs baseline (no payload); flag if delta > threshold (4s)
- Categories: `sqli_error`, `sqli_time`
- Severity: HIGH

**Tasks:**
1. Write failing tests (monkeypatch requests with synthetic responses)
2. Implement `SQLiDetector.scan()`
3. Run tests, verify pass
4. Commit

Confirm to proceed with sub-plan 3 implementation.