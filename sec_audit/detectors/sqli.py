"""SQL injection detector."""

import re
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
from typing import List
import requests
from sec_audit.types import Finding, Severity, Detector

SQL_ERROR_PATTERNS = [
    re.compile(r"you have an error in your sql syntax", re.I),
    re.compile(r"warning.*mysql.*", re.I),
    re.compile(r"postgresql.*error", re.I),
    re.compile(r"ora-[0-9]{5}", re.I),
    re.compile(r"microsoft ole db provider", re.I),
    re.compile(r"sql server.*error", re.I),
    re.compile(r"syntax error.*sql", re.I),
]

PAYLOADS = [
    "' OR 1=1--",
    "1' ORDER BY 1--",
    "1 AND SLEEP(5)--",
    "1'; DROP TABLE users--",
]


class SQLiDetector(Detector):
    """Detects SQL injection via error-based and time-based techniques."""

    def __init__(self, timeout: int = 10, time_threshold: float = 4.0) -> None:
        self.timeout = timeout
        self.time_threshold = time_threshold

    def scan(self, target: str) -> List[Finding]:
        findings: List[Finding] = []
        parsed = urlparse(target)
        params = parse_qs(parsed.query)

        if not params:
            return findings

        session = requests.Session()

        for param in params:
            # Baseline request (no payload)
            baseline_time = self._request_time(session, target, params, param, None)

            for payload in PAYLOADS:
                mod_params = {k: (v if k != param else [payload]) for k, v in params.items()}
                elapsed, body = self._request(session, target, mod_params)

                # Error-based detection
                if body and any(p.search(body) for p in SQL_ERROR_PATTERNS):
                    findings.append(Finding(
                        id="SQLI-ERR-001",
                        title=f"SQL injection (error-based) in parameter '{param}'",
                        severity=Severity.HIGH,
                        category="sqli_error",
                        evidence={"parameter": param, "payload": payload, "url": target, "response_snippet": body[:200]},
                        remediation="Use parameterized queries / prepared statements; never concatenate user input into SQL",
                        target_url=target,
                        confidence=0.9,
                    ))
                    break

                # Time-based detection (only for SLEEP payloads)
                if "SLEEP" in payload.upper() and baseline_time is not None:
                    if elapsed - baseline_time > self.time_threshold:
                        findings.append(Finding(
                            id="SQLI-TIME-001",
                            title=f"SQL injection (time-based) in parameter '{param}'",
                            severity=Severity.HIGH,
                            category="sqli_time",
                            evidence={"parameter": param, "payload": payload, "baseline_seconds": baseline_time, "elapsed_seconds": elapsed, "url": target},
                            remediation="Use parameterized queries / prepared statements; disable stacked queries and delay functions",
                            target_url=target,
                            confidence=0.8,
                        ))
                        break

        return findings

    def _request(self, session, target, params):
        parsed = urlparse(target)
        new_query = urlencode(params, doseq=True)
        new_url = urlunparse((parsed.scheme, parsed.netloc, parsed.path, parsed.params, new_query, parsed.fragment))
        try:
            resp = session.get(new_url, timeout=self.timeout)
            elapsed = resp.elapsed.total_seconds() if hasattr(resp, "elapsed") else 0.0
            return elapsed, resp.text
        except Exception:
            return None, None

    def _request_time(self, session, target, params, param, payload):
        elapsed, _ = self._request(session, target, params)
        return elapsed
