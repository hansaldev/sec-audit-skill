"""XSS detector for reflected XSS and weak CSP."""

import re
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
from typing import List
import requests
from sec_audit.types import Finding, Severity, Detector

XSS_PAYLOADS = [
    '<script>alert(1)</script>',
    '"><img src=x onerror=alert(1)>',
    "javascript:alert(1)",
    '<svg onload=alert(1)>',
]

REFLECTED_PATTERN = re.compile(re.escape("<script>alert(1)</script>"), re.I)


class XSSDetector(Detector):
    """Detects reflected XSS and missing/weak Content-Security-Policy."""

    def __init__(self, timeout: int = 10) -> None:
        self.timeout = timeout

    def scan(self, target: str) -> List[Finding]:
        findings: List[Finding] = []
        parsed = urlparse(target)
        params = parse_qs(parsed.query)

        session = requests.Session()

        for param in params:
            for payload in XSS_PAYLOADS:
                mod_params = {k: (v if k != param else [payload]) for k, v in params.items()}
                elapsed, body = self._request(session, target, mod_params)
                if body and REFLECTED_PATTERN.search(body):
                    findings.append(Finding(
                        id="XSS-REFLECTED-001",
                        title=f"Reflected XSS in parameter '{param}'",
                        severity=Severity.HIGH,
                        category="xss",
                        evidence={"parameter": param, "payload": payload, "url": target, "response_snippet": body[:200]},
                        remediation="Encode all user-supplied input before rendering; implement Content-Security-Policy",
                        target_url=target,
                        confidence=0.9,
                    ))
                    break

        # Check for missing CSP header
        try:
            resp = session.get(target, timeout=self.timeout)
            csp = resp.headers.get("Content-Security-Policy", "")
            if not csp:
                findings.append(Finding(
                    id="XSS-CSP-001",
                    title="Missing Content-Security-Policy header",
                    severity=Severity.MEDIUM,
                    category="xss",
                    evidence={"target": target, "headers": dict(resp.headers) if hasattr(resp.headers, "items") else {}},
                    remediation="Add a strict Content-Security-Policy header to mitigate XSS",
                    target_url=target,
                    confidence=0.9,
                ))
        except Exception:
            pass

        return findings

    def _request(self, session, target, params):
        parsed = urlparse(target)
        new_query = urlencode(params, doseq=True)
        new_url = urlunparse((parsed.scheme, parsed.netloc, parsed.path, parsed.params, new_query, parsed.fragment))
        try:
            resp = session.get(new_url, timeout=self.timeout)
            return resp.elapsed.total_seconds() if hasattr(resp, "elapsed") else 0.0, resp.text
        except Exception:
            return None, None
