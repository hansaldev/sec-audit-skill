"""Security headers detector."""

from typing import List
import requests
from sec_audit.types import Finding, Severity, Detector

REQUIRED_HEADERS = {
    "content-security-policy": ("Missing Content-Security-Policy header", Severity.HIGH,
                                "Add a strict Content-Security-Policy header"),
    "strict-transport-security": ("Missing Strict-Transport-Security header", Severity.HIGH,
                                  "Add HSTS header to enforce HTTPS"),
    "x-frame-options": ("Missing X-Frame-Options header", Severity.MEDIUM,
                        "Add X-Frame-Options or CSP frame-ancestors to prevent clickjacking"),
    "x-content-type-options": ("Missing X-Content-Type-Options header", Severity.MEDIUM,
                               "Add X-Content-Type-Options: nosniff"),
    "referrer-policy": ("Missing Referrer-Policy header", Severity.LOW,
                        "Add Referrer-Policy header"),
}


class HeaderDetector(Detector):
    """Checks for missing or misconfigured security headers."""

    def __init__(self, timeout: int = 10) -> None:
        self.timeout = timeout

    def scan(self, target: str) -> List[Finding]:
        findings: List[Finding] = []
        try:
            resp = requests.get(target, timeout=self.timeout)
            headers = {k.lower(): v for k, v in resp.headers.items()}
            for header, (title, severity, remediation) in REQUIRED_HEADERS.items():
                if header not in headers:
                    findings.append(Finding(
                        id=f"HDR-{header.upper()}-001",
                        title=title,
                        severity=severity,
                        category="missing_header",
                        evidence={"header": header, "target": target},
                        remediation=remediation,
                        target_url=target,
                        confidence=0.9,
                    ))
            # Cookie flags
            set_cookie = headers.get("set-cookie", "")
            if set_cookie:
                if "secure" not in set_cookie.lower():
                    findings.append(Finding(
                        id="HDR-COOKIE-001",
                        title="Cookie missing Secure flag",
                        severity=Severity.MEDIUM,
                        category="missing_header",
                        evidence={"target": target},
                        remediation="Add Secure flag to all session cookies",
                        target_url=target,
                        confidence=0.85,
                    ))
                if "httponly" not in set_cookie.lower():
                    findings.append(Finding(
                        id="HDR-COOKIE-002",
                        title="Cookie missing HttpOnly flag",
                        severity=Severity.MEDIUM,
                        category="missing_header",
                        evidence={"target": target},
                        remediation="Add HttpOnly flag to all session cookies",
                        target_url=target,
                        confidence=0.85,
                    ))
        except Exception:
            pass
        return findings
