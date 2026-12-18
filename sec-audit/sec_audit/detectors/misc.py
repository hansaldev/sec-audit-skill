"""Miscellaneous exposure detector."""

from typing import List
import requests
from sec_audit.types import Finding, Severity, Detector

EXPOSED_PATHS = [
    (".git/", "Exposed .git directory", Severity.HIGH, "Restrict access to .git directory"),
    (".env", "Exposed .env file", Severity.HIGH, "Restrict access to .env file; never commit secrets"),
    ("phpinfo.php", "Exposed phpinfo() page", Severity.HIGH, "Remove phpinfo() from production"),
    ("server-status", "Exposed server-status page", Severity.MEDIUM, "Restrict access to server-status"),
    ("wp-config.php", "Exposed wp-config.php", Severity.HIGH, "Restrict access to wp-config.php"),
    (".htaccess", "Exposed .htaccess file", Severity.LOW, "Ensure .htaccess is not directly accessible"),
]


class MiscDetector(Detector):
    """Checks for exposed sensitive files and directories."""

    def __init__(self, timeout: int = 10) -> None:
        self.timeout = timeout

    def scan(self, target: str) -> List[Finding]:
        findings: List[Finding] = []
        from urllib.parse import urlparse
        parsed = urlparse(target)
        base = f"{parsed.scheme}://{parsed.netloc}"
        for path, title, severity, remediation in EXPOSED_PATHS:
            url = base.rstrip("/") + "/" + path
            try:
                resp = requests.get(url, timeout=self.timeout)
                if resp.status_code == 200:
                    findings.append(Finding(
                        id=f"MISC-{path.strip('/').replace('/', '_').upper()}-001",
                        title=title,
                        severity=severity,
                        category="exposure",
                        evidence={"url": url, "status_code": resp.status_code},
                        remediation=remediation,
                        target_url=target,
                        confidence=0.8,
                    ))
            except Exception:
                pass
        return findings
