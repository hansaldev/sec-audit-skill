"""Browser log collector and analyzer detector."""

import re
from typing import List
from playwright.sync_api import sync_playwright
from sec_audit.types import Finding, Severity, Detector


class BrowserLogDetector(Detector):
    """Captures browser console/page/network logs and flags security issues."""

    SECRET_PATTERNS = [
        re.compile(r"api[_-]?key[\"']?\s*[:=]\s*[\"'][A-Za-z0-9_-]{8,}[\"']", re.I),
        re.compile(r"sk-[A-Za-z0-9]{20,}", re.I),
        re.compile(r"AKIA[0-9A-Z]{16}", re.I),
    ]

    def scan(self, target: str) -> List[Finding]:
        findings: List[Finding] = []
        messages: List[str] = []

        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            page = browser.new_page()

            def on_console(msg):
                messages.append(f"[console:{msg.type}] {msg.text}")

            def on_pageerror(exc):
                messages.append(f"[pageerror] {exc}")

            def on_requestfailed(req):
                messages.append(f"[requestfailed] {req.url} {req.failure}")

            page.on("console", on_console)
            page.on("pageerror", on_pageerror)
            page.on("requestfailed", on_requestfailed)

            try:
                page.goto(target, wait_until="domcontentloaded", timeout=15000)
                page.wait_for_timeout(2000)
            except Exception:
                pass
            finally:
                browser.close()

        findings.extend(self._analyze(target, messages))
        return findings

    def _analyze(self, target: str, messages: List[str]) -> List[Finding]:
        findings: List[Finding] = []
        for msg in messages:
            lower = msg.lower()

            if "content-security-policy" in lower or "csp" in lower:
                findings.append(Finding(
                    id="BROWSER-CSP-001",
                    title="Content Security Policy violation detected in browser logs",
                    severity=Severity.HIGH,
                    category="csp_violation",
                    evidence={"message": msg, "target": target},
                    remediation="Review and fix CSP policy to avoid violations; ensure all resources are loaded from trusted sources",
                    target_url=target,
                    confidence=0.85,
                ))
            elif "mixed content" in lower:
                findings.append(Finding(
                    id="BROWSER-MIXED-001",
                    title="Mixed content warning detected",
                    severity=Severity.MEDIUM,
                    category="mixed_content",
                    evidence={"message": msg, "target": target},
                    remediation="Serve all resources over HTTPS to avoid mixed content warnings",
                    target_url=target,
                    confidence=0.9,
                ))
            elif "http://" in lower and "https" not in lower:
                findings.append(Finding(
                    id="BROWSER-INSECURE-001",
                    title="Insecure HTTP request detected in browser logs",
                    severity=Severity.LOW,
                    category="insecure_request",
                    evidence={"message": msg, "target": target},
                    remediation="Upgrade all resource requests to HTTPS",
                    target_url=target,
                    confidence=0.7,
                ))
            elif "eval(" in lower or "document.write" in lower:
                findings.append(Finding(
                    id="BROWSER-JS-001",
                    title="Potentially dangerous JavaScript detected",
                    severity=Severity.MEDIUM,
                    category="dangerous_js",
                    evidence={"message": msg, "target": target},
                    remediation="Avoid eval() and document.write(); use safer alternatives",
                    target_url=target,
                    confidence=0.75,
                ))

            for pattern in self.SECRET_PATTERNS:
                if pattern.search(msg):
                    findings.append(Finding(
                        id="BROWSER-SECRET-001",
                        title="Potential secret exposed in browser logs",
                        severity=Severity.HIGH,
                        category="exposed_secret",
                        evidence={"message": msg, "target": target},
                        remediation="Remove secrets from client-side code; use environment variables and backend storage",
                        target_url=target,
                        confidence=0.8,
                    ))
                    break

        return findings
