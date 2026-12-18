"""Expanded attack detectors: command injection, path traversal, NoSQL, XXE, SSRF, auth, client-side."""

import re
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
from typing import List
import requests
from sec_audit.types import Finding, Severity, Detector

CMDI_PAYLOADS = ["; cat /etc/passwd", "| whoami", "&& dir"]
PATH_TRAVERSAL_PAYLOADS = ["../../../etc/passwd", "..\\..\\..\\windows\\win.ini"]
NOSQL_PAYLOADS = ['{"$gt": ""}', '{"$ne": null}']
XXE_PAYLOADS = ['<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>']
SSRF_PAYLOADS = ["http://169.254.169.254/latest/meta-data/", "http://localhost:22"]
CSRF_CHECK = "missing anti-CSRF token"
OPEN_REDIRECT_PAYLOADS = ["//evil.com", "https://evil.com"]


class CommandInjectionDetector(Detector):
    def scan(self, target: str) -> List[Finding]:
        findings: List[Finding] = []
        parsed = urlparse(target)
        params = parse_qs(parsed.query)
        if not params:
            return findings
        session = requests.Session()
        for param in params:
            for payload in CMDI_PAYLOADS:
                mod = {k: (v if k != param else [payload]) for k, v in params.items()}
                try:
                    resp = session.get(target, params=mod, timeout=10)
                    body = resp.text.lower()
                    if any(k in body for k in ["root:", "bin/bash", "volume serial", "windows directory"]):
                        findings.append(Finding(
                            id="CMDI-001",
                            title=f"Command injection in parameter '{param}'",
                            severity=Severity.CRITICAL,
                            category="command_injection",
                            evidence={"parameter": param, "payload": payload, "url": target},
                            remediation="Never pass user input to shell commands; use allowlists and safe APIs",
                            target_url=target,
                            confidence=0.75,
                        ))
                        break
                except Exception:
                    continue
        return findings


class PathTraversalDetector(Detector):
    def scan(self, target: str) -> List[Finding]:
        findings: List[Finding] = []
        parsed = urlparse(target)
        params = parse_qs(parsed.query)
        if not params:
            return findings
        session = requests.Session()
        for param in params:
            for payload in PATH_TRAVERSAL_PAYLOADS:
                mod = {k: (v if k != param else [payload]) for k, v in params.items()}
                try:
                    resp = session.get(target, params=mod, timeout=10)
                    body = resp.text.lower()
                    if any(k in body for k in ["root:", "[fonts]", "[extensions]"]):
                        findings.append(Finding(
                            id="PT-001",
                            title=f"Path traversal in parameter '{param}'",
                            severity=Severity.HIGH,
                            category="path_traversal",
                            evidence={"parameter": param, "payload": payload, "url": target},
                            remediation="Validate and canonicalize file paths; reject '..' sequences",
                            target_url=target,
                            confidence=0.8,
                        ))
                        break
                except Exception:
                    continue
        return findings


class NoSQLInjectionDetector(Detector):
    def scan(self, target: str) -> List[Finding]:
        findings: List[Finding] = []
        parsed = urlparse(target)
        params = parse_qs(parsed.query)
        if not params:
            return findings
        session = requests.Session()
        for param in params:
            for payload in NOSQL_PAYLOADS:
                mod = {k: (v if k != param else [payload]) for k, v in params.items()}
                try:
                    resp = session.get(target, params=mod, timeout=10)
                    body = resp.text.lower()
                    if any(k in body for k in ["error", "exception", "stack trace"]):
                        findings.append(Finding(
                            id="NOSQL-001",
                            title=f"Potential NoSQL injection in parameter '{param}'",
                            severity=Severity.HIGH,
                            category="nosql_injection",
                            evidence={"parameter": param, "payload": payload, "url": target},
                            remediation="Use parameterized NoSQL queries; sanitize all user input",
                            target_url=target,
                            confidence=0.6,
                        ))
                        break
                except Exception:
                    continue
        return findings


class XXEDetector(Detector):
    def scan(self, target: str) -> List[Finding]:
        findings: List[Finding] = []
        session = requests.Session()
        for payload in XXE_PAYLOADS:
            try:
                resp = session.post(target, data=payload, headers={"Content-Type": "application/xml"}, timeout=10)
                body = resp.text.lower()
                if any(k in body for k in ["root:", "root:x:"]):
                    findings.append(Finding(
                        id="XXE-001",
                        title="XXE injection via XML input",
                        severity=Severity.CRITICAL,
                        category="xxe",
                        evidence={"payload": payload, "url": target},
                        remediation="Disable external entity resolution in XML parsers",
                        target_url=target,
                        confidence=0.7,
                    ))
                    break
            except Exception:
                continue
        return findings


class SSRFDetector(Detector):
    def scan(self, target: str) -> List[Finding]:
        findings: List[Finding] = []
        parsed = urlparse(target)
        params = parse_qs(parsed.query)
        if not params:
            return findings
        session = requests.Session()
        for param in params:
            for payload in SSRF_PAYLOADS:
                mod = {k: (v if k != param else [payload]) for k, v in params.items()}
                try:
                    resp = session.get(target, params=mod, timeout=5)
                    body = resp.text.lower()
                    if any(k in body for k in ["ami-id", "instance-id", "placement", "ssh-rsa"]):
                        findings.append(Finding(
                            id="SSRF-001",
                            title=f"SSRF in parameter '{param}'",
                            severity=Severity.CRITICAL,
                            category="ssrf",
                            evidence={"parameter": param, "payload": payload, "url": target},
                            remediation="Validate and allowlist outbound URLs; block private IP ranges",
                            target_url=target,
                            confidence=0.7,
                        ))
                        break
                except Exception:
                    continue
        return findings


class CSRFDetector(Detector):
    def scan(self, target: str) -> List[Finding]:
        findings: List[Finding] = []
        try:
            resp = requests.get(target, timeout=10)
            html = resp.text.lower()
            has_form = "<form" in html
            has_csrf = "csrf" in html or "xsrf" in html or "csrftoken" in html
            if has_form and not has_csrf:
                findings.append(Finding(
                    id="CSRF-001",
                    title="Form without anti-CSRF token detected",
                    severity=Severity.MEDIUM,
                    category="csrf",
                    evidence={"target": target},
                    remediation="Add anti-CSRF tokens to all state-changing forms",
                    target_url=target,
                    confidence=0.6,
                ))
        except Exception:
            pass
        return findings


class OpenRedirectDetector(Detector):
    def scan(self, target: str) -> List[Finding]:
        findings: List[Finding] = []
        parsed = urlparse(target)
        params = parse_qs(parsed.query)
        if not params:
            return findings
        session = requests.Session()
        for param in params:
            for payload in OPEN_REDIRECT_PAYLOADS:
                mod = {k: (v if k != param else [payload]) for k, v in params.items()}
                try:
                    resp = session.get(target, params=mod, timeout=10, allow_redirects=False)
                    loc = resp.headers.get("Location", "")
                    if "evil.com" in loc:
                        findings.append(Finding(
                            id="OR-001",
                            title=f"Open redirect in parameter '{param}'",
                            severity=Severity.MEDIUM,
                            category="open_redirect",
                            evidence={"parameter": param, "payload": payload, "location": loc, "url": target},
                            remediation="Validate redirect URLs against an allowlist",
                            target_url=target,
                            confidence=0.8,
                        ))
                        break
                except Exception:
                    continue
        return findings


class ClickjackingDetector(Detector):
    def scan(self, target: str) -> List[Finding]:
        findings: List[Finding] = []
        try:
            resp = requests.get(target, timeout=10)
            headers = {k.lower(): v for k, v in resp.headers.items()}
            xfo = headers.get("x-frame-options", "")
            csp = headers.get("content-security-policy", "")
            if not xfo and "frame-ancestors" not in csp.lower():
                findings.append(Finding(
                    id="CJK-001",
                    title="Clickjacking: no frame protection",
                    severity=Severity.MEDIUM,
                    category="clickjacking",
                    evidence={"target": target},
                    remediation="Add X-Frame-Options: DENY or CSP frame-ancestors 'none'",
                    target_url=target,
                    confidence=0.85,
                ))
        except Exception:
            pass
        return findings


class CORSDetector(Detector):
    def scan(self, target: str) -> List[Finding]:
        findings: List[Finding] = []
        try:
            resp = requests.get(target, headers={"Origin": "https://evil.com"}, timeout=10)
            acao = resp.headers.get("Access-Control-Allow-Origin", "")
            if acao == "*" or acao == "https://evil.com":
                findings.append(Finding(
                    id="CORS-001",
                    title="CORS misconfiguration: wildcard or reflected origin",
                    severity=Severity.MEDIUM,
                    category="cors_misconfig",
                    evidence={"target": target, "access_control_allow_origin": acao},
                    remediation="Restrict Access-Control-Allow-Origin to trusted origins only",
                    target_url=target,
                    confidence=0.8,
                ))
        except Exception:
            pass
        return findings
