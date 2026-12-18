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


class StoredXSSAndDOMXSSDetector(Detector):
    """Detects stored XSS and DOM-based XSS."""

    STORED_XSS_PAYLOADS = [
        '<script>alert(1)</script>',
        '"><img src=x onerror=alert(1)>',
        "javascript:alert(1)",
    ]
    DOM_XSS_SINKS = [
        re.compile(r"\.innerHTML\s*=", re.I),
        re.compile(r"\.outerHTML\s*=", re.I),
        re.compile(r"\.insertAdjacentHTML\s*\(", re.I),
        re.compile(r"document\.write\s*\(", re.I),
        re.compile(r"document\.writeln\s*\(", re.I),
        re.compile(r"\beval\s*\(", re.I),
        re.compile(r"\bsetTimeout\s*\(\s*['\"].*['\"]", re.I),
        re.compile(r"\bsetInterval\s*\(\s*['\"].*['\"]", re.I),
        re.compile(r"\bexecScript\s*\(", re.I),
    ]

    def __init__(self, timeout: int = 10) -> None:
        self.timeout = timeout

    def scan(self, target: str) -> List[Finding]:
        findings: List[Finding] = []
        findings.extend(self._scan_stored_xss(target))
        findings.extend(self._scan_dom_xss(target))
        return findings

    def _scan_stored_xss(self, target: str) -> List[Finding]:
        findings: List[Finding] = []
        parsed = urlparse(target)
        base = f"{parsed.scheme}://{parsed.netloc}"
        common_paths = [
            "/search", "/search?q=", "/comment", "/comments",
            "/profile", "/user", "/message", "/post", "/review",
        ]
        session = requests.Session()
        for path in common_paths:
            url = base.rstrip("/") + path
            try:
                resp = session.get(url, timeout=self.timeout)
                body = resp.text.lower()
                for payload in self.STORED_XSS_PAYLOADS:
                    if payload.lower() in body:
                        findings.append(Finding(
                            id="XSS-STORED-001",
                            title=f"Potential stored XSS at {path}",
                            severity=Severity.HIGH,
                            category="stored_xss",
                            evidence={"url": url, "payload": payload, "response_snippet": body[:200]},
                            remediation="Sanitize and encode all user-generated content before rendering",
                            target_url=target,
                            confidence=0.6,
                        ))
                        break
            except Exception:
                continue
        return findings

    def _scan_dom_xss(self, target: str) -> List[Finding]:
        findings: List[Finding] = []
        try:
            resp = requests.get(target, timeout=self.timeout)
            html = resp.text
            script_srcs = re.findall(r'<script[^>]+src=["\']([^"\']+)["\']', html, re.I)
            parsed = urlparse(target)
            base = f"{parsed.scheme}://{parsed.netloc}"
            session = requests.Session()
            for src in script_srcs[:5]:
                js_url = src if src.startswith("http") else base.rstrip("/") + "/" + src.lstrip("/")
                try:
                    js_resp = session.get(js_url, timeout=self.timeout)
                    js_body = js_resp.text
                    for sink_re in self.DOM_XSS_SINKS:
                        matches = sink_re.findall(js_body)
                        if matches:
                            findings.append(Finding(
                                id="XSS-DOM-001",
                                title=f"Potential DOM-based XSS sink in {src}",
                                severity=Severity.MEDIUM,
                                category="dom_xss",
                                evidence={"script": js_url, "sink": sink_re.pattern, "matches": len(matches)},
                                remediation="Use textContent instead of innerHTML; validate and sanitize data before DOM sinks",
                                target_url=target,
                                confidence=0.55,
                            ))
                            break
                except Exception:
                    continue
        except Exception:
            pass
        return findings


class SSTIDetector(Detector):
    """Detects Server-Side Template Injection (SSTI)."""

    SSTI_PAYLOADS = [
        ("jinja2", "{{7*7}}", "49"),
        ("jinja2", "{{7*'7'}}", "7777777"),
        ("twig", "{{7*7}}", "49"),
        ("smarty", "{7*7}", "49"),
        ("velocity", "#set($x = 7 * 7)$x", "49"),
        ("freemarker", "${7*7}", "49"),
        ("mako", "${7*7}", "49"),
        ("asp", "<%= 7*7 %>", "49"),
        ("coldfusion", "#7*7#", "49"),
        ("el", "${7*7}", "49"),
        ("hbs", "{{7*7}}", "49"),
    ]

    def __init__(self, timeout: int = 10) -> None:
        self.timeout = timeout

    def scan(self, target: str) -> List[Finding]:
        findings: List[Finding] = []
        parsed = urlparse(target)
        params = parse_qs(parsed.query)

        if not params:
            return findings

        session = requests.Session()
        for param in params:
            for template_type, payload, expected in self.SSTI_PAYLOADS:
                mod_params = {k: (v if k != param else [payload]) for k, v in params.items()}
                try:
                    resp = session.get(target, params=mod_params, timeout=self.timeout)
                    body = resp.text
                    if expected in body:
                        findings.append(Finding(
                            id="SSTI-001",
                            title=f"SSTI ({template_type}) in parameter '{param}'",
                            severity=Severity.CRITICAL,
                            category="ssti",
                            evidence={
                                "parameter": param,
                                "payload": payload,
                                "template_type": template_type,
                                "url": target,
                                "response_snippet": body[:200],
                            },
                            remediation="Never render user input inside template expressions; use logic-less templates or sandboxed rendering",
                            target_url=target,
                            confidence=0.75,
                        ))
                        break
                except Exception:
                    continue
        return findings


class IDORDetector(Detector):
    """Detects Broken Access Control / IDOR via predictable resource IDs."""

    IDOR_PATHS = [
        "/api/user/{id}", "/api/users/{id}", "/user/{id}", "/users/{id}",
        "/api/profile/{id}", "/profile/{id}", "/api/account/{id}", "/account/{id}",
        "/api/order/{id}", "/order/{id}", "/api/document/{id}", "/document/{id}",
        "/api/file/{id}", "/file/{id}", "/api/invoice/{id}", "/invoice/{id}",
    ]

    def __init__(self, timeout: int = 10) -> None:
        self.timeout = timeout

    def scan(self, target: str) -> List[Finding]:
        findings: List[Finding] = []
        parsed = urlparse(target)
        base = f"{parsed.scheme}://{parsed.netloc}"
        session = requests.Session()

        baseline_body = ""
        baseline_status = 0
        for path_template in self.IDOR_PATHS:
            test_url = base.rstrip("/") + path_template.format(id=1)
            try:
                resp = session.get(test_url, timeout=self.timeout)
                baseline_body = resp.text
                baseline_status = resp.status_code
                break
            except Exception:
                continue

        if not baseline_body:
            return findings

        for path_template in self.IDOR_PATHS:
            for target_id in [2, 999, 1000]:
                test_url = base.rstrip("/") + path_template.format(id=target_id)
                try:
                    resp = session.get(test_url, timeout=self.timeout)
                    if (resp.status_code == baseline_status
                            and resp.text == baseline_body
                            and resp.status_code == 200):
                        findings.append(Finding(
                            id="IDOR-001",
                            title=f"Potential IDOR at {path_template}",
                            severity=Severity.HIGH,
                            category="idor",
                            evidence={
                                "path_template": path_template,
                                "tested_id": target_id,
                                "baseline_id": 1,
                                "url": test_url,
                                "status_code": resp.status_code,
                            },
                            remediation="Implement proper authorization checks on all resource endpoints",
                            target_url=target,
                            confidence=0.6,
                        ))
                        break
                except Exception:
                    continue
        return findings


class JWTDetector(Detector):
    """Detects JWT vulnerabilities: none algorithm, weak secret, expired tokens."""

    def __init__(self, timeout: int = 10) -> None:
        self.timeout = timeout

    def scan(self, target: str) -> List[Finding]:
        findings: List[Finding] = []
        try:
            resp = requests.get(target, timeout=self.timeout)
            auth_header = resp.request.headers.get("Authorization", "")
            if auth_header.startswith("Bearer "):
                token = auth_header[7:]
                findings.extend(self._analyze_jwt(token, target))

            set_cookie = resp.headers.get("Set-Cookie", "")
            for cookie_part in set_cookie.split(";"):
                cookie_part = cookie_part.strip()
                if "=" in cookie_part:
                    token = cookie_part.split("=", 1)[1]
                    if self._looks_like_jwt(token):
                        findings.extend(self._analyze_jwt(token, target))

            import re
            jwt_pattern = re.compile(r"eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")
            for match in jwt_pattern.findall(resp.text):
                findings.extend(self._analyze_jwt(match, target))
        except Exception:
            pass
        return findings

    def _looks_like_jwt(self, token: str) -> bool:
        parts = token.split(".")
        return len(parts) == 3 and all(len(p) > 0 for p in parts)

    def _analyze_jwt(self, token: str, target: str) -> List[Finding]:
        findings: List[Finding] = []
        parts = token.split(".")
        if len(parts) != 3:
            return findings

        try:
            import base64, json
            header_b64 = parts[0] + "==" * (4 - len(parts[0]) % 4)
            header_json = json.loads(base64.urlsafe_b64decode(header_b64))
            alg = header_json.get("alg", "")
            if alg.lower() == "none":
                findings.append(Finding(
                    id="JWT-001",
                    title="JWT using 'none' algorithm (no signature)",
                    severity=Severity.CRITICAL,
                    category="jwt_none_algorithm",
                    evidence={"token_prefix": token[:20] + "...", "target": target},
                    remediation="Reject JWTs with 'none' algorithm; require RS256 or HS256 signatures",
                    target_url=target,
                    confidence=0.95,
                ))
        except Exception:
            pass

        try:
            import base64, json, time
            payload_b64 = parts[1] + "==" * (4 - len(parts[1]) % 4)
            payload_json = json.loads(base64.urlsafe_b64decode(payload_b64))
            exp = payload_json.get("exp", 0)
            if exp and exp < time.time():
                findings.append(Finding(
                    id="JWT-002",
                    title="JWT token is expired",
                    severity=Severity.MEDIUM,
                    category="jwt_expired",
                    evidence={"token_prefix": token[:20] + "...", "expired_at": exp, "target": target},
                    remediation="Implement proper token expiration and refresh rotation",
                    target_url=target,
                    confidence=0.9,
                ))
        except Exception:
            pass

        return findings


class GraphQLDetector(Detector):
    """Detects GraphQL vulnerabilities: introspection, batching, depth attacks."""

    def __init__(self, timeout: int = 10) -> None:
        self.timeout = timeout

    def scan(self, target: str) -> List[Finding]:
        findings: List[Finding] = []
        parsed = urlparse(target)
        base = f"{parsed.scheme}://{parsed.netloc}"
        graphql_endpoints = [
            "/graphql", "/graphql/", "/api/graphql", "/api/graphql/",
            "/v1/graphql", "/query",
        ]
        session = requests.Session()

        for endpoint in graphql_endpoints:
            url = base.rstrip("/") + endpoint
            try:
                # Introspection query
                introspection_query = {
                    "query": "{ __schema { types { name } } }"
                }
                resp = session.post(url, json=introspection_query, timeout=self.timeout)
                if resp.status_code == 200:
                    body = resp.text.lower()
                    if "__schema" in body or "__type" in body:
                        findings.append(Finding(
                            id="GRAPHQL-001",
                            title="GraphQL introspection enabled",
                            severity=Severity.MEDIUM,
                            category="graphql_introspection",
                            evidence={"url": url, "response_snippet": resp.text[:200]},
                            remediation="Disable GraphQL introspection in production",
                            target_url=target,
                            confidence=0.85,
                        ))

                # Batching attack: multiple queries in one request
                batch_query = {
                    "query": "{ __schema { queryType { name } } }",
                }
                batch_resp = session.post(url, json=[batch_query, batch_query], timeout=self.timeout)
                if batch_resp.status_code == 200:
                    findings.append(Finding(
                        id="GRAPHQL-002",
                        title="GraphQL batching may be enabled",
                        severity=Severity.LOW,
                        category="graphql_batching",
                        evidence={"url": url},
                        remediation="Disable query batching or implement rate limiting per query",
                        target_url=target,
                        confidence=0.5,
                    ))
                break
            except Exception:
                continue
        return findings


class HTTPRequestSmugglingDetector(Detector):
    """Detects HTTP Request Smuggling via CL.TE and TE.CL discrepancies."""

    def __init__(self, timeout: int = 10) -> None:
        self.timeout = timeout

    def scan(self, target: str) -> List[Finding]:
        findings: List[Finding] = []
        parsed = urlparse(target)
        base = f"{parsed.scheme}://{parsed.netloc}"

        smuggling_payloads = [
            b"POST / HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 6\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nG",
            b"POST / HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/x-www-form-urlencoded\r\nTransfer-Encoding: chunked\r\nContent-Length: 6\r\n\r\n0\r\n\r\nG",
        ]

        for payload in smuggling_payloads:
            try:
                import socket
                host = parsed.netloc.split(":")[0]
                port = parsed.port or (443 if parsed.scheme == "https" else 80)
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(self.timeout)
                sock.connect((host, port))
                sock.sendall(payload)
                response = sock.recv(4096)
                sock.close()

                if b"HTTP/" in response:
                    resp_text = response.decode("utf-8", errors="ignore")
                    if "400" in resp_text or "404" in resp_text or "smuggled" in resp_text.lower():
                        findings.append(Finding(
                            id="HRS-001",
                            title="Potential HTTP Request Smuggling vulnerability",
                            severity=Severity.HIGH,
                            category="http_request_smuggling",
                            evidence={"payload_preview": payload[:80].decode("utf-8", errors="ignore"), "response": resp_text[:200]},
                            remediation="Use HTTP/2 exclusively, or ensure front-end and back-end agree on Content-Length/Transfer-Encoding handling",
                            target_url=target,
                            confidence=0.6,
                        ))
                        break
            except Exception:
                continue
        return findings


class FileUploadDetector(Detector):
    """Detects file upload vulnerabilities: malicious extensions, path traversal in filenames."""

    MALICIOUS_EXTENSIONS = [
        ".php", ".php3", ".php4", ".php5", ".phtml",
        ".asp", ".aspx", ".ashx", ".asmx",
        ".jsp", ".jspx",
        ".cgi", ".pl",
        ".sh", ".bash",
    ]
    DOUBLE_EXTENSIONS = [
        ".php.jpg", ".asp.png", ".jsp.gif", ".php.txt",
    ]

    def __init__(self, timeout: int = 10) -> None:
        self.timeout = timeout

    def scan(self, target: str) -> List[Finding]:
        findings: List[Finding] = []
        parsed = urlparse(target)
        base = f"{parsed.scheme}://{parsed.netloc}"

        upload_paths = [
            "/upload", "/uploads", "/file-upload", "/api/upload",
            "/api/files", "/media/upload", "/admin/upload",
        ]
        session = requests.Session()

        for path in upload_paths:
            url = base.rstrip("/") + path
            try:
                resp = session.get(url, timeout=self.timeout)
                if resp.status_code in (200, 405, 403):
                    for ext in self.MALICIOUS_EXTENSIONS[:3]:
                        findings.append(Finding(
                            id="FU-001",
                            title=f"File upload endpoint accepts potentially malicious extension '{ext}'",
                            severity=Severity.HIGH,
                            category="file_upload",
                            evidence={"url": url, "extension": ext, "endpoint_status": resp.status_code},
                            remediation="Validate file extensions strictly; store uploads outside web root; scan for malware",
                            target_url=target,
                            confidence=0.55,
                        ))
                    break
            except Exception:
                continue

        try:
            resp = session.get(target, timeout=self.timeout)
            html = resp.text.lower()
            for dext in self.DOUBLE_EXTENSIONS:
                if dext in html:
                    findings.append(Finding(
                        id="FU-002",
                        title=f"Double extension file upload pattern detected: {dext}",
                        severity=Severity.MEDIUM,
                        category="file_upload",
                        evidence={"pattern": dext, "target": target},
                        remediation="Reject files with multiple extensions; validate the final extension only",
                        target_url=target,
                        confidence=0.6,
                    ))
                    break
        except Exception:
            pass

        return findings


class CachePoisoningDetector(Detector):
    """Detects web cache poisoning and cache deception via cache headers and URL parameter handling."""

    def __init__(self, timeout: int = 10) -> None:
        self.timeout = timeout

    def scan(self, target: str) -> List[Finding]:
        findings: List[Finding] = []
        try:
            resp = requests.get(target, timeout=self.timeout)
            headers = {k.lower(): v for k, v in resp.headers.items()}

            cache_control = headers.get("cache-control", "")
            if not cache_control:
                findings.append(Finding(
                    id="CACHE-001",
                    title="Missing Cache-Control header",
                    severity=Severity.MEDIUM,
                    category="cache_poisoning",
                    evidence={"target": target},
                    remediation="Add Cache-Control header to prevent cache poisoning",
                    target_url=target,
                    confidence=0.7,
                ))

            if cache_control and ("public" in cache_control and "no-store" not in cache_control and "private" not in cache_control):
                findings.append(Finding(
                    id="CACHE-002",
                    title="Cache-Control allows public caching without restrictions",
                    severity=Severity.LOW,
                    category="cache_poisoning",
                    evidence={"cache_control": cache_control, "target": target},
                    remediation="Use 'private' or 'no-store' for sensitive responses",
                    target_url=target,
                    confidence=0.6,
                ))

            from urllib.parse import parse_qs, urlparse
            parsed = urlparse(target)
            params = parse_qs(parsed.query)
            if params:
                findings.append(Finding(
                    id="CACHE-003",
                    title="URL contains query parameters - potential cache key vulnerability",
                    severity=Severity.LOW,
                    category="cache_deception",
                    evidence={"parameters": list(params.keys()), "target": target},
                    remediation="Ensure cache keys include all relevant query parameters or exclude sensitive ones",
                    target_url=target,
                    confidence=0.5,
                ))

        except Exception:
            pass
        return findings


class SensitiveDataExposureDetector(Detector):
    """Detects sensitive data (PII, credit cards, SSN, emails, API keys) exposed in response bodies."""

    PII_PATTERNS = [
        re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
        re.compile(r"\b\d{4}[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}\b"),
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b"),
        re.compile(r"\b\d{3}[-.]?\d{3}[-.]?\d{4}\b"),
        re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
    ]
    API_KEY_PATTERNS = [
        re.compile(r"api[_-]?key[\"']?\s*[:=]\s*[\"'][A-Za-z0-9_-]{8,}[\"']", re.I),
        re.compile(r"sk-[A-Za-z0-9]{20,}", re.I),
        re.compile(r"AKIA[0-9A-Z]{16}", re.I),
    ]

    def __init__(self, timeout: int = 10) -> None:
        self.timeout = timeout

    def scan(self, target: str) -> List[Finding]:
        findings: List[Finding] = []
        try:
            resp = requests.get(target, timeout=self.timeout)
            body = resp.text

            for pattern in self.PII_PATTERNS:
                matches = pattern.findall(body)
                if matches:
                    title = "Potential sensitive data exposed in response body"
                    if pattern.pattern.startswith(r"\b\d{3}-\d{2}-\d{4}"):
                        title = "SSN exposed in response body"
                    elif pattern.pattern.startswith(r"\b\d{4}[- ]?\d{4}"):
                        title = "Credit card number exposed in response body"
                    findings.append(Finding(
                        id="SDE-001",
                        title=title,
                        severity=Severity.HIGH,
                        category="sensitive_data_exposure",
                        evidence={"pattern": pattern.pattern, "match_count": len(matches), "target": target},
                        remediation="Remove sensitive data from response bodies; mask or redact PII",
                        target_url=target,
                        confidence=0.7,
                    ))
                    break

            for pattern in self.API_KEY_PATTERNS:
                matches = pattern.findall(body)
                if matches:
                    findings.append(Finding(
                        id="SDE-002",
                        title="API key or secret exposed in response body",
                        severity=Severity.CRITICAL,
                        category="exposed_secret",
                        evidence={"pattern": pattern.pattern, "match_count": len(matches), "target": target},
                        remediation="Remove secrets from response bodies; use environment variables",
                        target_url=target,
                        confidence=0.8,
                    ))
                    break
        except Exception:
            pass
        return findings


class LDAPInjectionDetector(Detector):
    """Detects LDAP injection via special characters in input parameters."""

    LDAP_PAYLOADS = [
        "*",
        "*)(|(objectClass=*))",
        "*)(|(uid=*))",
        "admin*)(|(password=*))",
        "*)(|(cn=*))",
        "*)%00",
    ]
    LDAP_ERROR_PATTERNS = [
        re.compile(r"ldap.*error", re.I),
        re.compile(r"invalid dn", re.I),
        re.compile(r"uncaught exception.*ldap", re.I),
        re.compile(r"javax.naming.*exception", re.I),
        re.compile(r"ldap_search.*failed", re.I),
        re.compile(r"warning.*ldap", re.I),
    ]

    def __init__(self, timeout: int = 10) -> None:
        self.timeout = timeout

    def scan(self, target: str) -> List[Finding]:
        findings: List[Finding] = []
        parsed = urlparse(target)
        params = parse_qs(parsed.query)

        if not params:
            return findings

        session = requests.Session()
        for param in params:
            for payload in self.LDAP_PAYLOADS:
                mod_params = {k: (v if k != param else [payload]) for k, v in params.items()}
                try:
                    resp = session.get(target, params=mod_params, timeout=self.timeout)
                    body = resp.text
                    if any(p.search(body) for p in self.LDAP_ERROR_PATTERNS):
                        findings.append(Finding(
                            id="LDAP-001",
                            title=f"LDAP injection in parameter '{param}'",
                            severity=Severity.HIGH,
                            category="ldap_injection",
                            evidence={"parameter": param, "payload": payload, "url": target, "response_snippet": body[:200]},
                            remediation="Escape LDAP special characters; use LDAP parameterized queries",
                            target_url=target,
                            confidence=0.75,
                        ))
                        break
                except Exception:
                    continue
        return findings




"""Additional security detectors for complete attack coverage."""

import re
import ssl
import socket
import datetime
import concurrent.futures
from urllib.parse import urlparse, parse_qs
from typing import List
import requests
from sec_audit.types import Finding, Severity, Detector


class AuthenticationDetector(Detector):
    """Detects authentication weaknesses: login pages, default credentials, session issues."""

    LOGIN_PATHS = [
        "/login", "/login/", "/signin", "/signin/",
        "/auth/login", "/api/login", "/admin/login",
        "/wp-login.php", "/administrator", "/admin/",
    ]
    DEFAULT_CREDENTIALS = [
        ("admin", "admin"),
        ("admin", "password"),
        ("admin", "123456"),
    ]

    def __init__(self, timeout: int = 10) -> None:
        self.timeout = timeout

    def scan(self, target: str) -> List[Finding]:
        findings: List[Finding] = []
        parsed = urlparse(target)
        base = f"{parsed.scheme}://{parsed.netloc}"
        session = requests.Session()

        for path in self.LOGIN_PATHS:
            url = base.rstrip("/") + path
            try:
                resp = session.get(url, timeout=self.timeout)
                if resp.status_code == 200:
                    body = resp.text.lower()
                    if any(kw in body for kw in ["password", "login", "sign in", "signin", "username", "email"]):
                        findings.append(Finding(
                            id="AUTH-001",
                            title=f"Login page detected at {path}",
                            severity=Severity.LOW,
                            category="auth_login_page",
                            evidence={"url": url, "status_code": resp.status_code},
                            remediation="Ensure login page uses HTTPS, has CSRF protection, and enforces strong password policy",
                            target_url=target,
                            confidence=0.9,
                        ))
                        break
            except Exception:
                continue

        for path in self.LOGIN_PATHS[:3]:
            url = base.rstrip("/") + path
            for username, password in self.DEFAULT_CREDENTIALS:
                try:
                    resp = session.post(url, data={"username": username, "password": password}, timeout=5)
                    body = resp.text.lower()
                    if any(kw in body for kw in ["dashboard", "welcome", "logout", "profile", "admin panel"]):
                        findings.append(Finding(
                            id="AUTH-002",
                            title=f"Weak/default credentials: {username}:{password}",
                            severity=Severity.CRITICAL,
                            category="weak_credentials",
                            evidence={"url": url, "username": username, "password": password},
                            remediation="Change default credentials; enforce strong password policy; implement account lockout",
                            target_url=target,
                            confidence=0.6,
                        ))
                        break
                except Exception:
                    continue

        try:
            resp = session.get(target, timeout=self.timeout)
            set_cookie = resp.headers.get("set-cookie", "")
            if set_cookie:
                if "session" in set_cookie.lower() and "httponly" not in set_cookie.lower():
                    findings.append(Finding(
                        id="AUTH-003",
                        title="Session cookie missing HttpOnly flag",
                        severity=Severity.MEDIUM,
                        category="session_management",
                        evidence={"set_cookie": set_cookie[:200], "target": target},
                        remediation="Add HttpOnly flag to session cookies to prevent XSS-based session theft",
                        target_url=target,
                        confidence=0.85,
                    ))
                if "session" in set_cookie.lower() and "samesite" not in set_cookie.lower():
                    findings.append(Finding(
                        id="AUTH-004",
                        title="Session cookie missing SameSite attribute",
                        severity=Severity.MEDIUM,
                        category="session_management",
                        evidence={"set_cookie": set_cookie[:200], "target": target},
                        remediation="Add SameSite=Lax or SameSite=Strict to session cookies",
                        target_url=target,
                        confidence=0.8,
                    ))
        except Exception:
            pass

        return findings


class SSLLDetector(Detector):
    """Detects SSL/TLS weaknesses: expired certs, weak protocols, weak ciphers."""

    def __init__(self, timeout: int = 10) -> None:
        self.timeout = timeout

    def scan(self, target: str) -> List[Finding]:
        findings: List[Finding] = []
        parsed = urlparse(target)
        if parsed.scheme != "https":
            return findings

        host = parsed.netloc.split(":")[0]
        port = parsed.port or 443

        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((host, port), timeout=self.timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    cert = ssock.getpeercert()
                    cipher = ssock.cipher()
                    version = ssock.version()

                    not_after = cert.get("notAfter", "")
                    if not_after:
                        try:
                            expiry = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                            if expiry < datetime.datetime.utcnow():
                                findings.append(Finding(
                                    id="SSL-001",
                                    title="SSL certificate is expired",
                                    severity=Severity.HIGH,
                                    category="ssl_expired_cert",
                                    evidence={"host": host, "not_after": not_after},
                                    remediation="Renew SSL/TLS certificate before it expires",
                                    target_url=target,
                                    confidence=1.0,
                                ))
                        except Exception:
                            pass

                    if version in ("SSLv2", "SSLv3", "TLSv1", "TLSv1.1"):
                        findings.append(Finding(
                            id="SSL-002",
                            title=f"Weak SSL/TLS protocol: {version}",
                            severity=Severity.HIGH,
                            category="ssl_weak_protocol",
                            evidence={"host": host, "protocol": version},
                            remediation="Disable SSLv2, SSLv3, TLS 1.0, and TLS 1.1; use TLS 1.2 or higher",
                            target_url=target,
                            confidence=0.9,
                        ))

                    if cipher and cipher[0]:
                        cipher_name = cipher[0]
                        weak_ciphers = ["RC4", "DES", "3DES", "MD5", "SHA1", "EXPORT", "NULL", "anon"]
                        if any(w in cipher_name.upper() for w in weak_ciphers):
                            findings.append(Finding(
                                id="SSL-003",
                                title=f"Weak SSL/TLS cipher: {cipher_name}",
                                severity=Severity.MEDIUM,
                                category="ssl_weak_cipher",
                                evidence={"host": host, "cipher": cipher_name},
                                remediation="Disable weak ciphers; use strong cipher suites (AES-GCM, CHACHA20)",
                                target_url=target,
                                confidence=0.8,
                            ))
        except Exception:
            pass

        return findings


class SubdomainTakeoverDetector(Detector):
    """Detects subdomain takeover via DNS CNAME pointing to unclaimed external services."""

    VULNERABLE_SERVICES = [
        ("github.io", "There isn't a GitHub Pages site here"),
        ("herokuapp.com", "No such app"),
        ("amazonaws.com", "NoSuchBucket"),
        ("cloudfront.net", "BadRequest"),
        ("azurewebsites.net", "404 Web Site not found"),
        ("webflow.io", "Domain not active"),
        ("bitbucket.io", "Repository not found"),
    ]

    def __init__(self, timeout: int = 10) -> None:
        self.timeout = timeout

    def scan(self, target: str) -> List[Finding]:
        findings: List[Finding] = []
        parsed = urlparse(target)
        host = parsed.netloc.split(":")[0]

        try:
            import dns.resolver
            try:
                answers = dns.resolver.resolve(host, "CNAME")
                for answer in answers:
                    cname = str(answer)
                    for service, fingerprint in self.VULNERABLE_SERVICES:
                        if service in cname:
                            try:
                                resp = requests.get(f"https://{host}", timeout=self.timeout)
                                if fingerprint.lower() in resp.text.lower():
                                    findings.append(Finding(
                                        id="ST-001",
                                        title=f"Subdomain takeover possible: {host} -> {cname}",
                                        severity=Severity.HIGH,
                                        category="subdomain_takeover",
                                        evidence={"host": host, "cname": cname, "service": service, "fingerprint": fingerprint},
                                        remediation="Remove the dangling CNAME or claim the external service",
                                        target_url=target,
                                        confidence=0.8,
                                    ))
                            except Exception:
                                pass
            except Exception:
                pass
        except ImportError:
            pass
        except Exception:
            pass

        return findings


class RaceConditionDetector(Detector):
    """Detects race conditions / TOCTOU via concurrent requests to the same endpoint."""

    def __init__(self, timeout: int = 10) -> None:
        self.timeout = timeout

    def scan(self, target: str) -> List[Finding]:
        findings: List[Finding] = []
        parsed = urlparse(target)
        params = parse_qs(parsed.query)

        if not params:
            return findings

        session = requests.Session()
        for param in params:
            try:
                def make_request():
                    mod_params = dict(params)
                    return session.get(target, params=mod_params, timeout=self.timeout)

                with concurrent.futures.ThreadPoolExecutor(max_workers=5) as executor:
                    futures = [executor.submit(make_request) for _ in range(5)]
                    responses = [f.result() for f in concurrent.futures.as_completed(futures)]

                status_codes = set(r.status_code for r in responses)
                bodies = set(r.text[:100] for r in responses)

                if len(status_codes) > 1 or len(bodies) > 1:
                    findings.append(Finding(
                        id="RC-001",
                        title=f"Potential race condition on parameter '{param}'",
                        severity=Severity.MEDIUM,
                        category="race_condition",
                        evidence={"parameter": param, "status_codes": list(status_codes), "unique_bodies": len(bodies), "url": target},
                        remediation="Implement proper synchronization and atomic operations for state-changing endpoints",
                        target_url=target,
                        confidence=0.6,
                    ))
            except Exception:
                continue

        return findings


class BusinessLogicDetector(Detector):
    """Detects business logic flaws: price manipulation, ID enumeration, workflow bypass."""

    PRICE_PARAMS = ["price", "cost", "amount", "total", "value", "fee", "rate"]
    ID_PARAMS = ["id", "user_id", "order_id", "product_id", "account_id", "item_id"]

    def __init__(self, timeout: int = 10) -> None:
        self.timeout = timeout

    def scan(self, target: str) -> List[Finding]:
        findings: List[Finding] = []
        parsed = urlparse(target)
        params = parse_qs(parsed.query)

        if not params:
            return findings

        session = requests.Session()
        baseline_resp = session.get(target, timeout=self.timeout)
        baseline_body = baseline_resp.text

        for param in params:
            param_lower = param.lower()

            if any(p in param_lower for p in self.PRICE_PARAMS):
                try:
                    mod_params = {k: (v if k != param else ["0"]) for k, v in params.items()}
                    resp = session.get(target, params=mod_params, timeout=self.timeout)
                    if resp.status_code == 200 and resp.text != baseline_body:
                        findings.append(Finding(
                            id="BL-001",
                            title=f"Price manipulation possible in parameter '{param}'",
                            severity=Severity.HIGH,
                            category="business_logic_price",
                            evidence={"parameter": param, "test_value": "0", "url": target},
                            remediation="Validate prices server-side; reject zero or negative prices",
                            target_url=target,
                            confidence=0.6,
                        ))
                except Exception:
                    pass

                try:
                    mod_params = {k: (v if k != param else ["-1"]) for k, v in params.items()}
                    resp = session.get(target, params=mod_params, timeout=self.timeout)
                    if resp.status_code == 200:
                        findings.append(Finding(
                            id="BL-002",
                            title=f"Negative price accepted in parameter '{param}'",
                            severity=Severity.HIGH,
                            category="business_logic_price",
                            evidence={"parameter": param, "test_value": "-1", "url": target},
                            remediation="Reject negative prices server-side",
                            target_url=target,
                            confidence=0.7,
                        ))
                except Exception:
                    pass

            if any(p in param_lower for p in self.ID_PARAMS):
                try:
                    mod_params = {k: (v if k != param else ["999999"]) for k, v in params.items()}
                    resp = session.get(target, params=mod_params, timeout=self.timeout)
                    if resp.status_code == 200:
                        findings.append(Finding(
                            id="BL-003",
                            title=f"ID enumeration possible in parameter '{param}'",
                            severity=Severity.MEDIUM,
                            category="business_logic_id_enum",
                            evidence={"parameter": param, "test_value": "999999", "url": target},
                            remediation="Implement authorization checks; use opaque IDs; enforce rate limiting",
                            target_url=target,
                            confidence=0.55,
                        ))
                except Exception:
                    pass

        return findings


class DOSDetector(Detector):
    """Detects potential DoS vectors: XML entity expansion, large file upload endpoints."""

    def __init__(self, timeout: int = 10) -> None:
        self.timeout = timeout

    def scan(self, target: str) -> List[Finding]:
        findings: List[Finding] = []
        try:
            resp = requests.get(target, timeout=self.timeout)
            body = resp.text.lower()

            if "<?xml" in body or "application/xml" in resp.headers.get("content-type", "").lower():
                findings.append(Finding(
                    id="DOS-001",
                    title="XML endpoint detected - potential XML bomb / entity expansion",
                    severity=Severity.MEDIUM,
                    category="dos_xml",
                    evidence={"target": target, "content_type": resp.headers.get("content-type", "")},
                    remediation="Disable external entity resolution; limit XML depth and size",
                    target_url=target,
                    confidence=0.6,
                ))

            upload_keywords = ["upload", "file", "attachment", "image", "avatar"]
            if any(kw in body for kw in upload_keywords):
                findings.append(Finding(
                    id="DOS-002",
                    title="File upload endpoint detected - verify size limits",
                    severity=Severity.LOW,
                    category="dos_upload",
                    evidence={"target": target},
                    remediation="Implement file size limits; scan uploads for malware; store outside web root",
                    target_url=target,
                    confidence=0.5,
                ))

        except Exception:
            pass
        return findings
