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


class WeakPasswordDetector(Detector):
    """Detects weak/used passwords for admin accounts via common password lists."""

    ADMIN_PATHS = [
        "/admin", "/admin/", "/administrator", "/administrator/",
        "/wp-admin", "/wp-login.php", "/admin/login", "/admin/signin",
        "/auth/admin", "/api/admin/login", "/manage", "/control-panel",
    ]

    COMMON_ADMIN_PASSWORDS = [
        "admin", "admin123", "password", "123456", "root", "toor",
        "administrator", "admin@123", "letmein", "welcome", "admin1",
        "superadmin", "manager", "test", "guest", "qwerty",
    ]

    def __init__(self, timeout: int = 10) -> None:
        self.timeout = timeout

    def scan(self, target: str) -> List[Finding]:
        findings: List[Finding] = []
        parsed = urlparse(target)
        base = f"{parsed.scheme}://{parsed.netloc}"
        session = requests.Session()

        # Find admin login endpoints
        login_endpoints: List[str] = []
        for path in self.ADMIN_PATHS:
            url = base.rstrip("/") + path
            try:
                resp = session.get(url, timeout=self.timeout)
                if resp.status_code == 200:
                    body = resp.text.lower()
                    if any(kw in body for kw in ["password", "login", "sign in", "username", "email"]):
                        login_endpoints.append(url)
                        break  # Found one, no need to check more
            except Exception:
                continue

        # Try common passwords on found endpoints
        for endpoint in login_endpoints[:2]:  # Limit to avoid noise
            for password in self.COMMON_ADMIN_PASSWORDS[:8]:  # Limit password attempts
                try:
                    resp = session.post(endpoint, data={"username": "admin", "password": password}, timeout=5)
                    body = resp.text.lower()
                    # If response indicates successful login (redirect to dashboard, welcome, etc.)
                    if resp.status_code in (200, 302) and any(
                        kw in body for kw in ["dashboard", "welcome", "logout", "profile", "admin panel", "admin dashboard"]
                    ):
                        findings.append(Finding(
                            id="WP-001",
                            title=f"Weak/used admin password: {password}",
                            severity=Severity.CRITICAL,
                            category="weak_password",
                            evidence={"endpoint": endpoint, "username": "admin", "password": password, "status_code": resp.status_code},
                            remediation="Enforce strong password policy; block commonly used passwords; implement account lockout",
                            target_url=target,
                            confidence=0.7,
                        ))
                        break  # Found a working password, stop trying
                except Exception:
                    continue

        return findings


class AdminPanelDetector(Detector):
    """Detects admin panels reachable without authentication."""

    ADMIN_PATHS = [
        "/admin", "/admin/", "/administrator", "/administrator/",
        "/wp-admin", "/wp-login.php", "/admin/login", "/admin/signin",
        "/auth/admin", "/api/admin", "/manage", "/control-panel",
        "/cpanel", "/plesk", "/webmin", "/admincp", "/modx/manager",
    ]

    def __init__(self, timeout: int = 10) -> None:
        self.timeout = timeout

    def scan(self, target: str) -> List[Finding]:
        findings: List[Finding] = []
        parsed = urlparse(target)
        base = f"{parsed.scheme}://{parsed.netloc}"
        session = requests.Session()

        for path in self.ADMIN_PATHS:
            url = base.rstrip("/") + path
            try:
                resp = session.get(url, timeout=self.timeout, allow_redirects=False)
                if resp.status_code == 200:
                    body = resp.text.lower()
                    if any(kw in body for kw in ["dashboard", "admin panel", "administrator", "control panel", "login", "username", "password"]):
                        findings.append(Finding(
                            id="AP-001",
                            title=f"Admin panel reachable without auth: {path}",
                            severity=Severity.HIGH,
                            category="admin_panel_reachable",
                            evidence={"url": url, "status_code": resp.status_code},
                            remediation="Restrict admin panel access with authentication; bind to internal network; add IP allowlisting",
                            target_url=target,
                            confidence=0.85,
                        ))
                        break
                elif resp.status_code in (301, 302, 307, 308):
                    location = resp.headers.get("location", "").lower()
                    if any(kw in location for kw in ["login", "auth", "signin"]):
                        # Redirects to login - properly protected
                        pass
            except Exception:
                continue

        return findings


class UsedPasswordDetector(Detector):
    """Detects commonly used/leaked passwords for admin accounts."""

    USED_PASSWORDS = [
        "password", "123456", "123456789", "12345678", "12345",
        "111111", "123123", "1234567", "qwerty", "abc123",
        "admin", "welcome", "monkey", "dragon", "master",
        "login", "princess", "football", "shadow", "sunshine",
    ]

    def __init__(self, timeout: int = 10) -> None:
        self.timeout = timeout

    def scan(self, target: str) -> List[Finding]:
        findings: List[Finding] = []
        parsed = urlparse(target)
        base = f"{parsed.scheme}://{parsed.netloc}"
        session = requests.Session()

        # Check common login endpoints for used/leaked passwords
        login_paths = ["/admin", "/admin/login", "/wp-admin", "/wp-login.php", "/administrator", "/auth/login"]
        for path in login_paths:
            url = base.rstrip("/") + path
            try:
                resp = session.get(url, timeout=self.timeout)
                if resp.status_code == 200:
                    body = resp.text.lower()
                    if any(kw in body for kw in ["password", "login", "sign in", "username"]):
                        # Try commonly used passwords
                        for password in self.USED_PASSWORDS[:5]:
                            try:
                                resp2 = session.post(url, data={"username": "admin", "password": password}, timeout=5)
                                body2 = resp2.text.lower()
                                if resp2.status_code in (200, 302) and any(
                                    kw in body2 for kw in ["dashboard", "welcome", "logout", "profile", "admin panel"]
                                ):
                                    findings.append(Finding(
                                        id="UP-001",
                                        title=f"Used/common admin password detected: {password}",
                                        severity=Severity.CRITICAL,
                                        category="used_password",
                                        evidence={"endpoint": url, "password": password, "status_code": resp2.status_code},
                                        remediation="Force password change; block leaked/common passwords; implement MFA",
                                        target_url=target,
                                        confidence=0.75,
                                    ))
                                    break
                            except Exception:
                                continue
                        break
            except Exception:
                continue

        return findings

