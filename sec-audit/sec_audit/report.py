"""Report generator for security audit findings."""

import json
from typing import List
from rich.console import Console
from rich.table import Table
from .store import FindingStore
from .types import Finding, Severity

# Mapping from category to human-readable description for the "checked" table
CATEGORY_DESCRIPTIONS = {
    "browser_logs": "Browser console/page/network log analysis",
    "sqli": "SQL injection (error-based and time-based)",
    "xss": "Reflected XSS detection",
    "headers": "Security headers (CSP, HSTS, X-Frame-Options, etc.)",
    "misc": "Exposed sensitive files (.git, .env, phpinfo, etc.)",
    "cmd_injection": "Command injection via shell metacharacters",
    "path_traversal": "Directory traversal via ../ sequences",
    "nosql_injection": "NoSQL injection patterns",
    "xxe": "XML External Entity injection",
    "ssrf": "Server-Side Request Forgery",
    "csrf": "Missing anti-CSRF tokens on forms",
    "open_redirect": "Open redirect vulnerabilities",
    "clickjacking": "Missing frame protection (X-Frame-Options)",
    "cors": "CORS misconfiguration",
    "stored_xss_dom_xss": "Stored XSS and DOM-based XSS",
    "ssti": "Server-Side Template Injection",
    "idor": "Broken Access Control / IDOR",
    "jwt": "JWT vulnerabilities (none algorithm, expired tokens)",
    "graphql": "GraphQL introspection and batching",
    "http_request_smuggling": "HTTP Request Smuggling (CL.TE/TE.CL)",
    "file_upload": "Malicious file extensions and double extensions",
    "cache_poisoning": "Web cache poisoning and deception",
    "sensitive_data_exposure": "PII, credit cards, API keys in responses",
    "ldap_injection": "LDAP injection via special characters",
    "authentication": "Login pages, default credentials, session flags",
    "ssl_tls": "Expired certificates, weak protocols, weak ciphers",
    "subdomain_takeover": "Dangling DNS CNAME takeover",
    "race_condition": "TOCTOU via concurrent request inconsistency",
    "business_logic": "Price manipulation, ID enumeration",
    "dos": "XML bomb/entity expansion, upload size limits",
    "weak_password": "Weak/used admin passwords",
    "admin_panel_reachable": "Admin panels accessible without auth",
    "used_password": "Commonly used/leaked admin passwords",
}

# Explanation of how each category can be exploited
EXPLOIT_DESCRIPTIONS = {
    "browser_logs": "Attacker reads browser console logs to extract CSP violations, mixed content warnings, insecure requests, or exposed secrets (API keys) visible in DevTools.",
    "sqli": "Attacker injects SQL commands through input fields to read, modify, or delete database contents, bypass authentication, or escalate privileges.",
    "xss": "Attacker injects malicious JavaScript into pages viewed by other users, stealing session cookies, redirecting users, or defacing the site.",
    "headers": "Missing security headers allow browsers to load content insecurely, enabling clickjacking, MIME sniffing, referrer leakage, and protocol downgrade attacks.",
    "misc": "Exposed .git, .env, or phpinfo() files reveal source code, environment variables, server configuration, and sensitive configuration details.",
    "cmd_injection": "Attacker executes arbitrary OS commands on the server through vulnerable input fields, leading to full server compromise.",
    "path_traversal": "Attacker reads arbitrary files on the server (e.g., /etc/passwd, application source code) by manipulating file path parameters.",
    "nosql_injection": "Attacker bypasses authentication or extracts data from NoSQL databases (MongoDB, etc.) using injected query operators.",
    "xxe": "Attacker reads local files, performs SSRF, or causes denial of service by injecting malicious XML entities.",
    "ssrf": "Attacker forces the server to make requests to internal services (metadata endpoints, localhost ports) that should not be accessible externally.",
    "csrf": "Attacker tricks a victim's browser into submitting unwanted actions on a site where they are authenticated, changing data without their consent.",
    "open_redirect": "Attacker crafts malicious links that redirect users to phishing sites after passing through your trusted domain.",
    "clickjacking": "Attacker overlays your site in a transparent iframe, tricking users into clicking unintended actions (like, follow, delete).",
    "cors": "Attacker's website can read sensitive data from your API responses if the browser allows cross-origin requests with credentials.",
    "stored_xss_dom_xss": "Attacker stores malicious JavaScript in your database (stored XSS) or manipulates client-side DOM (DOM XSS) to attack other users.",
    "ssti": "Attacker injects template expressions that execute on the server, leading to remote code execution or data exfiltration.",
    "idor": "Attacker accesses other users' data by guessing or modifying resource IDs in URLs (e.g., changing ?id=1 to ?id=2).",
    "jwt": "Attacker forges tokens with 'none' algorithm or uses expired tokens to bypass authentication and impersonate users.",
    "graphql": "Attacker introspects your GraphQL schema to discover hidden fields, or uses batching to bypass rate limits.",
    "http_request_smuggling": "Attacker smuggles requests through HTTP/1.1 parsing discrepancies, causing request hijacking or cache poisoning.",
    "file_upload": "Attacker uploads malicious files (.php, .asp) to execute code on the server, or uses double extensions to bypass filters.",
    "cache_poisoning": "Attacker poisons CDN/proxy caches with malicious content served to other users, or bypasses cache keys to access unauthorized data.",
    "sensitive_data_exposure": "Attacker extracts SSNs, credit cards, emails, phone numbers, or API keys directly from HTML/JS responses.",
    "ldap_injection": "Attacker bypasses LDAP authentication or extracts directory information by injecting LDAP special characters.",
    "authentication": "Attacker identifies login pages, tries default credentials, or steals session cookies via XSS due to missing HttpOnly flag.",
    "ssl_tls": "Attacker performs man-in-the-middle attacks due to expired certificates, weak protocols, or weak ciphers.",
    "subdomain_takeover": "Attacker claims a dangling DNS CNAME pointing to an unclaimed service, hosting malicious content under your domain.",
    "race_condition": "Attacker exploits timing windows between check and act operations to perform unauthorized actions (double-spend, TOCTOU).",
    "business_logic": "Attacker manipulates prices to zero/negative or enumerates IDs to access other users' orders, accounts, or products.",
    "dos": "Attacker sends XML bombs or oversized file uploads to consume server resources and cause denial of service.",
    "weak_password": "Attacker logs into admin accounts using common or default passwords (admin/admin, admin/password, etc.).",
    "admin_panel_reachable": "Attacker accesses admin panels without authentication, potentially gaining full administrative control.",
    "used_password": "Attacker uses commonly used or leaked passwords to compromise admin accounts through credential stuffing.",
}

# Remediation advice for each category
REMEDIATION_DESCRIPTIONS = {
    "browser_logs": "Review and sanitize browser console output; remove secrets from client-side code; fix CSP violations and serve all resources over HTTPS.",
    "sqli": "Use parameterized queries / prepared statements; never concatenate user input into SQL; apply input validation and least-privilege database accounts.",
    "xss": "Encode all user-supplied input before rendering; implement a strict Content-Security-Policy; use modern frameworks with auto-escaping.",
    "headers": "Add missing security headers: Content-Security-Policy, Strict-Transport-Security, X-Frame-Options, X-Content-Type-Options, Referrer-Policy; set Secure/HttpOnly/SameSite on cookies.",
    "misc": "Restrict access to .git, .env, phpinfo(), server-status, and other sensitive files; remove them from production or block via web server config.",
    "cmd_injection": "Never pass user input to shell commands; use allowlists and safe APIs; sanitize and validate all input.",
    "path_traversal": "Validate and canonicalize file paths; reject '..' sequences; serve files only from a designated, read-only directory.",
    "nosql_injection": "Use parameterized NoSQL queries; sanitize user input; avoid direct object construction from user-supplied data.",
    "xxe": "Disable external entity resolution in XML parsers; use simpler data formats like JSON; keep XML libraries updated.",
    "ssrf": "Validate and allowlist outbound URLs; block private IP ranges (10.x, 172.16-31.x, 192.168.x, localhost); disable HTTP redirects to internal services.",
    "csrf": "Add anti-CSRF tokens to all state-changing forms; validate Origin/Referer headers; use SameSite cookie attributes.",
    "open_redirect": "Validate redirect URLs against an allowlist; use relative paths or mapped identifiers instead of raw URLs.",
    "clickjacking": "Add X-Frame-Options: DENY or SAMEORIGIN; implement CSP frame-ancestors directive.",
    "cors": "Restrict Access-Control-Allow-Origin to specific trusted origins; avoid wildcard (*) for sensitive endpoints.",
    "stored_xss_dom_xss": "Sanitize all user-generated content before storage and rendering; use textContent instead of innerHTML; implement CSP.",
    "ssti": "Never render user input inside template expressions; use logic-less templates; sandbox template rendering.",
    "idor": "Implement authorization checks on every resource request; use opaque, non-sequential IDs; enforce rate limiting.",
    "jwt": "Require RS256 or HS256 signatures; reject 'none' algorithm; implement token expiration and refresh rotation.",
    "graphql": "Disable introspection in production; implement rate limiting and query complexity limits; restrict access to GraphQL endpoint.",
    "http_request_smuggling": "Use HTTP/2 exclusively; ensure front-end and back-end agree on Content-Length/Transfer-Encoding handling; normalize headers.",
    "file_upload": "Validate file extensions strictly; store uploads outside the web root; scan for malware; serve uploads with Content-Disposition: attachment.",
    "cache_poisoning": "Add Cache-Control headers; use 'private' or 'no-store' for sensitive responses; include all relevant query parameters in cache keys.",
    "sensitive_data_exposure": "Remove sensitive data from response bodies; mask or redact PII; never return API keys or secrets to the client.",
    "ldap_injection": "Escape LDAP special characters in user input; use parameterized LDAP queries; validate input against allowlists.",
    "authentication": "Use HTTPS for all login pages; implement CSRF protection; enforce strong password policy; add HttpOnly and SameSite flags to session cookies.",
    "ssl_tls": "Renew expired certificates; disable SSLv2/v3 and TLS 1.0/1.1; disable weak ciphers (RC4, DES, 3DES); use TLS 1.2+.",
    "subdomain_takeover": "Remove dangling DNS CNAME records pointing to unclaimed external services; claim or reconfigure the service.",
    "race_condition": "Implement proper synchronization; use atomic operations and database transactions for state-changing endpoints.",
    "business_logic": "Validate prices server-side (reject zero/negative); implement authorization checks; use opaque IDs; enforce rate limiting.",
    "dos": "Disable external entity resolution in XML parsers; limit XML depth/size; implement file upload size limits; scan uploads for malware.",
    "weak_password": "Enforce strong password policy; block commonly used passwords; implement account lockout; require multi-factor authentication.",
    "admin_panel_reachable": "Restrict admin panel access with authentication; bind to internal network; add IP allowlisting; require MFA.",
    "used_password": "Force password change on first login; block leaked/common passwords; implement multi-factor authentication; monitor for credential stuffing.",
}


class ReportGenerator:
    def __init__(self, store: FindingStore) -> None:
        self.store = store

    def generate(self, format: str = "text") -> str:
        if format == "json":
            return self._json()
        if format == "md":
            return self._md()
        return self._text()

    def _json(self) -> str:
        findings = [f.model_dump() for f in self.store.all()]
        return json.dumps({"findings": findings, "count": len(findings)}, indent=2)

    def _text(self) -> str:
        console = Console()
        findings = self.store.all()
        if not findings:
            return "No findings."
        table = Table(title="Security Audit Findings")
        table.add_column("Severity", style="bold")
        table.add_column("Category")
        table.add_column("Title")
        table.add_column("Target")
        sev_style = {
            Severity.CRITICAL: "red",
            Severity.HIGH: "orange3",
            Severity.MEDIUM: "yellow",
            Severity.LOW: "green",
        }
        for f in findings:
            table.add_row(
                f.severity.value,
                f.category,
                f.title,
                f.target_url,
                style=sev_style.get(f.severity, "white"),
            )
        with console.capture() as capture:
            console.print(table)
        return capture.get()

    def _md(self) -> str:
        findings = self.store.all()
        all_categories = CATEGORY_DESCRIPTIONS.keys()

        # Build checked/passed table
        checked_rows = []
        for cat in sorted(all_categories):
            cat_findings = [f for f in findings if f.category == cat]
            passed = len(cat_findings) == 0
            checked_rows.append(f"| {CATEGORY_DESCRIPTIONS[cat]} | {'PASS' if passed else f'FAIL ({len(cat_findings)} finding(s))'} |")

        lines: List[str] = []
        lines.append("# Security Audit Report\n")
        lines.append("## 1. Audit Summary (Checked vs Passed)\n")
        lines.append("| Checked | Passed |")
        lines.append("|---------|--------|")
        lines.extend(checked_rows)
        lines.append("")

        # Build detailed findings table
        if findings:
            lines.append("## 2. Detailed Findings\n")
            lines.append("| Problem | Explain | How it can be used | How it can be fixed |")
            lines.append("|---------|---------|--------------------|---------------------|")
            for f in findings:
                # Build a readable explain string from evidence dict
                ev = f.evidence if isinstance(f.evidence, dict) else {}
                explain_parts = []
                for key, val in ev.items():
                    if key in ("target", "url", "evidence"):
                        continue
                    if isinstance(val, (str, int, float, bool)):
                        explain_parts.append(f"{key}: {val}")
                    elif isinstance(val, dict):
                        explain_parts.append(f"{key}: {json.dumps(val)[:100]}")
                    elif isinstance(val, list):
                        explain_parts.append(f"{key}: {len(val)} item(s)")
                if not explain_parts:
                    explain_parts.append(str(f.evidence)[:200])
                explain = "; ".join(explain_parts)

                exploit = EXPLOIT_DESCRIPTIONS.get(f.category, "Exploitation depends on the specific context and implementation.")
                fix = f.remediation or REMEDIATION_DESCRIPTIONS.get(f.category, "Review and apply appropriate security controls for this category.")
                # Escape pipes in content for markdown table safety
                title = f.title.replace("|", "\\|")
                expl = explain.replace("|", "\\|")
                exp = exploit.replace("|", "\\|")
                fx = fix.replace("|", "\\|")
                lines.append(f"| {title} | {expl} | {exp} | {fx} |")
            lines.append("")
        else:
            lines.append("## 2. Detailed Findings\n")
            lines.append("No security findings detected.\n")

        return "\n".join(lines)
