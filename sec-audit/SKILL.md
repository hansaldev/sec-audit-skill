---
name: sec-audit
description: Comprehensive security audit CLI that scans web applications for SQL injection, XSS, browser log anomalies, security headers, exposed files, command injection, path traversal, NoSQL injection, XXE, SSRF, CSRF, open redirect, clickjacking, and CORS misconfiguration. Produces prioritized remediation reports in JSON or text format. Use when you need to run a comprehensive security audit against a target URL.
---

# sec-audit — Comprehensive Security Audit CLI

## Usage

```
sec-audit audit --target <url> [--include <cats>] [--exclude <cats>] [--format json|text] [--output <file>] [--loop <n>]
```

## Detector categories

- `browser_logs` — CSP violations, mixed content, insecure requests, exposed secrets
- `sqli` — Error-based and time-based SQL injection
- `xss` — Reflected XSS, missing CSP header
- `headers` — Missing security headers (CSP, HSTS, X-Frame-Options, etc.), cookie flags
- `misc` — Exposed .git, .env, phpinfo, server-status, wp-config, .htaccess
- `cmd_injection` — Command injection via shell metacharacters
- `path_traversal` — Directory traversal via `../` sequences
- `nosql_injection` — NoSQL injection patterns
- `xxe` — XML External Entity injection
- `ssrf` — Server-Side Request Forgery
- `csrf` — Missing anti-CSRF tokens on forms
- `open_redirect` — Open redirect vulnerabilities
- `clickjacking` — Missing frame protection (X-Frame-Options, CSP frame-ancestors)
- `cors` — CORS misconfiguration (wildcard origin)

## Examples

```bash
sec-audit audit https://example.com
sec-audit audit https://example.com --include xss,sqli,headers --format json
sec-audit audit https://example.com --loop 3 --output report.json
sec-audit audit https://example.com --exclude misc,cors
```

## Severity levels

- `critical` — Command injection, XXE, SSRF
- `high` — SQLi, XSS, exposed secrets/files
- `medium` — Missing headers, CSRF, clickjacking, CORS
- `low` — Informational issues
