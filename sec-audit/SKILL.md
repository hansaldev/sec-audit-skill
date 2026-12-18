---
name: sec-audit
description: Comprehensive security audit CLI that scans web applications for SQL injection, XSS, browser log anomalies, security headers, exposed files, command injection, path traversal, NoSQL injection, XXE, SSRF, CSRF, open redirect, clickjacking, CORS misconfiguration, stored/DOM-based XSS, server-side template injection, IDOR/broken access control, JWT vulnerabilities, GraphQL vulnerabilities, HTTP request smuggling, file upload vulnerabilities, cache poisoning, sensitive data exposure, LDAP injection, authentication weaknesses, weak/used admin passwords, reachable admin panels, SSL/TLS misconfigurations, subdomain takeover, race conditions, business logic flaws, and DoS vectors. Produces prioritized remediation reports in JSON or text format. Use when you need to run a comprehensive security audit against a target URL.
---

# sec-audit — Comprehensive Security Audit CLI

## Usage

```
sec-audit audit --target <url> [--include <cats>] [--exclude <cats>] [--format json|text] [--output <file>] [--loop <n>]
```

## Detector categories (33 total)

| Category | What it checks |
|----------|---------------|
| `browser_logs` | CSP violations, mixed content, insecure HTTP requests, dangerous JS, exposed secrets in browser logs |
| `sqli` | Error-based and time-based SQL injection |
| `xss` | Reflected XSS, missing Content-Security-Policy header |
| `headers` | Missing security headers (CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy), cookie flags |
| `misc` | Exposed .git, .env, phpinfo(), server-status, wp-config.php, .htaccess |
| `cmd_injection` | Command injection via shell metacharacters |
| `path_traversal` | Directory traversal via `../` sequences |
| `nosql_injection` | NoSQL injection patterns (`$gt`, `$ne`) |
| `xxe` | XML External Entity injection |
| `ssrf` | Server-Side Request Forgery |
| `csrf` | Missing anti-CSRF tokens on forms |
| `open_redirect` | Open redirect vulnerabilities |
| `clickjacking` | Missing frame protection (X-Frame-Options, CSP frame-ancestors) |
| `cors` | CORS misconfiguration (wildcard origin `*` or reflected evil origin) |
| `stored_xss_dom_xss` | Stored XSS, DOM-based XSS (innerHTML, eval, document.write sinks) |
| `ssti` | Server-Side Template Injection (Jinja2, Twig, Smarty, Velocity, Freemarker, Mako, ASP, ColdFusion, EL, Handlebars) |
| `idor` | Broken Access Control / IDOR via predictable resource IDs |
| `jwt` | JWT vulnerabilities: `none` algorithm, expired tokens |
| `graphql` | GraphQL introspection enabled, query batching |
| `http_request_smuggling` | CL.TE and TE.CL smuggling discrepancies |
| `file_upload` | Malicious file extensions, double extension uploads |
| `cache_poisoning` | Missing Cache-Control, public caching without restrictions, cache key vulnerabilities |
| `sensitive_data_exposure` | SSN, credit cards, emails, phone numbers, IP addresses, API keys exposed in response bodies |
| `ldap_injection` | LDAP injection via special characters (`*`, `|`, `)`, `%00`) |
| `authentication` | Login pages, default/weak credentials, session cookie flags (HttpOnly, SameSite) |
| `ssl_tls` | Expired certificates, weak protocols (SSLv2/v3, TLS 1.0/1.1), weak ciphers (RC4, DES, 3DES) |
| `subdomain_takeover` | Dangling DNS CNAME pointing to unclaimed external services |
| `race_condition` | TOCTOU via concurrent request inconsistency |
| `business_logic` | Price manipulation (zero/negative), ID enumeration |
| `dos` | XML bomb/entity expansion, unrestricted file upload endpoints |
| `weak_password` | Weak/used admin passwords against login endpoints |
| `admin_panel_reachable` | Admin panels accessible without authentication |
| `used_password` | Commonly used/leaked admin passwords |

## Severity levels

- `critical` — Command injection, XXE, SSRF, SSTI, JWT none algorithm, exposed API keys/secrets, weak/default credentials, weak/used admin passwords
- `high` — SQLi, XSS (reflected/stored/DOM), IDOR, LDAP injection, HTTP request smuggling, file upload, sensitive data (SSN/credit card), expired SSL cert, weak SSL protocol, subdomain takeover, price manipulation, admin panel reachable without auth, used/common passwords
- `medium` — Missing security headers, CSRF, clickjacking, CORS, GraphQL introspection, cache poisoning missing header, exposed PII patterns, weak SSL cipher, race condition, ID enumeration
- `low` — Informational issues, cache key vulnerabilities, GraphQL batching, public caching, login page detection, unrestricted file upload

## Examples

```bash
sec-audit audit https://example.com
sec-audit audit https://example.com --include xss,sqli,headers --format json
sec-audit audit https://example.com --loop 3 --output report.json
sec-audit audit https://example.com --exclude misc,cors,cache_poisoning
```
