# sec-audit

Comprehensive security audit CLI skill that scans web applications for SQL injection, XSS, browser log anomalies, security headers, exposed files, command injection, path traversal, NoSQL injection, XXE, SSRF, CSRF, open redirect, clickjacking, and CORS misconfiguration. Produces prioritized remediation reports in JSON or text format.

## Usage

```
sec-audit audit --target <url> [--include <cats>] [--exclude <cats>] [--format json|text] [--output <file>] [--loop <n>]
```

## Detector categories

- browser_logs: CSP violations, mixed content, insecure requests, exposed secrets
- sqli: Error-based and time-based SQL injection
- xss: Reflected XSS, missing CSP header
- headers: Missing security headers (CSP, HSTS, X-Frame-Options, etc.)
- misc: Exposed .git, .env, phpinfo, server-status, wp-config, .htaccess
- cmd_injection: Command injection via shell metacharacters
- path_traversal: Directory traversal via ../ sequences
- nosql_injection: NoSQL injection patterns
- xxe: XML External Entity injection
- ssrf: Server-Side Request Forgery
- csrf: Missing anti-CSRF tokens on forms
- open_redirect: Open redirect vulnerabilities
- clickjacking: Missing frame protection
- cors: CORS misconfiguration

## Examples

```bash
sec-audit audit https://example.com
sec-audit audit https://example.com --include xss,sqli,headers --format json
sec-audit audit https://example.com --loop 3 --output report.json
```
