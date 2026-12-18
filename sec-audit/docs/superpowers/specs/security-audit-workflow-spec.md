# Security Audit Workflow — Spec

## Goal
One CLI command (`sec-audit --target <url>`) that loops through all security detectors (browser logs, SQLi, XSS, headers, misc, command injection, path traversal, NoSQL injection, XXE, SSRF, CSRF, open redirect, clickjacking, CORS) and produces a prioritized remediation report.

## Scope
In scope:
- Reflected XSS detection
- SQL injection (error-based and time-based)
- Browser console/page/network log analysis (CSP violations, mixed content, insecure requests, exposed secrets)
- Security header checks (CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, cookie flags)
- Exposed file/directory detection (.git, .env, phpinfo, server-status, wp-config, .htaccess)
- Command injection, path traversal, NoSQL injection, XXE, SSRF
- CSRF, open redirect, clickjacking, CORS misconfiguration

Out of scope:
- Stored XSS, DOM-based XSS (beyond reflected)
- Broken Access Control / IDOR (requires authenticated scanning)
- SSL/TLS cipher analysis
- Business logic flaws

## Output formats
- JSON: `{"findings": [...], "count": N}`
- Text: Rich-formatted table sorted by severity

## Finding schema
- id, title, severity (low/medium/high/critical), category, evidence (dict), remediation, target_url, confidence (0.0-1.0)

## CLI flags
- `--target` (required)
- `--include` (comma-separated categories)
- `--exclude` (comma-separated categories)
- `--format` (json|text, default text)
- `--output` (file path)
- `--loop` (iterations, default 1)

## Non-functional
- All analysis local; no third-party network calls
- Browser log capture respects same-origin/CSP; no credential harvesting
- Each detector implements `Detector` protocol: `scan(target: str) -> List[Finding]`
