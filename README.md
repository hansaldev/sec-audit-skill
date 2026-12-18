# sec-audit — Comprehensive Security Audit CLI

A professional security audit CLI that scans a web application end-to-end for
browser log anomalies, SQL injection, XSS, and other common attack vectors,
then produces a prioritized remediation report.

## Installation

```bash
pip install -e .
```

Or install globally:

```bash
pip install .
```

## Usage

Run a full audit against a target URL:

```bash
sec-audit audit https://example.com
```

Run with specific detector categories:

```bash
sec-audit audit https://example.com --include xss,sqli,headers
```

Exclude specific categories:

```bash
sec-audit audit https://example.com --exclude misc,misc
```

Output as JSON:

```bash
sec-audit audit https://example.com --format json
```

Write report to a file:

```bash
sec-audit audit https://example.com --format json --output report.json
```

Run multiple audit iterations:

```bash
sec-audit audit https://example.com --loop 3
```

Show version:

```bash
sec-audit version
```

## Detector categories

| Category | What it checks |
|----------|---------------|
| `browser_logs` | CSP violations, mixed content, insecure requests, dangerous JS, exposed secrets |
| `sqli` | Error-based and time-based SQL injection |
| `xss` | Reflected XSS, missing CSP header |
| `headers` | Missing security headers (CSP, HSTS, X-Frame-Options, etc.), cookie flags |
| `misc` | Exposed .git, .env, phpinfo, server-status, wp-config, .htaccess |
| `cmd_injection` | Command injection via shell metacharacters |
| `path_traversal` | Directory traversal via `../` sequences |
| `nosql_injection` | NoSQL injection patterns |
| `xxe` | XML External Entity injection |
| `ssrf` | Server-Side Request Forgery |
| `csrf` | Missing anti-CSRF tokens on forms |
| `open_redirect` | Open redirect vulnerabilities |
| `clickjacking` | Missing frame protection (X-Frame-Options, CSP frame-ancestors) |
| `cors` | CORS misconfiguration (wildcard origin) |

## Severity levels

- `critical` — Immediate exploitation risk (command injection, XXE, SSRF)
- `high` — High impact (SQLi, XSS, exposed secrets/files)
- `medium` — Moderate risk (missing headers, CSRF, clickjacking, CORS)
- `low` — Informational (missing .htaccess protection, etc.)

## Output example (JSON)

```json
{
  "findings": [
    {
      "id": "XSS-REFLECTED-001",
      "title": "Reflected XSS in parameter 'q'",
      "severity": "high",
      "category": "xss",
      "evidence": {
        "parameter": "q",
        "payload": "<script>alert(1)</script>",
        "url": "https://example.com/search?q=test"
      },
      "remediation": "Encode all user-supplied input before rendering; implement Content-Security-Policy",
      "target_url": "https://example.com/search?q=test",
      "confidence": 0.9
    }
  ],
  "count": 1
}
```

## Development

```bash
# Install dev dependencies
pip install -e ".[dev]"

# Run tests
pytest tests/ -v

# Run a specific test file
pytest tests/test_xss.py -v
```

## License

MIT
