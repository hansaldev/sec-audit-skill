---
name: sec-audit
description: Agent skill for performing comprehensive web application security audits. Guides the agent through 33 detector categories covering injection, XSS, authentication, SSL/TLS, business logic, and more. Produces a markdown report with two tables: (1) Checked vs Passed summary and (2) detailed findings with Problem, Explain, How it can be used, and How it can be fixed columns. Use when the user wants a security audit of a target URL.
---

# sec-audit — Comprehensive Security Audit Skill

## Purpose

This skill guides you through performing a comprehensive security audit of a web application target. You act as the security auditor: you manually probe the target using available tools (browser, HTTP requests, network inspection), evaluate each detector category, and produce a prioritized remediation report in Markdown.

## When to Use

Use this skill when the user asks to:
- Audit a website or web application for security vulnerabilities
- Check a target URL for injection, XSS, authentication, SSL/TLS, or other security issues
- Produce a security audit report with findings and remediation guidance
- Run a security check on `http://clikvo.text/` or any other URL

## Skill Structure

You must produce a Markdown report with exactly two sections:

### Section 1: Audit Summary (Checked vs Passed Table)

List all 33 detector categories. For each, mark **PASS** if no finding was detected, or **FAIL (N finding(s))** if one or more issues were found.

| Checked | Passed |
|---------|--------|
| Browser console/page/network log analysis | PASS |
| SQL injection (error-based and time-based) | FAIL (1 finding(s)) |
| ... | ... |

### Section 2: Detailed Findings (Problem / Explain / How it can be used / How it can be fixed)

For every FAIL finding, add a row:

| Problem | Explain | How it can be used | How it can be fixed |
|---------|---------|--------------------|---------------------|
| Reflected XSS in search parameter | The search parameter reflects user input without encoding | Attacker injects `<script>alert(1)</script>` to steal cookies or deface the page | Encode all user input before rendering; implement Content-Security-Policy |
| ... | ... | ... | ... |

---

## Detector Categories (33 total)

Work through each category. Mark PASS if the check is negative; FAIL if you find evidence of the issue.

| Category | What to check | Severity if found |
|----------|---------------|-------------------|
| `browser_logs` | Browser console/page/network logs for CSP violations, mixed content, insecure HTTP requests, exposed secrets | High / Medium / Low |
| `sqli` | SQL injection via error messages or time delays in parameters | High |
| `xss` | Reflected XSS (payload appears verbatim in response), missing CSP header | High / Medium |
| `headers` | Missing CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy; cookie Secure/HttpOnly flags | High / Medium / Low |
| `misc` | Exposed `.git`, `.env`, `phpinfo()`, `server-status`, `wp-config.php`, `.htaccess` | High / Medium / Low |
| `cmd_injection` | Command injection via shell metacharacters (`;`, `\|`, `&&`) | Critical |
| `path_traversal` | Directory traversal via `../` sequences | High |
| `nosql_injection` | NoSQL injection patterns (`$gt`, `$ne`) | High |
| `xxe` | XML External Entity injection | Critical |
| `ssrf` | Server-Side Request Forgery to metadata endpoints or localhost | Critical |
| `csrf` | Missing anti-CSRF tokens on forms | Medium |
| `open_redirect` | Redirect to external domains via parameters | Medium |
| `clickjacking` | Missing X-Frame-Options or CSP frame-ancestors | Medium |
| `cors` | Wildcard (`*`) or reflected origin in Access-Control-Allow-Origin | Medium |
| `stored_xss_dom_xss` | Stored XSS in displayed content; DOM-based XSS sinks (`innerHTML`, `eval`, `document.write`) | High / Medium |
| `ssti` | Server-Side Template Injection (Jinja2, Twig, Smarty, etc.) | Critical |
| `idor` | Broken Access Control / predictable resource IDs | High |
| `jwt` | JWT `none` algorithm, expired tokens | Critical / Medium |
| `graphql` | Introspection enabled, query batching | Medium / Low |
| `http_request_smuggling` | CL.TE / TE.CL discrepancies | High |
| `file_upload` | Malicious extensions (`.php`, `.asp`), double extensions | High / Medium |
| `cache_poisoning` | Missing Cache-Control, public caching without restrictions | Medium / Low |
| `sensitive_data_exposure` | SSN, credit cards, emails, phone numbers, IP addresses, API keys in responses | High / Critical |
| `ldap_injection` | LDAP special characters (`*`, `|`, `)`, `%00`) | High |
| `authentication` | Login pages, default/weak credentials, session cookie flags | Critical / Medium / Low |
| `ssl_tls` | Expired certificates, weak protocols, weak ciphers | High / Medium |
| `subdomain_takeover` | Dangling DNS CNAME to unclaimed services | High |
| `race_condition` | TOCTOU via concurrent request inconsistency | Medium |
| `business_logic` | Price manipulation (zero/negative), ID enumeration | High / Medium |
| `dos` | XML bomb/entity expansion, unrestricted upload endpoints | Medium / Low |
| `weak_password` | Weak/default admin passwords against login endpoints | Critical |
| `admin_panel_reachable` | Admin panels accessible without authentication | High |
| `used_password` | Commonly used/leaked admin passwords | Critical |

---

## How to Perform Each Check

### 1. Browser Logs (`browser_logs`)
- Open the target in a browser with DevTools open
- Check Console tab for: CSP violations, mixed content warnings, insecure HTTP requests, `eval()` usage, `document.write`, exposed API keys/secrets
- Check Network tab for: requests to `http://` on an HTTPS page, failed requests
- Report findings with the exact console message and URL

### 2. SQL Injection (`sqli`)
- Find parameters in the URL (e.g., `?id=1`, `?search=test`)
- Inject payloads: `' OR 1=1--`, `1' ORDER BY 1--`, `1 AND SLEEP(5)--`
- Look for: SQL error messages ("You have an error in your SQL syntax"), or delayed responses (>4 seconds for SLEEP payloads)
- Compare response time against baseline (no payload) to avoid false positives on slow networks

### 3. Reflected XSS (`xss`)
- Inject payload: `<script>alert(1)</script>` into parameters
- Check if the payload appears verbatim in the response HTML body without encoding
- Check response headers for `Content-Security-Policy`; if missing, flag as medium

### 4. Security Headers (`headers`)
- Fetch the target and inspect response headers
- Flag missing: `Content-Security-Policy`, `Strict-Transport-Security`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`
- Check `Set-Cookie` for: `Secure`, `HttpOnly`, `SameSite` flags

### 5. Exposed Files (`misc`)
- Try accessing: `/.git/`, `/.env`, `/phpinfo.php`, `/server-status`, `/wp-config.php`, `/.htaccess`
- Flag any that return HTTP 200

### 6. Command Injection (`cmd_injection`)
- Inject payloads: `; cat /etc/passwd`, `| whoami`, `&& dir`
- Look for: command output in response (e.g., `root:`, `bin/bash`, `Volume Serial Number`)

### 7. Path Traversal (`path_traversal`)
- Inject: `../../../etc/passwd`, `..\..\..\windows\win.ini`
- Look for: `/etc/passwd` content, Windows `.ini` sections

### 8. NoSQL Injection (`nosql_injection`)
- Inject: `{"$gt": ""}`, `{"$ne": null}`
- Look for: error messages, exceptions, stack traces

### 9. XXE (`xxe`)
- Send XML payload: `<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>`
- Look for: `/etc/passwd` content or XML parsing errors

### 10. SSRF (`ssrf`)
- Inject: `http://169.254.169.254/latest/meta-data/`, `http://localhost:22`
- Look for: instance metadata, SSH banners, internal service responses

### 11. CSRF (`csrf`)
- Fetch a page with forms
- Check: does the form contain a CSRF token (`csrf`, `xsrf`, `csrftoken`)?
- Flag forms without anti-CSRF protection

### 12. Open Redirect (`open_redirect`)
- Inject: `//evil.com`, `https://evil.com` into redirect parameters
- Check: does the response `Location` header redirect to `evil.com`?

### 13. Clickjacking (`clickjacking`)
- Check response headers: `X-Frame-Options` or `Content-Security-Policy` with `frame-ancestors`
- Flag if neither is present

### 14. CORS (`cors`)
- Send request with `Origin: https://evil.com`
- Check: `Access-Control-Allow-Origin` header is `*` or reflects `https://evil.com`

### 15. Stored & DOM-based XSS (`stored_xss_dom_xss`)
- **Stored**: Check common pages (`/search`, `/comment`, `/profile`) for stored XSS payloads already in the page
- **DOM-based**: Extract `<script src>` URLs, fetch each JS file, scan for: `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval(`, `setTimeout(`, `setInterval(`

### 16. SSTI (`ssti`)
- Inject template payloads: `{{7*7}}`, `${7*7}`, `#{7*7}`
- Look for: `49` in response (indicates template execution)

### 17. IDOR (`idor`)
- Find parameter-based endpoints (`/user/1`, `/order/5`)
- Try accessing other IDs (`/user/2`, `/order/999`)
- Flag if you can view another user's data

### 18. JWT (`jwt`)
- Find JWT tokens in `Authorization: Bearer` headers, cookies, or response bodies
- Decode the header; check if `alg` is `none`
- Decode the payload; check if `exp` is in the past

### 19. GraphQL (`graphql`)
- Try `/graphql`, `/graphql/`, `/api/graphql`
- Send introspection query: `{ __schema { types { name } } }`
- Flag if schema is returned or if batching works

### 20. HTTP Request Smuggling (`http_request_smuggling`)
- Send raw HTTP requests with conflicting `Content-Length` and `Transfer-Encoding` headers
- Look for: 400/404 errors or smuggled responses

### 21. File Upload (`file_upload`)
- Find upload forms/endpoints
- Check: does the endpoint accept `.php`, `.asp`, `.jsp` extensions?
- Check: does the page mention double extensions (`.php.jpg`)?

### 22. Cache Poisoning (`cache_poisoning`)
- Check response headers for `Cache-Control`
- Flag if missing, or if `public` without `private`/`no-store`
- Check if URL has query parameters that could be cache-key issues

### 23. Sensitive Data Exposure (`sensitive_data_exposure`)
- Scan response body for: SSN (`\d{3}-\d{2}-\d{4}`), credit cards (`\d{4}[- ]?\d{4}...`), emails, phone numbers, IP addresses, API keys (`sk-...`, `AKIA...`)

### 24. LDAP Injection (`ldap_injection`)
- Inject: `*`, `*)(|(objectClass=*))`, `admin*)(|(password=*))`
- Look for: LDAP error messages, "invalid DN", stack traces

### 25. Authentication (`authentication`)
- Find login pages (`/login`, `/signin`, `/wp-login.php`, `/admin/login`)
- Flag if login page exists (informational)
- Try default credentials: `admin/admin`, `admin/password`, `admin/123456`
- Check session cookies for `Secure`, `HttpOnly`, `SameSite` flags

### 26. SSL/TLS (`ssl_tls`)
- Only for HTTPS targets
- Check certificate expiry date
- Check TLS version (flag SSLv2, SSLv3, TLS 1.0, TLS 1.1)
- Check cipher suite (flag RC4, DES, 3DES, MD5, SHA1)

### 27. Subdomain Takeover (`subdomain_takeover`)
- Resolve CNAME records for the target's subdomains
- Check if CNAME points to unclaimed services (GitHub Pages, Heroku, AWS S3, CloudFront, Azure, Webflow, Bitbucket)
- Verify by fetching the subdomain and checking for service-specific "not found" messages

### 28. Race Condition (`race_condition`)
- Send 5 concurrent requests to the same parameterized endpoint
- Look for: different status codes or different response bodies

### 29. Business Logic (`business_logic`)
- Find price parameters (`price`, `cost`, `amount`, `total`)
- Try setting price to `0` or `-1`; check if accepted
- Find ID parameters (`id`, `user_id`, `order_id`)
- Try accessing `999999`; check if returns data

### 30. DoS (`dos`)
- Check if the site accepts XML (`<?xml` or `application/xml`)
- Check for upload endpoints without visible size limits

### 31. Weak Password (`weak_password`)
- Find login endpoints
- Try common passwords: `admin`, `admin123`, `password`, `123456`, `root`, `toor`, `administrator`, `admin@123`, `letmein`, `welcome`
- Flag if any succeeds

### 32. Admin Panel Reachable (`admin_panel_reachable`)
- Try: `/admin`, `/admin/`, `/administrator`, `/admin/login`, `/wp-admin`, `/wp-login.php`, `/auth/admin`
- Flag if returns HTTP 200 with admin dashboard content (not redirecting to login)

### 33. Used Password (`used_password`)
- Find login endpoints
- Try commonly used passwords: `password`, `123456`, `123456789`, `qwerty`, `abc123`, `admin`, `welcome`
- Flag if any succeeds

---

## Output Format

Always produce the report in Markdown with these two sections:

```markdown
# Security Audit Report — <target-url>

## 1. Audit Summary (Checked vs Passed)

| Checked | Passed |
|---------|--------|
| Browser console/page/network log analysis | PASS |
| SQL injection (error-based and time-based) | FAIL (1 finding(s)) |
| ... | ... |

## 2. Detailed Findings

| Problem | Explain | How it can be used | How it can be fixed |
|---------|---------|--------------------|---------------------|
| Reflected XSS in search parameter | The search parameter reflects user input without encoding | Attacker injects `<script>alert(1)</script>` to steal cookies | Encode all user input before rendering; implement CSP |
| ... | ... | ... | ... |
```

## Execution Notes

- Work through categories one at a time
- For each FAIL, capture evidence: URL, parameter, payload, response snippet, status code
- Be conservative: only flag issues you can verify
- If a category requires network access you don't have (e.g., raw socket for HTTP smuggling), mark as PASS with a note, or skip and note the limitation
- Sort detailed findings by severity: Critical first, then High, Medium, Low

---

## Base Directory

`C:\Users\hansal\.agents\skills\sec-audit`

Relative paths (scripts/, reference/) are relative to this base directory.