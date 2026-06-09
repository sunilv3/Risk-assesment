# INFOSEC Attack Surface Intelligence Platform — Scan Methodology

## Architecture: 3-Phase Scan Orchestration

```
Target Input
    │
    ▼
┌─────────────────────────────────────────────────────────┐
│  PHASE 1: FAST PASSIVE RECON (parallel, 6 modules)     │
│  DNS → Subdomains → Port Scan → Tech → WAF → SubEnum   │
└────────────────────────┬────────────────────────────────┘
                         │ Phase 1 data feeds Phase 2
                         ▼
┌─────────────────────────────────────────────────────────┐
│  PHASE 2A: ENHANCED DISCOVERY (parallel, 4 modules)     │
│  SSL/TLS → Web Crawler → JS Analysis → Wayback Machine  │
└────────────────────────┬────────────────────────────────┘
                         │
                         ▼
┌─────────────────────────────────────────────────────────┐
│  PHASE 2B: TECH-SPECIFIC TESTS (sequential)             │
│  WordPress → Laravel/PHP → API Tests                    │
└────────────────────────┬────────────────────────────────┘
                         │
                         ▼
┌─────────────────────────────────────────────────────────┐
│  PHASE 2C: SECURITY TESTING (batched, 6 at a time)      │
│  55+ modules: SQLi, XSS, SSRF, CMDi, SSTI, CSRF, etc.  │
└────────────────────────┬────────────────────────────────┘
                         │
                         ▼
┌─────────────────────────────────────────────────────────┐
│  POST-SCAN: Verification & Risk Scoring                 │
│  verify_findings() → build_attack_chains() → risk_score │
└─────────────────────────────────────────────────────────┘
```

---

## Phase 1 — Passive Reconnaissance

All 6 modules run **in parallel** using `ThreadPoolExecutor`. Each module writes results to `scan_state` under `LOCK`. Phase 1 completes before Phase 2 starts (enforced by `concurrent.futures.wait`).

| Module | Function | Technique | Tools Used |
|--------|----------|-----------|------------|
| DNS | `run_dns_module()` | A, AAAA, MX, TXT, NS record enumeration | `dns.resolver` (dnspython) → Python socket fallback |
| Subdomains | `run_subdomain_module()` | DNS bruteforce against common subdomain wordlist | `dns.resolver` → Python socket fallback |
| Port Scan | `run_port_module()` | Top 1000 ports TCP scan | `nmap` binary → Python `socket.connect_ex()` fallback |
| Tech Detection | `run_tech_module()` | HTTP response header, meta tag, cookie, generator analysis | `whatweb` binary → Python requests + BeautifulSoup fallback |
| WAF Fingerprint | `run_waf_fingerprint_module()` | WAF detection via response analysis | `wafw00f` binary → Python response code/header analysis fallback |
| Subdomain Enum | `run_subdomain_enum_module()` | Extended subdomain enumeration | `subfinder`/`amass` binary → Python socket fallback |

**Data collected for Phase 2:**
- Discovered URLs, forms, inputs, API endpoints, JS files
- Technology stack (CMS, framework, server, language)
- Subdomains and IP addresses
- WAF type (if detected)

---

## Phase 2A — Enhanced Discovery

4 modules that **depend on Phase 1 data** (need discovered URLs/subdomains).

| Module | Function | Technique |
|--------|----------|-----------|
| SSL/TLS | `run_ssl_module()` | Certificate chain analysis, protocol versions, cipher suites |
| Web Crawler | `run_web_crawler_module()` | Recursive link following, form extraction, sensitive file detection |
| JS Analysis | `run_js_module()` | JavaScript file analysis for secrets, API keys, endpoints |
| Wayback Machine | `run_wayback_module()` | Historical URL retrieval from web.archive.org |

---

## Phase 2B — Tech-Specific Tests

Runs **sequentially** based on technologies detected in Phase 1. Only executes if matching technologies are found.

| Condition | Test | What It Checks |
|-----------|------|----------------|
| `wordpress` in tech stack | `TechSpecificTests.wordpress_tests()` | WP-specific paths (xmlrpc.php, wp-config.php.bak, /wp-json/wp/v2/users) |
| `laravel` or `php` in tech stack | `TechSpecificTests.laravel_tests()` | Laravel debug mode, .env exposure, storage paths |
| API endpoints or `graphql` in tech stack | `TechSpecificTests.api_tests()` | REST API endpoint enumeration, GraphQL introspection |

---

## Phase 2C — Security Testing (Core Attack Modules)

55+ modules running in **batches of 6** (configurable via scan profile). Each batch waits for completion or timeout before starting the next.

### HTTP Security Headers
| Module | Technique |
|--------|-----------|
| HTTP Headers | Checks response for HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, COOP, COEP |
| Advanced Headers | Deep inspection: Cache-Control, Pragma, Set-Cookie flags (Secure, HttpOnly, SameSite) |

### CORS Testing
| Module | Technique |
|--------|-----------|
| CORS | Sends request with `Origin: evil.com`, checks if reflected in `Access-Control-Allow-Origin` |
| CORS with Credentials | Sends `Origin: evil.com` with `withCredentials: true`, checks if `Access-Control-Allow-Credentials: true` is returned |

### Directory & Path Discovery
| Module | Technique |
|--------|-----------|
| Dir Bruteforce | Python fallback with 500+ common paths (admin, .env, backup, .git, robots.txt, sitemap.xml) |
| Wayback | Historical URL retrieval from web.archive.org |
| JS Analysis | Extracts API endpoints, secrets, hardcoded credentials from JavaScript files |

### Injection Testing
| Module | Technique |
|--------|-----------|
| SQLMap | `sqlmap` binary for SQL injection detection → Python time-based blind fallback |
| SQLi Manual | Time-based blind: `' WAITFOR DELAY '0:0:5'--` on each discovered parameter |
| XSS Manual | Reflected XSS testing with common payloads on URL parameters |
| Dalfox XSS | `dalfox` binary for XSS detection |
| CRLF Injection | Sends `%0d%0a` in parameters, checks if CRLF sequences appear in response headers |
| Command Injection | OS command injection: `; sleep 5`, `| sleep 5`, `` `sleep 5` `` on each parameter |
| SSTI | Server-side template injection: `{{7*7}}`, `${7*7}` payloads on parameters |
| XXE Injection | XML External Entity injection via POST requests with XML bodies |
| NoSQL Injection | MongoDB injection: `{"$ne": ""}` payloads |
| LDAP Injection | LDAP injection: `admin)(cn=*))(*` type payloads |
| Header Injection | CRLF injection in HTTP headers via URL parameters |

### Server-Side Testing
| Module | Technique |
|--------|-----------|
| SSRF Manual | Server-side request forgery: tests URL/uri/path/redirect parameters with AWS metadata endpoints (169.254.169.254) |
| File Inclusion LFI/RFI | Local/remote file inclusion via URL parameters (`../../../../etc/passwd`, `http://evil.com/shell.txt`) |
| File Upload | Upload bypass: double extension, null byte, content-type manipulation |
| Insecure Deserialization | Malicious serialized objects (Java, PHP, Python pickle) |
| Cache Poisoning | X-Forwarded-Host, X-Original-URL header injection for web cache poisoning |
| HTTP Smuggle | CL.TE and TE.CL differential testing for request smuggling |

### Authentication & Session Testing
| Module | Technique |
|--------|-----------|
| Auth Testing | 13 bypass headers (X-Forwarded-For, X-Original-URL, X-Rewrite-URL, etc.) against 28 endpoints with baseline comparison and Levenshtein content analysis |
| JWT Testing | JWTNone algorithm attack, weak signing key detection, expired token check |
| JWT Advanced | Token manipulation, key confusion, signature stripping |
| OAuth Testing | Redirect URI manipulation, state parameter bypass, PKCE enforcement |
| OAuth Attack | Token theft via open redirect, scope escalation |
| Session Fixation | Session token predictability, cookie flag analysis |

### API Security
| Module | Technique |
|--------|-----------|
| API Security | REST API endpoint enumeration, method testing (GET/POST/PUT/DELETE) |
| API Abuse | Rate limiting bypass, parameter pollution, HTTP method override |
| Mass Assignment | Undocumented parameter injection in API requests |
| IDOR | Sequential ID/guessable path traversal on API endpoints |
| Business Logic | Price manipulation, quantity overflow, privilege escalation testing |
| GraphQL Security | Introspection query, query depth analysis, field suggestion |
| GraphQL Advanced | Subscription testing, batch query abuse |

### Network & Infrastructure
| Module | Technique |
|--------|-----------|
| Open Redirect | URL/redirect/return/next parameters with `https://evil.com` |
| Host Header Injection | Different Host headers to test for cache poisoning, password reset poisoning |
| WebSocket Testing | Cross-site WebSocket hijacking, message injection |
| DNS Rebinding | DNS rebinding attack simulation |

### WAF & Firewall
| Module | Technique |
|--------|-----------|
| Firewall Bypass | Unicode encoding, case switching, chunked encoding, null bytes |
| Bot Detection | Bot user-agent detection and response analysis |
| WAF Fingerprint | Response code/header analysis for WAF detection |

### DDoS & Availability
| Module | Technique |
|--------|-----------|
| DDoS Readiness | Rate limiting test: 30 concurrent requests, checks for 429/503 responses |

### CMS-Specific
| Module | Technique |
|--------|-----------|
| WordPress | WP-specific paths, XMLRPC, plugin/theme enumeration, user enumeration |
| Nikto | Server misconfig: dangerous methods, info leaks, outdated software |

---

## Post-Scan Processing

### Finding Verification (`verify_findings()`)
Cross-checks all findings to eliminate false positives:
- **Open Redirect**: Follows redirect chain, validates final destination
- **SQL Injection**: Re-tests with different payloads, checks response patterns
- **XSS**: Verifies payload reflection in response body
- **SSRF**: Confirms actual server-side request execution
- **Auth Bypass**: Baseline comparison with Levenshtein content similarity

### Attack Chain Building (`build_attack_chains()`)
Identifies multi-step attack paths:
- Open Redirect + XSS = Cookie theft
- SSRF + Internal service = Lateral movement
- SQLi + Admin panel = Data exfiltration
- Missing CSP + XSS = Script injection

### Risk Scoring (`calculate_risk_score()`)
Context-aware risk scoring with factors:
- CVSS 3.1 base scores (auto-calculated if not provided)
- Exploit availability (Known Exploited Vulnerabilities database)
- Finding corroboration (multiple tools confirming same issue)
- Unverified findings penalty
- Internet-facing exposure multipliers
- Data sensitivity weighting

---

## Scan Profiles

| Profile | Batch Size | Jitter | Passive Only | Skip Modules |
|---------|-----------|--------|--------------|--------------|
| **Stealth** | 1 | 5-30s | Yes | All attack modules (21 skipped) |
| **Quick** | 15 | 0-0.2s | No | 18 modules (Dark Web, Supply Chain, Crypto Miner, DDoS, Bot Detection, Firewall Bypass, Clickjacking Deep, DNS Rebinding, Subdomain Takeover, Container/K8s security, Checkov, Trivy, Grype, OSV, Git Leaks, Credential Stuffing, 2FA Bypass) |
| **Balanced** | 6 | 0.3-1s | No | None |
| **Aggressive** | 10 | 0s | No | None |

---

## Concurrency Model

```
Phase 1:   ThreadPoolExecutor(max_workers=6)  — 6 modules in parallel
Phase 2A:  ThreadPoolExecutor(max_workers=6)  — 4 modules in batches of 6
Phase 2C:  ThreadPoolExecutor(max_workers=6)  — 55+ modules in batches of 6
```

**Timeout Protection:**
- `concurrent.futures.wait(timeout=MODULE_TIMEOUT)` — per-batch timeout (default 120s, configurable via Advanced Options)
- `pool.shutdown(wait=False, cancel_futures=True)` — non-blocking cleanup on timeout
- `SCAN_HARD_LIMIT = 3600` — global 1-hour cap per scan type
- Auto-reset: if `scan_state['scanning']` is True but scan age > `SCAN_HARD_LIMIT + 300s`, status endpoint auto-resets

---

## Tool Fallback Strategy

Every module follows a 3-tier fallback:
1. **Binary tool** (nmap, sqlmap, nuclei, dalfox, etc.) — best results
2. **Python library** (requests, dnspython, BeautifulSoup) — good results
3. **Raw socket** — basic connectivity check

This ensures the scan works even without any external tools installed.

---

## Risk Score Calculation

```python
def calculate_risk_score():
    """
    Factors:
    - CVSS 3.1 scores (weighted by severity)
    - Exploit availability (KEV database)
    - Corroboration bonus (multiple tools confirming same finding)
    - Unverified findings penalty
    - Internet-facing exposure multiplier
    """
    # Per-finding context risk
    ctx_score = calculate_finding_context_risk(finding)
    # Factors: exploit_available, corroborated, exposure, data_sensitivity, verification_state
```

**Score Ranges:**
- 0-30: Low risk
- 31-60: Medium risk
- 61-80: High risk
- 81-100: Critical risk

---

## Data Flow

```
scan_state (in-memory)
    ├── findings[]         — All discovered vulnerabilities
    ├── assets[]           — Discovered subdomains, IPs
    ├── crawl_data{}       — URLs, forms, inputs, API endpoints
    ├── tech_data{}        — Detected technologies
    ├── waf_fingerprint{}  — WAF detection results
    ├── discovery_data{}   — Aggregated Phase 1+2A data
    ├── stats{}            — Finding counts by severity
    ├── type_stats{}       — Per-scan-type module progress
    ├── modules_run[]      — Completed module names
    ├── risk_score         — Final risk score (0-100)
    ├── attack_chains[]    — Multi-step attack paths
    └── scan_diff{}        — Comparison with previous scan
```

**Persistence:**
- SQLite database (`infosec.db`) — scan history, findings, user accounts
- In-memory `scan_state` — live scan progress, real-time updates via SSE
