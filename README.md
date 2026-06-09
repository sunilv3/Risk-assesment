# INFOSEC — Attack Surface Intelligence Platform

A comprehensive offensive security assessment platform built with Flask. Integrates **39+ real security tools** with **92+ scanning modules** across 4 categories (Web, Code, Network, VM/Cloud), production-grade detection logic, MITMProxy traffic analysis, Playwright DOM-verified XSS, algorithm-aware JWT attacks, source-to-sink SAST, enterprise-grade risk management, and a universal false-positive elimination engine.

---

## Table of Contents

- [Architecture](#architecture)
- [Integrated Security Tools (39+)](#integrated-security-tools-39)
- [Scanning Modules (92+)](#scanning-modules-92)
- [Detection Intelligence](#detection-intelligence)
- [False Positive Elimination Engine](#false-positive-elimination-engine)
- [Risk Assessment Engine](#risk-assessment-engine)
- [Platform Features](#platform-features)
- [Prerequisites](#prerequisites)
- [Installation](#installation)
- [API Endpoints](#api-endpoints)
- [Project Structure](#project-structure)
- [Security Features](#security-features)
- [Troubleshooting](#troubleshooting)

---

## Architecture

```
app.py (30,000+ lines)
├── 92+ Scan Modules              — 4 categories, 81+ progress keys
├── 39+ Integrated Tools           — Subprocess + library integrations
├── 31 Attack Chain Patterns       — Multi-step exploitation logic
├── Three-Phase Orchestrator       — Passive recon → Discovery → Active testing
├── Universal FP Gate              — _validate_finding() blocks FPs before add_finding()
├── Post-Scan FP Engine            — verify_findings() with 30+ type-specific rules
├── MITMProxy Layer                — Traffic capture + 9-category security analysis
├── Playwright DOM-XSS             — Headless Chromium XSS verification
├── CVSS 3.1 Auto-Scorer           — Library-based with 30+ vulnerability class vectors
├── Operator Timeline              — Full audit log of scan operations
├── Risk Assessment Engine         — NIST/ISO/FAIR risk scoring with ALE calculation
├── PDF Report Generator           — Executive summary, detailed findings, compliance mapping
├── Per-Module Progress Tracking   — Real-time module status (running/completed/failed/timed_out)
├── Scan Profiles                  — Quick / Balanced / Aggressive / Stealth
├── Advanced Options UI            — Nmap flags, Nuclei severity, SQLMap level/risk, timeouts
├── Finding Verification Workflow  — Verify / Unverify / Mark False Positive
├── CVE Ingestion Pipeline         — 15-source live CVE feeds (CISA KEV, NVD, GitHub Advisories)
└── SARIF 2.1.0 Export            — GitHub Code Scanning / Azure DevOps integration
```

### Scan Flow

```
Phase 1: FAST PASSIVE RECON (7 modules, parallel)
  DNS → Subdomains → Ports → Tech Detection → WAF Fingerprint → Subdomain Enum
      ↓ (feeds into)
Phase 2A: DISCOVERY (4 modules, parallel)
  SSL/TLS → Web Crawler → JS Analysis → Wayback
      ↓ (feeds into)
Phase 2B: TECH-SPECIFIC TESTING (sequential)
  WordPress → Laravel → API → GraphQL (based on Phase 1 tech detection)
      ↓ (feeds into)
Phase 2C: SECURITY TESTING (55+ modules, batched)
  Headers → CORS → SQLi → XSS → SSRF → SSTI → JWT → OAuth → File → Logic → ...
      ↓ (final)
  Correlation → Attack Graph → Risk Scoring → PDF Report
```

---

## Integrated Security Tools (39+)

### Core Scanning Tools

| Tool | Purpose | Integration | Detection Value |
|------|---------|-------------|-----------------|
| **nmap** | Port scanning, service detection | Subprocess | Network reconnaissance |
| **sqlmap** | SQL injection confirmation | Subprocess | Automated exploitation testing |
| **ffuf** | Directory bruteforcing | Subprocess | Hidden path discovery |
| **nuclei** | Template-based vuln scanning | Subprocess | 6,000+ vulnerability templates |
| **httpx** | HTTP probing, tech detection | Subprocess | Technology fingerprinting |
| **nikto** | Server misconfiguration scanning | Subprocess | Web server vulnerabilities |
| **rustscan** | Ultra-fast port scanning | Subprocess | 3-second full port scan |
| **naabu** | SYN port scanning | Subprocess | Fast port discovery |

### Subdomain & DNS Tools

| Tool | Purpose | Integration | Detection Value |
|------|---------|-------------|-----------------|
| **subfinder** | Passive subdomain enumeration | Subprocess | Attack surface mapping |
| **amass** | Active subdomain enumeration | Subprocess | OSINT-based discovery |
| **assetfinder** | Additional subdomain enumeration | Subprocess | Complementary discovery |
| **dnsx** | Bulk DNS validation + DNSSEC/CAA | Subprocess | DNS security analysis |
| **puredns** | DNS resolution and brute-forcing | Subprocess | DNS enumeration |
| **theHarvester** | OSINT email and subdomain gathering | Subprocess | Intelligence gathering |

### Web Security Tools

| Tool | Purpose | Integration | Detection Value |
|------|---------|-------------|-----------------|
| **dalfox** | XSS detection and confirmation | Subprocess | Automated XSS testing |
| **wafw00f** | WAF detection and fingerprinting | Subprocess | WAF type identification |
| **hakrawler** | Deep crawl with secret endpoint detection | Subprocess | .env, .git, config discovery |
| **katana** | JS-aware web crawling | Subprocess | Deep endpoint discovery |
| **gau** | Wayback Machine URL recovery | Subprocess | Historical URL discovery |
| **gospider** | Recursive web crawling | Subprocess | Full site mapping |
| **arjun** | Hidden parameter discovery | Subprocess | Parameter enumeration |
| **crlfuzz** | CRLF injection testing | Subprocess | Header injection |
| **ssrfmap** | SSRF exploitation | Subprocess | Server-side request forgery |

### SSL/TLS Tools

| Tool | Purpose | Integration | Detection Value |
|------|---------|-------------|-----------------|
| **testssl.sh** | SSL/TLS protocol testing | Subprocess | Protocol vulnerability detection |
| **sslyze** | SSL/TLS cipher & config analysis | Python library | Certificate security |

### Secret Detection Tools

| Tool | Purpose | Integration | Detection Value |
|------|---------|-------------|-----------------|
| **gitleaks** | Git history secret scanning | Subprocess | Hardcoded credential detection |
| **trufflehog** | High-entropy secret detection | Subprocess | Deep secret scanning |
| **semgrep** | Custom rule-based SAST | Subprocess | Static analysis |
| **bearer** | Source-to-sink SAST | Subprocess | Data-flow vulnerability detection |

### Supply Chain & Dependency Tools

| Tool | Purpose | Integration | Detection Value |
|------|---------|-------------|-----------------|
| **osv-scanner** | Open Source Vulnerabilities database | Subprocess | Dependency vulnerabilities |
| **grype** | Container CVE scanning | Subprocess | Exploitability scoring |

### Container & Cloud Tools

| Tool | Purpose | Integration | Detection Value |
|------|---------|-------------|-----------------|
| **trivy** | Container image CVE scanning | Subprocess | Container security |
| **checkov** | IaC misconfiguration scanning | Subprocess | Dockerfile, K8s, Terraform security |

### Traffic Analysis Tools

| Tool | Purpose | Integration | Detection Value |
|------|---------|-------------|-----------------|
| **mitmproxy** | Traffic capture and security analysis | Subprocess | Sensitive data leak detection |
| **playwright** | Headless Chromium DOM verification | Python library | XSS execution confirmation |

### OSINT Tools

| Tool | Purpose | Integration | Detection Value |
|------|---------|-------------|-----------------|
| **whois** | Domain registration data | Python library | Ownership information |

---

## Scanning Modules (92+)

### Web Scan (57 modules)

#### Injection Testing
- **SQL Injection** — Error-based, boolean, time-based, UNION (sqlmap confirmed)
- **XSS** — Reflected, stored, DOM-based, Playwright dialog/DOM-mutation verification
- **SSRF** — Internal service discovery, cloud metadata, pivot scanning
- **SSTI** — Template injection across 15+ engines (Jinja2, Twig, Freemarker, etc.)
- **Command Injection** — Blind, out-of-band, time-based
- **XXE** — XML external entity injection, file read, SSRF
- **NoSQL Injection** — MongoDB, CouchDB, Redis injection
- **LDAP Injection** — Directory service attacks
- **CRLF Injection** — Header injection, response splitting
- **SQLi Deep** — Advanced SQL injection testing
- **SQLi Manual** — Manual SQL injection verification
- **XSS Manual** — Manual XSS verification
- **SSRF Manual** — Manual SSRF verification
- **Advanced XXE** — Out-of-band XXE testing

#### Authentication & Authorization
- **JWT Attacks** — Algorithm confusion (RS256→HS256), weak secret brute-force, expired token acceptance, `none` algorithm bypass
- **JWT Advanced** — JWT attack chains
- **OAuth Testing** — JS bundle client_id discovery, redirect URI bypasses, token endpoint abuse
- **OAuth Attack** — Advanced OAuth exploitation
- **Session Fixation** — Session token predictability, fixation attacks
- **IDOR** — Insecure direct object reference across APIs
- **IDOR Deep** — Advanced IDOR testing
- **2FA Bypass** — Brute-force, response manipulation, backup code abuse
- **Auth Testing** — 8-step flowchart-based authentication bypass detection

#### Business Logic
- **Race Conditions** — TOCTOU vulnerabilities, double-spending
- **Mass Assignment** — Privilege escalation via parameter pollution
- **Business Logic** — Workflow bypass, pricing manipulation

#### Web Security
- **CORS Misconfiguration** — Credential reflection, origin validation
- **CORS with Credentials** — Advanced CORS testing
- **CSRF** — Token absence, SameSite cookie analysis
- **Clickjacking** — X-Frame-Options analysis
- **Clickjacking Deep** — Advanced clickjacking testing
- **Security Headers** — CSP, HSTS, X-Content-Type-Options, 15+ header checks
- **Advanced Headers** — Deep header security analysis
- **Open Redirect** — Domain validation bypasses
- **Cache Poisoning** — Web cache deception, poisoning
- **Host Header Injection** — Host header manipulation

#### Advanced
- **HTTP Smuggling** — CL.TE, TE.CL, TE.TE attacks
- **WebSocket Security** — Authentication, origin validation
- **DNS Rebinding** — Internal service access
- **Prototype Pollution** — JavaScript prototype poisoning
- **File Inclusion** — LFI/RFI with wrapper detection
- **File Upload** — Unrestricted upload, webshell detection
- **Insecure Deserialization** — Java, PHP, Python deserialization
- **Header Injection** — HTTP header manipulation

#### WAF Detection & Bypass
- **WAF Fingerprinting** — 12+ WAF vendors (Cloudflare, Akamai, AWS WAF, ModSecurity, Imperva, etc.)
- **Known Bypass Payloads** — 200+ real bypass payloads per WAF type × vulnerability class
- **Encoding Mutations** — Double encoding, Unicode, chunked transfer, null bytes

#### Crawl & Discovery
- **Web Crawling** — katana + hakrawler deep crawl with secret endpoint detection
- **Deep Endpoint Crawl** — Advanced endpoint discovery
- **Secret Endpoint Discovery** — .env, .git, config files, admin consoles, Actuator, GraphQL
- **JavaScript Analysis** — Endpoint extraction from JS bundles
- **Parameter Discovery** — Hidden parameter enumeration from HTML + JS
- **Enhanced Subdomain Enum** — Multi-tool subdomain discovery
- **Unauth Endpoint Analysis** — Unauthenticated endpoint testing
- **Token & Secret Hunt** — API token and secret discovery

#### Proxy Layer
- **MITMProxy Traffic Capture** — Full HAR recording of all HTTP traffic
- **9-Category Traffic Analysis**:
  1. Auth tokens in URL query strings (logged in browser history, logs, referrers)
  2. Sensitive data in POST bodies (passwords, credit cards, SSNs in plaintext)
  3. Missing Secure/HttpOnly/SameSite flags on auth cookies
  4. CORS misconfiguration (permissive Origin reflection with credentials)
  5. Cache-Control missing on sensitive responses
  6. Content-Security-Policy absence
  7. HSTS missing on HTTPS responses
  8. Verbose error messages leaking stack traces/DB info
  9. Mixed content (HTTPS page loading HTTP resources)
- **Request Replay** — Replay any captured request with modifications

#### Server Scanning
- **Nikto Server Scan** — Server misconfiguration detection
- **Vuln Scan** — General vulnerability scanning
- **Firewall Bypass** — WAF bypass techniques
- **Bot Detection** — Bot protection analysis
- **DDoS Readiness** — DDoS protection assessment
- **API Security** — API vulnerability testing

### Code Scan (11 modules)
- **Bearer SAST** — Source-to-sink data flow analysis with 25+ source patterns and 15+ sink types
- **Semgrep SAST** — Custom rule-based static analysis
- **Gitleaks Secrets** — Git history secret scanning
- **TruffleHog Deep** — High-entropy secret detection
- **Enhanced Secrets** — 30+ secret patterns (AWS, Azure, GCP, GitHub, Stripe, etc.)
- **OSV Dependencies** — Open Source Vulnerabilities database
- **Supply Chain** — Third-party dependency mapping
- **Git Leaks** — Public repository secret exposure
- **Credential Stuffing** — Password testing
- **2FA Bypass** — Two-factor authentication bypass
- **Crypto Miner Detection** — Cryptocurrency mining indicators

### Network Scan (9 modules)
- **DNS Enumeration** — A/AAAA/MX/NS/TXT/CNAME/SOA record discovery
- **SSL/TLS Analysis** — testssl.sh + sslyze for certificate, cipher, protocol analysis
- **Port Scanning** — nmap-based TCP port scanning with service detection
- **Subdomain Enumeration** — subfinder + amass + assetfinder + DNSX bulk validation
- **DNS Security** — DNSSEC validation, CAA record analysis, zone transfer testing
- **WHOIS** — Domain registration and ownership data
- **Email Security** — SPF/DKIM/DMARC record analysis
- **OOB Detection** — Out-of-band vulnerability verification via Interactsh
- **theHarvester OSINT** — Email and subdomain intelligence gathering

### VM / Cloud Scan (8 modules)
- **Cloud Storage** — S3, GCS, Azure Blob misconfiguration detection
- **Cloud VM** — Cloud metadata, IAM, service vulnerabilities
- **Container Security** — Docker API exposure, registry detection, escape indicators, Trivy + Grype CVE scanning
- **Checkov IaC** — Dockerfile, K8s YAML, Terraform, CloudFormation misconfigurations
- **Kubernetes** — API server, etcd, kubelet, RBAC, dashboard exposure
- **Compliance** — OWASP Top 10, CIS, PCI-DSS, HIPAA alignment checks
- **Monitoring** — Certificate expiry tracking, DNS change detection
- **Takeover** — Subdomain takeover verification

---

## Detection Intelligence

### Tech-Aware Payload Selection
- PHP targets: `php://filter`, `expect://`, `data://` wrappers
- Node.js targets: `require()`, `child_process`, event loop abuse
- Python targets: `os.popen()`, `subprocess`, pickle deserialization
- Java targets: JNDI injection, deserialization gadgets

### CVSS 3.1 Auto-Scoring
Automatic CVSS 3.1 vector computation using the `cvss` Python library:
- 30+ vulnerability class vectors (SQLi=8.6, XSS=6.1, SSRF=8.5, etc.)
- Auth-required and user-interaction adjustment
- Fallback scoring when library is unavailable

### Attack Chain Patterns (31)
Multi-step exploitation chains that combine individual findings:
- SQLi → Database Dump → Credential Extraction → Lateral Movement
- XSS → Cookie Stealing → Session Hijacking → Admin Access
- SSRF → Internal Service Discovery → Cloud Metadata → IAM Keys
- Subdomain Takeover → DNS Rebinding → Internal Network Access

### Context-Aware Risk Scoring (VulnRisk-inspired)
Enhanced risk calculation considers:
- Exploit availability (public exploit = higher risk)
- Corroboration (multiple tools confirming = higher confidence)
- Unverified findings penalty (unconfirmed = lower risk)
- Internet-facing exposure multipliers
- Per-finding risk scoring with 6 factors: exploit, corroboration, exposure, data sensitivity, verification state

### CVE Ingestion Pipeline (SCOUT-inspired)
15-source live CVE fetching with 35-category technology keyword mapping:
- CISA Known Exploited Vulnerabilities (KEV)
- NVD (National Vulnerability Database)
- GitHub Security Advisories
- And 12+ more sources

### Finding Verification Workflow
- Verify / Unverify / Mark False Positive actions
- Per-finding context risk scoring
- Verification status tracking

---

## False Positive Elimination Engine

### Universal FP Gate (`_validate_finding()`)
Every finding goes through 9 validation checks BEFORE being added:

| Check | Description |
|-------|-------------|
| **1. Info-pattern removal** | Filters tool status messages (e.g., "scan completed", "WAF detected") |
| **2. Simulation mode** | Removes findings from simulation/API-key-required modules |
| **3. HTML error page** | Rejects high/critical findings where response is HTML with no exploitation evidence |
| **4. Redirect-to-login** | Rejects 302/301/303 redirects to auth endpoints |
| **5. Error indicators** | Rejects high/critical findings with only generic error messages |
| **6. Baseline similarity** | Rejects findings where response is >85% similar to baseline (Levenshtein) |
| **7. Type-specific evidence** | 35+ vulnerability types require specific evidence keywords |
| **8. Secret/dependency placeholders** | Rejects example/test/dummy secrets and CVE-less dependency findings |
| **9. Confidence downgrade** | Downgrades speculative high/critical findings to medium |

### Post-Scan FP Engine (`verify_findings()`)
Applied after scan completes with 60-second timeout:
- Removes all info-severity findings unconditionally
- Removes simulation/API-key-required findings
- 30+ type-specific evidence requirements
- Duplicate header detection
- Final verified/unverified split

### Module-Specific FP Prevention

| Module | FP Problem | Solution |
|--------|-----------|----------|
| **SQL Injection** | Generic error matches | DB-specific errors only + baseline comparison + sqlmap confirmation |
| **XSS** | Reflection in non-executable context | Context analysis + 2nd payload confirmation + Playwright dialog capture |
| **SSRF** | Generic keywords matched | EC2/GCP metadata JSON keys required + ALL markers must match + 5KB size guard |
| **NoSQL** | Any 200 response >1000 chars | Baseline comparison + behavioral change + NoSQL indicators |
| **CSRF** | GET requests flagged | GET check before testing + state-changing form filter + Levenshtein comparison |
| **GraphQL** | Introspection = HIGH | Downgraded to MEDIUM (information disclosure, not exploitation) |
| **Auth Bypass** | 302 redirect to login | 8-step flowchart: redirect check → baseline status → deny list → allow list → Levenshtein |
| **Secrets** | Placeholder/example values | Filters `example`, `test`, `xxx`, `changeme`, repeated chars |
| **.env Files** | Non-parseable responses | Requires actual KEY=VALUE pairs in response |
| **DDoS** | Missing headers flagged | Downgraded to informational; requires actual 5xx under load |
| **Checkov** | Known false-positive checks | 9 CKV_* IDs suppressed, severity upgraded via cross-reference |

---

## Risk Assessment Engine

### Capabilities
- **Asset Management** — Track criticality, data classification, ownership
- **Risk Register** — NIST/ISO-based risk identification and scoring (5x5 matrix)
- **Risk Treatment** — Mitigation, transfer, acceptance, and avoidance workflows
- **Key Risk Indicators (KRIs)** — Automated threshold monitoring
- **Controls Library** — Pre-loaded NIST baseline controls
- **Risk Acceptance** — Formal approval workflow with expiry tracking
- **Compliance Mapping** — NIST CSF, ISO 27001, SOC 2 alignment
- **FAIR Quantitative Analysis** — Annual Loss Expectancy (ALE) calculation
- **Risk Predictions** — 30/60/90-day risk trajectory modeling

### Operator Timeline
Full audit log of scan operations with timestamps, module progress, finding additions, and verification events. Exportable as PDF appendix.

---

## Platform Features

### Scan Configuration
- **Scan Profiles** — Quick (batch=15, skips 18 modules), Balanced (batch=6), Aggressive (batch=10), Stealth (batch=1, passive-only)
- **Advanced Options UI** — Nmap flags, Nuclei severity filter, SQLMap level/risk, FFuf threads, tool timeout, skip modules
- **Per-Module Progress** — Real-time module status (running/completed/failed/timed_out) with animated progress bar
- **Module Count Tracking** — `modules_done` / `modules_total` with percentage display

### UI Features
- **Real-time Progress** — SSE-based live scan updates with 81+ progress keys
- **4 Scan Type Tabs** — Web, Code, Network, VM/Cloud with dedicated stats and findings
- **Compact Scan Buttons** — One-click scan start per category
- **Dark/Light Theme** — Full theme support with system preference detection
- **Proxy Traffic Viewer** — Browse, filter, and replay captured HTTP traffic
- **Finding Details Modal** — Full finding details with verification controls
- **Attack Graph** — Visual attack chain representation
- **Scan Diff** — Compare findings between scans (new, resolved, persisting)

### Data & Reporting
- **SQLite Persistence** — Findings, scan history, risk data, operator log
- **PDF Report Generation** — Executive summary, detailed findings, compliance mapping
- **JSON Export** — Machine-readable findings export
- **CSV Export** — Spreadsheet-compatible findings export
- **SARIF 2.1.0 Export** — GitHub Code Scanning / Azure DevOps integration
- **CVE Ingestion** — 15-source live CVE feeds

### Security
- **Authentication** — Session-based auth with rate limiting
- **Security Headers** — CSP, HSTS, X-Frame-Options enforcement
- **SSRF Protection** — Cloud metadata endpoint blocking
- **Rate Limiting** — Configurable per-endpoint rate limits
- **Concurrent Safety** — Proper locking on shared state

---

## Prerequisites

- Python 3.8 or higher
- pip (Python package manager)
- Git
- Go (for installing Go-based tools)

### Required Security Tools

```bash
# Core tools
sudo apt install nmap
pip install sqlmap wafw00f sslyze mitmproxy playwright --break-system-packages
python3 -m playwright install chromium

# Go tools (install Go first: https://go.dev/dl/)
go install github.com/ffuf/ffuf/v2@latest
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install github.com/projectdiscovery/httpx/cmd/httpx@latest
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install github.com/owasp-amass/amass/v4/...@master
go install github.com/lc/gau/v2/cmd/gau@latest
go install github.com/projectdiscovery/katana/cmd/katana@latest
go install github.com/projectdiscovery/dalfox/v2@latest
go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest
go install github.com/hakluke/hakrawler@latest
go install github.com/tomnomnom/assetfinder@latest
go install github.com/projectdiscovery/osv-scanner/cmd/osv-scanner@latest
go install github.com/zricethezav/gitleaks/v8@latest
go install github.com/edoardoc/crlfuzz@latest
go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest
go install github.com/OWASP/Amass/v4/...@master

# Additional tools
pip install semgrep trivy checkov bearer cvss --break-system-packages

# Optional: testssl.sh
git clone https://github.com/drwetter/testssl.sh.git ~/testssl.sh
ln -s ~/testssl.sh/testssl.sh ~/.local/bin/testssl.sh

# Optional: jwt_tool
git clone https://github.com/ticarpi/jwt_tool.git ~/jwt_tool
pip install PyJWT --break-system-packages
```

---

## Installation

```bash
git clone https://github.com/your-username/Security-assesment.git
cd Security-assesment
python -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python app.py
```

The application starts on `http://localhost:5000`.

### Default Credentials

| Username | Password |
|----------|----------|
| admin    | `12345678` |

```bash
# Set custom password
export ADMIN_PASSWORD="your-secure-password"
python app.py
```

---

## API Endpoints

### Authentication
| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/login` | Authenticate user |
| GET | `/logout` | Destroy session |
| GET | `/api/auth/check` | Verify authentication status |

### Scanning
| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/start_scan` | Initiate scan (params: target, scan_type, scan_profile, advanced) |
| GET | `/api/status` | Get current scan status, progress, module progress, logs |
| POST | `/api/stop_scan` | Abort running scan |
| GET | `/api/events` | SSE stream for real-time updates |

### Findings
| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/findings/<id>/verify` | Verify/unverify/mark false positive a finding |
| GET | `/api/risk/finding_context` | Get context-aware risk for a finding |

### Proxy Traffic
| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/proxy/traffic` | Read HAR file, return simplified traffic entries |
| POST | `/api/replay` | Replay HTTP request with optional modifications |

### Risk Assessment
| Method | Endpoint | Description |
|--------|----------|-------------|
| GET/POST | `/api/assets` | Manage assets |
| GET/POST | `/api/risks` | Manage risks |
| POST | `/api/risks/:id/treatment` | Add risk treatment |
| GET | `/api/kris` | Key Risk Indicators |
| GET | `/api/controls` | Security controls |

### Reports & Analytics
| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/export/pdf` | Generate PDF report |
| GET | `/api/export/json` | Export findings as JSON |
| GET | `/api/export/csv` | Export findings as CSV |
| GET | `/api/export/sarif` | Export as SARIF 2.1.0 (GitHub Code Scanning) |
| GET | `/api/scan_history` | Historical scan data |
| GET | `/api/cve/ingest` | Fetch CVEs from 15 sources |

### Tools
| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/tools` | List all 39+ integrated tools with status |
| GET | `/api/auth/bypass_results` | Get auth bypass scan data |

---

## Project Structure

```
Security-assesment/
├── app.py                      # Main Flask application (30,000+ lines)
│   ├── 92+ Scan Modules        # Web (57), Code (11), Network (9), VM (8)
│   ├── 39+ Tool Integrations   # Subprocess + library integrations
│   ├── 31 Attack Chain Patterns # Multi-step exploitation logic
│   ├── Three-Phase Orchestrator # Passive → Discovery → Active testing
│   ├── Universal FP Gate       # _validate_finding() with 9 checks
│   ├── Post-Scan FP Engine     # verify_findings() with 30+ rules
│   ├── MITMProxy Layer         # Traffic capture + 9-category analysis
│   ├── Playwright XSS          # Headless Chromium DOM verification
│   ├── WAFBypass               # 200+ known bypass payloads per WAF type
│   ├── Auto-Verify             # Background sqlmap/dalfox verification
│   ├── CVSS 3.1 Auto-Scorer    # Library-based with fallback
│   ├── Context Risk Scoring    # VulnRisk-inspired per-finding risk
│   ├── CVE Ingestion Pipeline  # 15-source live CVE feeds
│   ├── Risk Assessment Engine  # NIST/ISO/FAIR risk scoring
│   ├── PDF Report Generator    # Executive summary + detailed findings
│   ├── SARIF Export            # GitHub Code Scanning integration
│   ├── Finding Verification    # Verify / Unverify / False Positive workflow
│   ├── Operator Timeline       # Full audit log
│   └── Per-Module Progress     # Real-time module status tracking
├── requirements.txt            # Python dependencies
├── infosec.db                  # SQLite database (auto-created)
├── .secret_key                 # Session secret (auto-generated)
├── tests/
│   └── test_fp_validation.py   # 36 pytest tests for FP validation
├── templates/
│   ├── login.html              # Login page
│   └── infosec_platform.html   # Main UI (5,300+ lines)
└── README.md                   # This file
```

---

## Security Features

### Built-in Protections
- **Rate Limiting** — 10 login attempts/minute, 5 scans/hour
- **Session Security** — HttpOnly, SameSite=Strict cookies
- **CSRF Protection** — Origin/Referer header validation
- **SSRF Prevention** — Cloud metadata endpoint blocking
- **CSP Headers** — Strict content security policy
- **Input Validation** — Request size limits and sanitization
- **Password Hashing** — Werkzeug secure password storage
- **Concurrent Safety** — Proper locking on shared state (findings, assets, progress)
- **Scan Hard Limit** — 3600-second timeout with auto-reset for stuck scans
- **Thread Safety** — ThreadPoolExecutor with cancel_futures for stuck modules

---

## Troubleshooting

**Port already in use:**
```bash
lsof -i :5000
kill -9 <PID>
```

**Tool not found:**
```bash
# Check which tools are installed
which nmap sqlmap ffuf nuclei httpx subfinder gau katana wafw00f mitmdump
# Reinstall missing tools per Prerequisites section
```

**Playwright browser issues:**
```bash
python3 -m playwright install chromium
python3 -m playwright install-deps
```

**Scan stuck or not starting:**
- The scan will auto-reset after `SCAN_HARD_LIMIT + 300` seconds
- Check logs for `NameError` or `TimeoutError` messages
- Ensure all required tools are installed

---

## Disclaimer

This tool is designed for legitimate security assessments and authorized penetration testing only. Users are responsible for obtaining proper authorization before scanning any systems. Unauthorized scanning is illegal.

## License

This project is for authorized security testing and educational purposes only.
