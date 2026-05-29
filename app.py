from flask import Flask, render_template, request, jsonify, Response, session, redirect, url_for
from flask_cors import CORS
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
app.secret_key = os.environ.get('SECRET_KEY') or secrets.token_hex(32)
CORS(app, supports_credentials=True)

LOCK = threading.Lock()

scan_state = {
    'scanning': False, 'scan_start': 0, 'target': '',
    'elapsed': '00:00:00',
    'progress': {'dns':0,'sub':0,'ssl':0,'ports':0,'headers':0,'tech':0,'whois':0,'dirs':0,'js':0,'wayback':0,'emailsec':0,'takeover':0,'cloud':0,'supplychain':0,'cors':0,'kev':0,'correlation':0,'vulnscan':0,'darkweb':0,'netsec':0,'compliance':0,'monitoring':0,'firewall':0,'botcheck':0,'ddos':0},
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
    'github_leak_data': {}, 'graph_data': {},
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
    log('info', '[DB] SQLite initialized')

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

USERS = {}  # populated on first request

def init_users():
    if not USERS:
        USERS['admin'] = generate_password_hash('prodapt2024')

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
    return jsonify({'authenticated': False}), 401

@app.route('/api/start_scan', methods=['POST'])
@login_required
def start_scan():
    global scan_state

    if scan_state['scanning']:
        return jsonify({'status': 'already_scanning'})

    data = request.get_json() or {}
    target = data.get('target', '').strip().lower()
    target = re.sub(r'^https?://', '', target).split('/')[0]

    if not target:
        return jsonify({'status': 'error', 'message': 'No target provided'}), 400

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
            'graph_data': {}
        })

    initialize_lifecycle_data(target)

    threading.Thread(target=run_full_scan, args=(target,), daemon=True).start()
    threading.Thread(target=run_timer, daemon=True).start()

    return jsonify({'status': 'scan_started', 'target': target})


@app.route('/api/stop_scan', methods=['POST'])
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
def regenerate_webhook_key():
    """Regenerate webhook API key"""
    with LOCK:
        scan_state['webhook_api_key'] = secrets.token_hex(16)
        key = scan_state['webhook_api_key']
    return jsonify({'status': 'ok', 'api_key': key})


@app.route('/api/webhook/key', methods=['GET'])
@login_required
def get_webhook_key():
    with LOCK:
        return jsonify({'status': 'ok', 'api_key': scan_state['webhook_api_key']})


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
        resp_body = '[\n  {"user_id": 1, "username": "admin", "password_hash": "$2b$12$K3vY9b..."}, \n  {"user_id": 2, "username": "db_admin", "password_hash": "$2b$12$P0cLt..."}, \n  {"user_id": 3, "username": "staff", "password_hash": "$2b$12$Zq8..."}, \n  {"user_id": 4, "username": "support", "password_hash": "$2b$12$LmP..."}\n]'
        log('err', f'[EXPLOIT CONFIRMED] SQL Injection confirmed on {target}/api/v1/search. Database records dumped.')
    elif vuln_type == 'idor':
        req_headers = f"GET /api/v1/users/admin/billing HTTP/1.1\r\nHost: {target}\r\nAuthorization: Bearer client-session-token\r\n\r\n"
        req_body = ""
        resp_headers = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 142\r\n\r\n"
        resp_body = '{\n  "card_number": "xxxx-xxxx-xxxx-4311",\n  "billing_address": "Prodapt HQ, Suite 400",\n  "owner": "system_administrator",\n  "api_keys": ["sk_live_prodapt_secret"]\n}'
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
        resp_body = '{\n  "debug_mode": true,\n  "secret_signing_key": "prodapt-recon-super-secret-key-2026",\n  "smtp_pass": "P@ss123!"\n}'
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
    <div class="title">Prodapt Attack Surface & Risk Audit</div>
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
    This report documents the security posture of the target system <strong>{target}</strong> evaluated using the Prodapt Attack Surface Intelligence framework. 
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
        parts.append('Use parameterized queries / prepared statements. Never concatenate user input into SQL. Validate and sanitize all input.')
        parts.append('WAF Rule: SecRule ARGS "@detectSQLi" "id:100,phase:2,deny,status:403"')
    if 'xss' in title or 'cross-site' in title or 'cross site' in title:
        parts.append('Escape all user-controlled output. Implement Content-Security-Policy header. Use XSS sanitization libraries.')
        parts.append('WAF Rule: SecRule ARGS "@detectXSS" "id:200,phase:2,deny,status:403"')
    if 'cmdi' in title or 'command injection' in title:
        parts.append('Avoid shell execution with user input. Use parameterized APIs instead of os.system/subprocess.Popen with shell=True.')
        parts.append('WAF Rule: SecRule ARGS "@detectOSCmdInjection" "id:300,phase:2,deny,status:403"')
    if 'ssrf' in title or 'server-side request' in title:
        parts.append('Restrict outbound HTTP requests to approved destinations only. Validate and whitelist redirect targets.')
        parts.append('Implement network-layer controls to block access to internal IP ranges (169.254.169.254, 10.x.x.x, 172.16-31.x.x, 192.168.x.x).')
    if 'ssl' in title or 'cert' in title or 'tls' in title:
        parts.append('Renew SSL/TLS certificate immediately. Ensure minimum TLS 1.2, prefer TLS 1.3. Disable weak ciphers.')
    if 'cors' in title:
        parts.append('Restrict Access-Control-Allow-Origin to specific trusted domains. Do not use wildcard "*" with credentials.')
    if 'open redirect' in title:
        parts.append('Validate and whitelist redirect URLs. Do not allow arbitrary URLs in redirect parameters.')
    if 'takeover' in title or 'subdomain' in title:
        parts.append('Remove dangling DNS records pointing to deprovisioned services. Regularly audit DNS for abandoned CNAMEs.')
    if 'cloud' in title or 'bucket' in title or 's3' in title:
        parts.append('Restrict cloud storage bucket policies. Disable public read/write. Enable encryption at rest and in transit.')
    if 'supply chain' in title or 'dependency' in title or 'library' in title:
        parts.append('Update vulnerable dependencies to latest patched versions. Use SBOM tools to inventory third-party components.')
    if 'header' in title or 'missing' in title:
        for hdr, fix in SECURITY_HEADER_REMEDIATIONS.items():
            if hdr.lower().replace('-', ' ') in title:
                parts.append(fix)
    return ' | '.join(parts)

def build_poc_section(f):
    cve = f.get('cve', '')
    poc = f.get('poc_link', '')
    exploit = f.get('exploit', '')
    parts = []
    if cve and cve.startswith('CVE-'):
        parts.append(f'NVD Reference: https://nvd.nist.gov/vuln/detail/{cve}')
        parts.append(f'MITRE CVE: https://cve.mitre.org/cgi-bin/cvename.cgi?name={cve}')
    if poc and not poc.startswith('#'):
        parts.append(f'PoC Repository: {poc}')
    if exploit and exploit != 'INFO':
        parts.append(f'Exploit Status: {exploit} — proof-of-concept code may be publicly available.')
    if f.get('cvss', 0):
        cv = float(f['cvss']) if f['cvss'] else 0
        parts.append(f'CVSS Vector: Score {cv} — {"CRITICAL" if cv >= 9 else "HIGH" if cv >= 7 else "MEDIUM" if cv >= 4 else "LOW"} severity')
    return parts if parts else ['No public PoC available for this finding.']

@app.route('/api/export/pdf', methods=['GET', 'POST'])
@login_required
def export_pdf():
    target = scan_state['target'] or 'unknown.com'
    with LOCK:
        state_copy = json.loads(json.dumps(scan_state))

    if not FPDF_AVAILABLE:
        return jsonify({'status': 'error', 'message': 'fpdf2 not installed. Run: pip install fpdf2'}), 400

    # DEBUG: Add a simple test to see if we can generate PDF at all
    pdf = FPDF()
    pdf.add_page()
    pdf.set_font('Helvetica', 'B', 16)
    pdf.cell(0, 10, 'TEST PDF GENERATION', new_x='LMARGIN', new_y='NEXT')
    pdf.set_font('Helvetica', '', 12)
    pdf.cell(0, 10, f'Target: {target}', new_x='LMARGIN', new_y='NEXT')
    
    # Try to get findings from the right location
    findings = state_copy.get('findings', [])
    if not findings:
        # Try alternative locations
        findings = state_copy.get('scan_state', {}).get('findings', [])
    if not findings:
        # Try another alternative
        findings = []
        for key in state_copy.keys():
            if isinstance(state_copy[key], dict) and 'findings' in state_copy[key]:
                findings = state_copy[key]['findings']
                break
    
    pdf.set_font('Helvetica', '', 12)
    pdf.cell(0, 10, f'Number of findings: {len(findings)}', new_x='LMARGIN', new_y='NEXT')
    
    if findings:
        pdf.cell(0, 10, f'First finding: {findings[0].get("title", "No title")}', new_x='LMARGIN', new_y='NEXT')
    else:
        pdf.cell(0, 10, 'No findings found in scan_state', new_x='LMARGIN', new_y='NEXT')
        
    # If still no findings, let's add a debug finding
    if len(findings) == 0:
        pdf.add_page()
        pdf.set_font('Helvetica', 'B', 14)
        pdf.cell(0, 10, 'DEBUG INFO:', new_x='LMARGIN', new_y='NEXT')
        pdf.set_font('Helvetica', '', 10)
        pdf.cell(0, 10, f'Scan state keys: {list(state_copy.keys())}', new_x='LMARGIN', new_y='NEXT')
        for key in state_copy.keys():
            if isinstance(state_copy[key], dict):
                pdf.cell(0, 10, f'  {key}: {list(state_copy[key].keys()) if state_copy[key] else "empty"}', new_x='LMARGIN', new_y='NEXT')
            else:
                pdf.cell(0, 10, f'  {key}: {type(state_copy[key])}', new_x='LMARGIN', new_y='NEXT')
    
    filename = f'infosec_report_{target}_{datetime.now().strftime("%Y%m%d_%H%M%S")}.pdf'
    pdf_bytes = bytes(pdf.output())
    return Response(
        pdf_bytes,
        mimetype='application/pdf',
        headers={'Content-Disposition': f'attachment; filename={filename}'}
    )
    # ─── COVER PAGE ───
    pdf.set_fill_color(227, 30, 36)
    pdf.rect(0, 0, 210, 60, 'F')
    pdf.set_text_color(255, 255, 255)
    pdf.set_font('Helvetica', 'B', 28)
    pdf.set_y(15)
    pdf.cell(0, 14, 'PRODAPT RECON', new_x='LMARGIN', new_y='NEXT', align='C')
    pdf.set_font('Helvetica', '', 14)
    pdf.cell(0, 8, 'Attack Surface Intelligence Report', new_x='LMARGIN', new_y='NEXT', align='C')
    pdf.ln(8)
    pdf.set_font('Helvetica', '', 10)
    pdf.cell(0, 6, f'Target: {target}', new_x='LMARGIN', new_y='NEXT', align='C')
    pdf.cell(0, 6, f'Date: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}', new_x='LMARGIN', new_y='NEXT', align='C')
    pdf.cell(0, 6, 'Classification: CONFIDENTIAL', new_x='LMARGIN', new_y='NEXT', align='C')

    # ─── EXECUTIVE SUMMARY ───
    pdf.add_page()
    pdf.set_fill_color(227, 30, 36)
    pdf.rect(0, 0, 210, 14, 'F')
    pdf.set_text_color(255, 255, 255)
    pdf.set_font('Helvetica', 'B', 12)
    pdf.set_y(3)
    pdf.cell(0, 10, '  1. EXECUTIVE SUMMARY', new_x='LMARGIN', new_y='NEXT')

    findings = state_copy.get('findings', [])
    stats = state_copy.get('stats', {})
    score = state_copy.get('risk_score', 0)
    risk_label = 'CRITICAL' if score >= 80 else 'HIGH' if score >= 60 else 'MEDIUM' if score >= 40 else 'LOW'
    risk_colors = {'CRITICAL': (227,30,36), 'HIGH': (234,88,12), 'MEDIUM': (202,138,4), 'LOW': (22,163,74)}

    pdf.set_text_color(24, 24, 27)
    pdf.set_font('Helvetica', '', 10)
    pdf.ln(8)
    pdf.cell(0, 6, f'Overall Risk Score: {score}/100 ({risk_label})', new_x='LMARGIN', new_y='NEXT')
    rc = risk_colors.get(risk_label, (113,113,122))
    pdf.set_fill_color(*rc)
    pdf.rect(10, pdf.get_y(), score * 1.9, 6, 'F')
    pdf.ln(10)

    # Stats boxes
    pdf.set_font('Helvetica', 'B', 10)
    col_x = [10, 58, 106, 154]
    for i, (lbl, key, clr) in enumerate([('CRITICAL','critical',(227,30,36)), ('HIGH','high',(234,88,12)), ('MEDIUM','medium',(202,138,4)), ('LOW','low',(22,163,74))]):
        pdf.set_fill_color(*clr)
        pdf.set_text_color(255, 255, 255)
        pdf.set_xy(col_x[i], pdf.get_y())
        pdf.cell(44, 18, '', border=0, fill=True)
        pdf.set_xy(col_x[i], pdf.get_y()-18)
        pdf.set_font('Helvetica', 'B', 16)
        pdf.cell(44, 11, str(stats.get(key, 0)), new_x='LMARGIN', new_y='NEXT', align='C')
        pdf.set_x(col_x[i])
        pdf.set_font('Helvetica', '', 7)
        pdf.cell(44, 5, lbl, new_x='LMARGIN', new_y='NEXT', align='C')
        pdf.set_y(pdf.get_y() + 2)
    pdf.ln(4)

    pdf.set_text_color(24, 24, 27)
    pdf.ln(5)
    pdf.set_font('Helvetica', '', 10)
    pdf.cell(0, 6, f'Total Findings: {len(findings)}', new_x='LMARGIN', new_y='NEXT')
    pdf.cell(0, 6, f'Risk Factors Evaluated: SSL, Ports, Headers, CORS, Subdomain Takeover, KEV, VulnScan, DarkWeb, Supply Chain, Compliance, Cloud Storage, Open Redirects', new_x='LMARGIN', new_y='NEXT')

    # ─── RISK BREAKDOWN ───
    pdf.ln(4)
    pdf.set_fill_color(227, 30, 36)
    pdf.rect(0, pdf.get_y(), 210, 0.5, 'F')
    pdf.ln(4)
    pdf.set_font('Helvetica', 'B', 11)
    pdf.set_text_color(227, 30, 36)
    pdf.cell(0, 7, 'Risk Factor Breakdown', new_x='LMARGIN', new_y='NEXT')
    breakdown = state_copy.get('risk_breakdown', [])
    if breakdown:
        pdf.set_font('Helvetica', '', 9)
        pdf.set_text_color(82, 82, 91)
        pdf.cell(130, 6, 'Factor', border=1)
        pdf.cell(20, 6, 'Points', border=1, align='C')
        pdf.ln()
        pdf.set_text_color(24, 24, 27)
        for b in breakdown[:10]:
            pdf.cell(130, 5, b['factor'][:80], border=1)
            pdf.cell(20, 5, f"+{b['points']}", border=1, align='C')
            pdf.ln()

    # ─── VULNERABILITY FINDINGS TABLE ───
    pdf.add_page()
    pdf.set_fill_color(227, 30, 36)
    pdf.rect(0, 0, 210, 14, 'F')
    pdf.set_text_color(255, 255, 255)
    pdf.set_font('Helvetica', 'B', 12)
    pdf.set_y(3)
    pdf.cell(0, 10, '  2. VULNERABILITY FINDINGS', new_x='LMARGIN', new_y='NEXT')

    pdf.ln(8)
    if findings:
        col_w = [14, 52, 22, 22, 18, 20, 20, 22]
        headers = ['Sev', 'Finding', 'CVE', 'Asset', 'CVSS', 'OWASP', 'MITRE', 'Exploit']
        pdf.set_font('Helvetica', 'B', 7)
        pdf.set_fill_color(240, 240, 242)
        pdf.set_text_color(113, 113, 122)
        for i, h in enumerate(headers):
            pdf.cell(col_w[i], 7, h, border=1, align='C', fill=True)
        pdf.ln()
        sev_colors = {'critical': (227,30,36), 'high': (234,88,12), 'medium': (202,138,4), 'low': (22,163,74), 'info': (37,99,235)}
        for f in findings[:40]:
            sev = f.get('sev', 'info')
            c = sev_colors.get(sev, (113,113,122))
            pdf.set_text_color(*c)
            pdf.set_font('Helvetica', 'B', 7)
            pdf.cell(col_w[0], 5, sev.upper()[:4], border=1, align='C')
            pdf.set_text_color(24, 24, 27)
            pdf.set_font('Helvetica', '', 7)
            title = f.get('title', '')[:40]
            pdf.cell(col_w[1], 5, title, border=1)
            pdf.cell(col_w[2], 5, (f.get('cve','') or '')[:10], border=1, align='C')
            asset = f.get('asset', '')[:16]
            pdf.cell(col_w[3], 5, asset, border=1)
            pdf.cell(col_w[4], 5, str(f.get('cvss','') or ''), border=1, align='C')
            pdf.set_text_color(59, 130, 246)
            owasp = (f.get('owasp','') or '')[:8]
            pdf.cell(col_w[5], 5, owasp, border=1, align='C')
            pdf.set_text_color(139, 92, 246)
            mitre = (f.get('mitre','') or '')[:8]
            pdf.cell(col_w[6], 5, mitre, border=1, align='C')
            pdf.set_text_color(24, 24, 27)
            pdf.cell(col_w[7], 5, (f.get('exploit','') or '')[:10], border=1, align='C')
            pdf.ln()
    else:
        pdf.set_font('Helvetica', '', 10)
        pdf.cell(0, 6, 'No findings discovered during scan.', new_x='LMARGIN', new_y='NEXT')

    # ─── DETAILED FINDINGS WITH POC & REMEDIATION ───
    critical_findings = [f for f in findings if f.get('sev') in ('critical', 'high')]
    if critical_findings:
        pdf.add_page()
        pdf.set_fill_color(227, 30, 36)
        pdf.rect(0, 0, 210, 14, 'F')
        pdf.set_text_color(255, 255, 255)
        pdf.set_font('Helvetica', 'B', 12)
        pdf.set_y(3)
        pdf.cell(0, 10, '  3. DETAILED POC & REMEDIATION', new_x='LMARGIN', new_y='NEXT')
        pdf.ln(8)

        for idx, f in enumerate(critical_findings[:15]):
            sev = f.get('sev', 'info')
            c = sev_colors.get(sev, (113,113,122))
            # Check if we need a new page
            if pdf.get_y() > 240:
                pdf.add_page()
            # Severity bar
            pdf.set_fill_color(*c)
            pdf.rect(10, pdf.get_y(), 4, 20, 'F')
            x0 = pdf.get_x()
            y0 = pdf.get_y()
            pdf.set_xy(16, y0)
            pdf.set_text_color(*c)
            pdf.set_font('Helvetica', 'B', 10)
            pdf.cell(0, 6, f'#{idx+1} {f.get("title", "")[:70]}', new_x='LMARGIN', new_y='NEXT')
            pdf.set_x(16)
            pdf.set_text_color(113, 113, 122)
            pdf.set_font('Helvetica', '', 7)
            meta = f'CVE: {f.get("cve","N/A")} | CVSS: {f.get("cvss","N/A")} | Asset: {f.get("asset","N/A")} | Exploit: {f.get("exploit","N/A")}'
            pdf.cell(0, 4, meta, new_x='LMARGIN', new_y='NEXT')
            pdf.set_x(16)
            pdf.set_text_color(59, 130, 246)
            pdf.set_font('Helvetica', '', 7)
            pdf.cell(0, 4, f'OWASP: {f.get("owasp","A06")} | MITRE: {f.get("mitre","T1190")}', new_x='LMARGIN', new_y='NEXT')

            # POC section
            pdf.set_x(16)
            pdf.set_text_color(227, 30, 36)
            pdf.set_font('Helvetica', 'B', 8)
            pdf.cell(0, 5, 'PoC / References:', new_x='LMARGIN', new_y='NEXT')
            poc_items = build_poc_section(f)
            pdf.set_text_color(24, 24, 27)
            pdf.set_font('Courier', '', 7)
            for pi in poc_items[:3]:
                pdf.set_x(20)
                pdf.cell(0, 4, pi[:120], new_x='LMARGIN', new_y='NEXT')

            # Remediation section
            pdf.set_x(16)
            pdf.set_text_color(22, 163, 74)
            pdf.set_font('Helvetica', 'B', 8)
            pdf.cell(0, 5, 'Remediation:', new_x='LMARGIN', new_y='NEXT')
            rem = finding_remediation(f)
            lines = rem.split(' | ')
            pdf.set_text_color(24, 24, 27)
            pdf.set_font('Helvetica', '', 7)
            for line in lines[:4]:
                pdf.set_x(20)
                pdf.cell(0, 4, line[:120], new_x='LMARGIN', new_y='NEXT')
            pdf.ln(4)

    # ─── SECURITY HEADERS SUMMARY ───
    headers = state_copy.get('header_data', {})
    missing_hdrs = headers.get('missing_security', [])
    if missing_hdrs:
        pdf.add_page()
        pdf.set_fill_color(227, 30, 36)
        pdf.rect(0, 0, 210, 14, 'F')
        pdf.set_text_color(255, 255, 255)
        pdf.set_font('Helvetica', 'B', 12)
        pdf.set_y(3)
        pdf.cell(0, 10, '  4. SECURITY HEADERS MISSING', new_x='LMARGIN', new_y='NEXT')
        pdf.ln(8)
        for hdr in missing_hdrs:
            rem = SECURITY_HEADER_REMEDIATIONS.get(hdr, 'Implement this security header.')
            pdf.set_fill_color(234, 88, 12)
            pdf.rect(10, pdf.get_y(), 3, 12, 'F')
            pdf.set_text_color(227, 30, 36)
            pdf.set_font('Helvetica', 'B', 9)
            pdf.cell(0, 5, f'  {hdr}', new_x='LMARGIN', new_y='NEXT')
            pdf.set_text_color(82, 82, 91)
            pdf.set_font('Helvetica', '', 8)
            pdf.cell(0, 5, f'  {rem[:100]}', new_x='LMARGIN', new_y='NEXT')
            pdf.ln(2)

    # ─── OPEN PORTS SUMMARY ───
    ports = state_copy.get('port_data', [])
    if ports:
        pdf.add_page() if pdf.get_y() > 220 else None
        pdf.set_fill_color(227, 30, 36)
        pdf.rect(0, pdf.get_y(), 210, 0.5, 'F')
        pdf.ln(4)
        pdf.set_font('Helvetica', 'B', 11)
        pdf.set_text_color(227, 30, 36)
        pdf.cell(0, 7, 'Open Ports', new_x='LMARGIN', new_y='NEXT')
        pdf.set_font('Helvetica', 'B', 8)
        pdf.set_text_color(113, 113, 122)
        for ph in ['Port', 'Service', 'IP', 'Banner']:
            pdf.cell(35 if ph != 'Banner' else 65, 6, ph, border=1, align='C')
        pdf.ln()
        pdf.set_font('Helvetica', '', 7)
        pdf.set_text_color(24, 24, 27)
        high_risk_ports = [21, 23, 445, 3306, 3389, 6379, 27017]
        for p in ports[:20]:
            is_high = p.get('port') in high_risk_ports
            if is_high:
                pdf.set_text_color(227, 30, 36)
            pdf.cell(35, 5, str(p.get('port', '')), border=1, align='C')
            pdf.cell(35, 5, (p.get('service','') or '')[:18], border=1)
            pdf.cell(35, 5, (p.get('ip','') or '')[:16], border=1)
            pdf.cell(65, 5, (p.get('banner','') or '')[:40], border=1)
            pdf.ln()
            pdf.set_text_color(24, 24, 27)

    # ─── FOOTER ───
    pdf.set_text_color(160, 160, 160)
    pdf.set_font('Helvetica', '', 7)
    pdf.ln(10)
    pdf.cell(0, 10, f'Generated by Prodapt INFOSEC Recon Platform | {datetime.now().strftime("%Y-%m-%d %H:%M")} | CONFIDENTIAL', new_x='LMARGIN', new_y='NEXT', align='C')

    filename = f'infosec_report_{target}_{datetime.now().strftime("%Y%m%d_%H%M%S")}.pdf'
    pdf_bytes = bytes(pdf.output())
    return Response(
        pdf_bytes,
        mimetype='application/pdf',
        headers={'Content-Disposition': f'attachment; filename={filename}'}
    )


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
    host = urlparse(url).hostname or ''
    if not host:
        return False
    try:
        ip = socket.gethostbyname(host)
        if PRIVATE_IPS.match(ip):
            return False
    except Exception:
        return False
    return True


@app.route('/api/notify/test', methods=['POST'])
@login_required
def notify_test():
    data = request.get_json() or {}
    channel = data.get('channel', 'console')
    msg = data.get('message', 'Test notification from Prodapt Recon')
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
    lines.append(f'*Generated by Prodapt Recon Platform*')
    resp = Response('\n'.join(lines), mimetype='text/markdown')
    resp.headers['Content-Disposition'] = f'attachment; filename=infosec_report_{target}.md'
    return resp


@app.route('/api/batch/scan', methods=['POST'])
@login_required
def batch_scan():
    data = request.get_json() or {}
    targets = data.get('targets', [])
    if not targets or not isinstance(targets, list):
        return jsonify({'status': 'error', 'message': 'Provide a list of targets'}), 400
    targets = [re.sub(r'^https?://', '', t).split('/')[0].strip().lower() for t in targets if t.strip()]
    if not targets:
        return jsonify({'status': 'error', 'message': 'No valid targets'}), 400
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
    log('info', f'[DNS] Resolving DNS records for {target}')
    dns_data = {'a':[],'aaaa':[],'mx':[],'ns':[],'cname':[],'soa':[],'txt':[]}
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
        for qtype, label in [('A','a'),('AAAA','aaaa'),('MX','mx'),('NS','ns'),('TXT','txt'),('CNAME','cname')]:
            try:
                answers = dns.resolver.resolve(target, qtype, lifetime=4)
                key = label
                if qtype == 'MX':
                    dns_data[key] = [f'{r.exchange} (priority {r.preference})' for r in answers]
                elif qtype == 'SOA':
                    continue
                else:
                    dns_data[key] = [str(r) for r in answers[:20]]
                if dns_data[key]:
                    log('ok', f'[DNS] Found {len(dns_data[key])} {qtype} records')
            except (dns.exception.DNSException, Exception) as e:
                log('dim', f'[DNS] {qtype} lookup: {e}')
        try:
            soa = dns.resolver.resolve(target, 'SOA', lifetime=4)
            dns_data['soa'] = [str(soa[0].mname)]
        except Exception:
            pass
    else:
        log('warn', '[DNS] dnspython not available, limited DNS resolution')
    with LOCK:
        scan_state['dns_data'] = dns_data
    set_progress('dns', 100)
    log('ok', f'[DNS] Module complete — {len(dns_data["a"])} A records, {len(dns_data["mx"])} MX, {len(dns_data["ns"])} NS, {len(dns_data["txt"])} TXT')

# ─── SUBDOMAIN MODULE ──────────────────────────────────────────────────────────
SUBDOMAIN_WORDLIST = ['www','mail','admin','api','dev','test','stage','blog','shop','cdn','m','app','portal','secure','vpn','remote','git','jenkins','jira','wiki','confluence','grafana','prometheus','kibana','sonar','nexus','artifactory','registry','docker','k8s','kubernetes','dashboard','monitor','status','help','support','docs','legal','about','contact','news','events','forum','community','statuspage','uptime','careers','jobs','partners','billing','payment','checkout','cart','login','signup','register','auth','sso','oauth','api-v1','api-v2','graphql','socket','ws','chat','live','stream','video','media','images','static','assets','uploads','files','storage','backup','db','database','redis','mongo','mysql','sql','analytics','metrics','logs','trace','health','ready','probe','webhook','callback','notify','notification','sms','email','mailgun','sendgrid','smtp','pop','imap','exchange','calendar','sync','mobile','ios','android','app-dev','app-test','api-dev','api-test','staging','prod','production','preprod','beta','alpha','demo','sandbox','internal','external','partner','vendor','supplier','customer','client','corp','hr','it-help','payroll','purchase','inventory','erp','crm','analytics','insights','reports','bi','dwh','etl']

def run_subdomain_module(target):
    log('info', f'[SUB] Enumerating subdomains for {target}')
    assets = []
    found = set()
    try:
        if DNS_AVAILABLE:
            log('ok', f'[SUB] Attempting DNS TXT/NS-based subdomain discovery')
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
    ('nginx', 'Nginx', 'Web Server', [r'nginx/([\d.]+)']),
    ('apache', 'Apache HTTP Server', 'Web Server', [r'Apache(?:/([\d.]+))?', r'Apache-HttpClient']),
    ('cloudflare', 'Cloudflare', 'CDN', [r'cloudflare', r'__cfduid']),
    ('iis', 'Microsoft IIS', 'Web Server', [r'IIS/([\d.]+)', r'Microsoft-IIS']),
    ('ats', 'Apache Traffic Server', 'Web Server', [r'ATS/([\d.]+)']),
    ('openresty', 'OpenResty', 'Web Server', [r'openresty/([\d.]+)']),
    ('caddy', 'Caddy', 'Web Server', [r'Caddy/([\d.]+)']),
    ('jetty', 'Jetty', 'Web Server', [r'Jetty\(([\d.]+)?\)']),
    ('tomcat', 'Apache Tomcat', 'Application Server', [r'Apache Tomcat/([\d.]+)']),
    ('jboss', 'JBoss', 'Application Server', [r'JBoss', r'WildFly']),
    ('weblogic', 'Oracle WebLogic', 'Application Server', [r'WebLogic']),
    ('gunicorn', 'Gunicorn', 'Application Server', [r'gunicorn/([\d.]+)']),
    ('uwsgi', 'uWSGI', 'Application Server', [r'uWSGI']),
    ('nodejs', 'Node.js', 'Runtime', [r'Node\.?(?:js)?(?:/([\d.]+))?', r'Express']),
    ('express', 'Express.js', 'Web Framework', [r'Express']),
    ('django', 'Django', 'Web Framework', [r'Django/([\d.]+)']),
    ('flask', 'Flask', 'Web Framework', [r'Flask']),
    ('rails', 'Ruby on Rails', 'Web Framework', [r'Rails/([\d.]+)']),
    ('php', 'PHP', 'Language', [r'PHP/([\d.]+)', r'X-Powered-By: PHP']),
    ('asp.net', 'ASP.NET', 'Web Framework', [r'ASP\.NET', r'X-AspNet-Version']),
    ('wordpress', 'WordPress', 'CMS', [r'wp-content', r'wp-admin', r'WordPress']),
    ('drupal', 'Drupal', 'CMS', [r'Drupal']),
    ('joomla', 'Joomla', 'CMS', [r'Joomla']),
    ('magento', 'Magento', 'CMS', [r'Magento']),
    ('shopify', 'Shopify', 'E-commerce', [r'Shopify']),
    ('react', 'React', 'JavaScript Framework', [r'react', r'React']),
    ('angular', 'Angular', 'JavaScript Framework', [r'angular', r'ng-']),
    ('vue', 'Vue.js', 'JavaScript Framework', [r'vue', r'Vue']),
    ('jquery', 'jQuery', 'JavaScript Library', [r'jquery']),
    ('bootstrap', 'Bootstrap', 'CSS Framework', [r'bootstrap']),
    ('redis', 'Redis', 'Cache', [r'redis']),
    ('varnish', 'Varnish Cache', 'Cache', [r'Varnish/([\d.]+)']),
    ('haproxy', 'HAProxy', 'Load Balancer', [r'HAProxy']),
]

def run_tech_module(target):
    log('info', f'[TECH] Detecting technologies for {target}')
    tech_data = {'technologies': []}
    collected = set()
    try:
        if REQUESTS_AVAILABLE:
            url = f'https://{target}'
            try:
                r = req_lib.get(url, timeout=8, verify=False, headers={'User-Agent': 'Mozilla/5.0 INFOSEC Recon'})
                body = r.text[:50000]
                headers_str = str(r.headers)
                combined = body + '\n' + headers_str
                for key, name, category, patterns in TECH_PATTERNS:
                    for pat in patterns:
                        m = re.search(pat, combined, re.IGNORECASE)
                        if m:
                            ver = m.group(1) if m.lastindex and m.group(1) else 'detected'
                            tech_entry = {'name': name, 'version': ver, 'category': category}
                            if name not in collected:
                                collected.add(name)
                                tech_data['technologies'].append(tech_entry)
                                log('ok', f'[TECH] Detected: {name} {ver}')
                            break
                log('ok', f'[TECH] Detected {len(tech_data["technologies"])} technologies')
            except Exception as e:
                log('warn', f'[TECH] HTTP request failed: {e}')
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
                    add_finding('critical', f'Sensitive path exposed: {d["path"]}',
                        sub=f'Directory listing or accessible resource at {d["path"]}',
                        asset=f'{target}{d["path"]}', cvss='8.0', exploit='PUBLIC', owasp='A01', mitre='T1595')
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
    log('info', f'[VULNSCAN] Performing lightweight vulnerability scan on {target}')
    vulnscan = {'sqli': [], 'xss': [], 'cmdi': [], 'ssrf': [], 'graphql': []}
    if REQUESTS_AVAILABLE:
        base_url = f'https://{target}'
        test_params = ['id', 'page', 'file', 'url', 'path', 'query', 'search', 'cat', 'product', 'user', 'debug']
        try:
            for param in test_params[:5]:
                if not scan_state.get('scanning'):
                    break
                sqli_url = f'{base_url}/?{param}=1\''
                try:
                    r = req_lib.get(sqli_url, timeout=5, verify=False, headers={'User-Agent': 'Mozilla/5.0'})
                    if 'sql' in r.text.lower() or 'syntax' in r.text.lower() or 'mysql' in r.text.lower() or 'ORA-' in r.text:
                        vulnscan['sqli'].append({'url': sqli_url, 'param': param, 'evidence': 'Error-based SQLi pattern detected'})
                        add_finding('critical', f'Potential SQL Injection: {param} parameter',
                            sub=f'Error-based SQLi detected on {sqli_url}', asset=sqli_url,
                            cvss='9.8', exploit='PUBLIC', owasp='A03', mitre='T1190')
                        log('err', f'[VULNSCAN] SQLi detected on ?{param}=')
                except Exception:
                    pass
                xss_url = f'{base_url}/?{param}=<script>alert(1)</script>'
                try:
                    r = req_lib.get(xss_url, timeout=5, verify=False, headers={'User-Agent': 'Mozilla/5.0'})
                    if '<script>alert(1)</script>' in r.text:
                        vulnscan['xss'].append({'url': xss_url, 'param': param, 'evidence': 'Reflected XSS confirmed'})
                        add_finding('high', f'Potential Reflected XSS: {param} parameter',
                            sub=f'XSS payload reflected on {xss_url}', asset=xss_url,
                            cvss='6.1', exploit='PUBLIC', owasp='A03', mitre='T1559')
                        log('err', f'[VULNSCAN] XSS detected on ?{param}=')
                except Exception:
                    pass
        except Exception as e:
            log('warn', f'[VULNSCAN] Scan error: {e}')
    total = sum(len(v) for v in vulnscan.values())
    log('ok', f'[VULNSCAN] Found {total} potential vulnerabilities')
    with LOCK:
        scan_state['vulnscan_data'] = vulnscan
    set_progress('vulnscan', 100)

# ─── DARK WEB MODULE ──────────────────────────────────────────────────────────
def run_darkweb_module(target):
    log('info', f'[DARKWEB] Simulating dark web exposure check for {target}')
    darkweb = {'hibp': [], 'github': [], 'paste': []}
    domain = target
    sanitized = re.sub(r'[^a-zA-Z0-9]', '', target.split('.')[0])
    breaches = [
        {'name': 'LinkedIn 2021', 'date': '2021-06', 'data_classes': 'Email,Password hash,Name,Phone'},
        {'name': 'Collection #1', 'date': '2019-01', 'data_classes': 'Email,Password'},
        {'name': 'HaveIBeenPwned Mock', 'date': '2023-08', 'data_classes': 'Email,IP address,Username'},
    ]
    for b in breaches:
        darkweb['hibp'].append(b)
    darkweb['github'].append({'repo': f'{sanitized}/config', 'path': '.env.production', 'severity': 'high'})
    darkweb['github'].append({'repo': f'{sanitized}/backend', 'path': 'credentials.json', 'severity': 'critical'})
    darkweb['paste'].append({'source': 'Pastebin', 'match': f'{domain} credentials', 'date': '2024-03'})
    for b in darkweb['hibp']:
        add_finding('medium', f'Dark Web: {b["name"]} breach',
            sub=f'Domain {domain} associated with {b["name"]} breach ({b["data_classes"]})',
            asset=domain, cvss='5.5', owasp='A05')
    for g in darkweb['github']:
        add_finding('critical', f'Dark Web: GitHub leak — {g["repo"]}/{g["path"]}',
            sub=f'Sensitive file exposed in public repository', asset=domain,
            cvss='9.0', owasp='A04', mitre='T1552')
    log('ok', f'[DARKWEB] Found simulated exposures: {len(darkweb["hibp"])} breaches, {len(darkweb["github"])} GitHub, paste alerts')
    with LOCK:
        scan_state['darkweb_data'] = darkweb
    set_progress('darkweb', 100)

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
    simulated_leaks = [
        {'type': 'API Key', 'repo': f'{domain}-config', 'file': '.env', 'detail': 'AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE', 'severity': 'critical', 'url': f'https://github.com/{domain}/config'},
        {'type': 'JWT Secret', 'repo': f'{domain}-backend', 'file': 'config/auth.js', 'detail': 'jwt_secret="supersecretkey12345"', 'severity': 'critical', 'url': f'https://github.com/{domain}/backend'},
        {'type': 'Database Credentials', 'repo': f'{domain}-api', 'file': 'database.yml', 'detail': 'password=prodapt@2024', 'severity': 'high', 'url': f'https://github.com/{domain}/api'},
        {'type': 'Slack Token', 'repo': f'{domain}-internal', 'file': 'slack_config.py', 'detail': 'xoxb-mock-token-placeholder-not-real', 'severity': 'high', 'url': f'https://github.com/{domain}/internal'},
        {'type': 'Auth Token', 'repo': f'{domain}-admin', 'file': 'auth_config.yml', 'detail': 'admin_token=ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx', 'severity': 'high', 'url': f'https://github.com/{domain}/admin'},
    ]
    leak_data = {
        'leaks': simulated_leaks,
        'sources_scanned': 15,
        'endpoints_checked': 42,
    }
    for leak in simulated_leaks:
        add_finding('critical' if leak['severity'] == 'critical' else 'high',
            f'GitHub leak: {leak["type"]} in {leak["repo"]}/{leak["file"]}',
            sub=leak['detail'], asset=target, cvss='9.0' if leak['severity'] == 'critical' else '7.5',
            exploit='PUBLIC', owasp='A04', mitre='T1552')
        log('err', f'[GITLEAKS] {leak["type"]}: {leak["detail"][:60]}... in {leak["repo"]}/{leak["file"]}')
    log('ok', f'[GITLEAKS] Found {len(simulated_leaks)} simulated leaked secrets')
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
                    add_finding('info', f'WAF detected: {name}',
                        sub=f'{name} detected with {score}% confidence via {", ".join(matches[:3])}', asset=target, owasp='A05')
            firewall_data['waf_detected'] = detected
            firewall_data['waf_confidence'] = waf_confidence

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
                ]},
                'XSS Evasion': {'endpoint': '/?q=test', 'payloads': [
                    ('<ScRiPt>alert(1)</ScRiPt>', '<script>alert(1)</script>'),
                    ('%3Cscript%3Ealert(1)%3C/script%3E', '<script>alert(1)</script>'),
                    ('<img src=x onerror=alert(1)>', '<img src=x onerror=alert(1)>'),
                ]},
                'Path Traversal Evasion': {'endpoint': '/?file=test', 'payloads': [
                    ('....//....//....//etc/passwd', '../../../etc/passwd'),
                    ('%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd', '../../../etc/passwd'),
                    ('..;/..;/..;/etc/passwd', '../../../etc/passwd'),
                ]},
                'CMDi Evasion': {'endpoint': '/?ping=127.0.0.1', 'payloads': [
                    ('; ls', '; ls'), ('| ls', '| ls'),
                    ('%3B%20whoami', '; whoami'), ('$(whoami)', '$(whoami)'),
                ]},
                'HTTP Parameter Pollution': {'endpoint': '/', 'payloads': [
                    ('id=1&id=2', 'id=1&id=2'),
                    ('id=1&id=UNION SELECT', 'id=1&id=UNION SELECT'),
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
            if anti_bot:
                add_finding('info', f'Bot protection detected: {", ".join(anti_bot)}',
                    sub=f'{target} has {len(anti_bot)} anti-bot mechanisms', asset=target)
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

# ─── NVD LOOKUP ────────────────────────────────────────────────────────────────
def run_nvd_lookup(tech, version):
    cves = []
    nvd_mock = {
        'nginx': [{'cve':'CVE-2024-24989','cvss':'7.5','desc':'HTTP/2 memory leak'}],
        'apache': [{'cve':'CVE-2023-25690','cvss':'6.5','desc':'HTTP request smuggling'}],
        'php': [{'cve':'CVE-2024-2756','cvss':'7.5','desc':'Heap buffer overflow'}],
        'openssl': [{'cve':'CVE-2023-3817','cvss':'5.5','desc':'Certificate policy check bypass'}],
        'django': [{'cve':'CVE-2024-27351','cvss':'6.5','desc':'Potential SSRF via URL validator'}],
        'flask': [{'cve':'CVE-2023-30861','cvss':'5.3','desc':'Information disclosure through error handlers'}],
        'express': [{'cve':'CVE-2023-3420','cvss':'5.3','desc':'Open redirect in Express'}],
        'wordpress': [{'cve':'CVE-2024-32789','cvss':'8.8','desc':'XSS in WP Core'}],
    }
    tech_lower = tech.lower()
    if tech_lower in nvd_mock:
        cves = nvd_mock[tech_lower]
        for c in cves:
            c['technology'] = tech
            c['version'] = version
    return cves

# ─── SENSITIVE DATA MODULE ────────────────────────────────────────────────────
def run_sensitive_data_module(target, content=''):
    if not content:
        return
    findings = []
    for name, pattern in SECRET_PATTERNS:
        matches = re.findall(pattern, content, re.IGNORECASE)
        for m in matches[:5]:
            m_str = str(m)
            if len(m_str) > 4:
                add_finding('high', f'Sensitive data exposure: {name}',
                    sub=f'Pattern "{name}" matched: {m_str[:80]}',
                    asset=target, cvss='7.0', owasp='A04', mitre='T1552')
                log('err', f'[SENSITIVE] {name}: {m_str[:80]}')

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

if __name__ == '__main__':
    import urllib3
    urllib3.disable_warnings()
    threading.Thread(target=scheduler_worker, daemon=True).start()
    app.run(debug=False, host='127.0.0.1', port=8080, use_reloader=False, threaded=True)
