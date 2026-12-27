"""
THE TEAM LOGGING CONTRACT.

Everyone writes attack/activity rows through ONE function so the monitoring
dashboard sees identical rows no matter who produced them.

  * Web routes (login, /search, /reset, XXE page, traversal page):
        from logging_util import log_from_request
        log_from_request(request, attack_type="sqli", severity="high",
                         operator=session.get("operator"))

  * Standalone processes with no Flask request (Member 1's Modbus server):
        from logging_util import log_event
        log_event(source_ip=client_ip, endpoint="modbus:502",
                  http_method="FC16", params={"register": 40001, "value": 999},
                  attack_type="modbus_write", severity="critical")

attack_type must be one of:
    sqli | ssrf | bruteforce | xxe | traversal | modbus_write | none
severity: low | medium | high | critical
blocked: 0 in the vulnerable build, 1 when the patched build refuses the attack.

This helper opens its OWN short-lived DB connection (it does NOT use Flask's g),
so the same function works inside the web app AND inside the separate Modbus
process. Logging never raises -- a logging failure must not break the demo.
"""
import os
import json
from datetime import datetime

import pymysql

try:
    from dotenv import load_dotenv
    load_dotenv()
except Exception:
    pass

VALID_TYPES = {"sqli", "ssrf", "bruteforce", "xxe", "traversal", "modbus_write", "none"}


def _connect():
    return pymysql.connect(
        host=os.environ.get("DB_HOST", "127.0.0.1"),
        port=int(os.environ.get("DB_PORT", "3306")),
        user=os.environ.get("DB_USER", "hydronet"),
        password=os.environ.get("DB_PASSWORD", "hydronet"),
        database=os.environ.get("DB_NAME", "hydronet"),
        autocommit=True,
    )


def log_event(source_ip="", endpoint="", http_method="", params=None,
              operator=None, attack_type="none", severity="low",
              raw_request="", blocked=0):
    """Insert one row into attack_logs. Safe to call from anywhere."""
    if attack_type not in VALID_TYPES:
        attack_type = "none"
    if isinstance(params, (dict, list)):
        params = json.dumps(params, default=str)

    try:
        conn = _connect()
        with conn.cursor() as cur:
            cur.execute(
                """INSERT INTO attack_logs
                   (ts, source_ip, endpoint, http_method, params, operator,
                    attack_type, severity, raw_request, blocked)
                   VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
                (datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S"),
                 source_ip, endpoint, http_method, params, operator,
                 attack_type, severity, raw_request, int(bool(blocked))),
            )
        conn.close()
    except Exception as e:  # noqa: BLE001 - logging must never crash the app
        print(f"[log_event] WARNING: could not write log row: {e}")


def _raw_request(request):
    """Build a crude raw-request string from a Flask request, for the log."""
    try:
        line = f"{request.method} {request.full_path} HTTP/1.1"
        headers = "".join(f"\n{k}: {v}" for k, v in request.headers.items())
        body = request.get_data(as_text=True) or ""
        return f"{line}{headers}\n\n{body}".strip()
    except Exception:  # noqa: BLE001
        return ""


def log_from_request(request, attack_type="none", severity="low",
                     operator=None, params=None, blocked=0):
    """Convenience wrapper for Flask routes: pulls ip/endpoint/method/raw from
    the request object automatically."""
    if params is None:
        params = {k: v for k, v in request.values.items()}
    log_event(
        source_ip=request.remote_addr or "",
        endpoint=request.path,
        http_method=request.method,
        params=params,
        operator=operator,
        attack_type=attack_type,
        severity=severity,
        raw_request=_raw_request(request),
        blocked=blocked,
    )
