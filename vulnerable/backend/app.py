"""
Hydronet SCADA - vulnerable backend (SKELETON)
CS 437 Project 2 - Municipal Water Distribution

This is the clean foundation: routing, login, session, dashboard, and the
password-reset page. It contains NO vulnerabilities yet. The deliberate vulns
get added into the routes marked with TODO below.

Run:
    pip install -r requirements.txt
    python init_db.py
    python app.py
Then open http://localhost:5000
"""
import re
import os
import random
import time
from datetime import datetime, timedelta
from functools import wraps

from flask import Flask, render_template, request, redirect, url_for, session, flash
from werkzeug.security import check_password_hash, generate_password_hash

from db import get_db, init_app
from lxml import etree
from logging_util import log_from_request

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "dev-secret-change-me")
init_app(app)


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "operator" not in session:
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


@app.route("/")
def home():
    return redirect(url_for("dashboard") if "operator" in session else url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        db = get_db()
        # Parameterized query = SAFE. The SQLi vuln (1.2) is a different page (/search),
        # not the login, so login stays clean (avoids "forced vulnerability" penalty).
        row = db.execute(
            "SELECT * FROM operators WHERE username = ?", (username,)
        ).fetchone()
        if row and check_password_hash(row["password_hash"], password):
            session["operator"] = row["username"]
            session["role"] = row["role"]
            return redirect(url_for("dashboard"))
        flash("Invalid operator ID or password.")
    return render_template("login.html")


@app.route("/dashboard")
@login_required
def dashboard():
    return render_template("index.html", operator=session.get("operator"))


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))

# ---------------------------------------------------------------------------
# VULN 1.1 -- Insecure password reset (brute-forceable)
# ---------------------------------------------------------------------------
# Weak defenses (both deliberately bypassable), per the design doc:
#   1. Rate limiting keyed on the X-Forwarded-For header (spoofable) -> rotate
#      the header for a fresh bucket (Burp Intruder cluster bomb).
#   2. Per-account lockout counter that is RESET whenever a code is requested
#      -> re-request to wipe the counter. Re-requesting keeps the existing
#      valid code (realistic "resend"), so the brute-force target stays fixed.
# Supporting flaws: code is NOT invalidated on a wrong guess, expiry is 24h and
# never checked on verify, the request step enumerates users, and the code is
# generated with random.randint (Mersenne Twister, not `secrets` -- documented,
# not exploited).
# ---------------------------------------------------------------------------

RESET_XFF_LIMIT = 20          # attempts allowed per X-Forwarded-For value / window
RESET_LOCK_THRESHOLD = 10     # per-account wrong guesses before lockout
_reset_rate = {}              # { xff_value: (count, window_start_epoch) }


def _client_key():
    # VULNERABLE: trusts the client-settable X-Forwarded-For header.
    xff = request.headers.get("X-Forwarded-For")
    return xff.split(",")[0].strip() if xff else (request.remote_addr or "?")


def _rate_blocked(key):
    now = time.time()
    count, start = _reset_rate.get(key, (0, now))
    if now - start > 600:          # 10-minute window
        count, start = 0, now
    count += 1
    _reset_rate[key] = (count, start)
    return count > RESET_XFF_LIMIT


@app.route("/reset")
def reset():
    return render_template("reset.html", step=1)


@app.route("/reset/request", methods=["POST"])
def reset_request():
    uid = request.form.get("uid", "").strip()
    db = get_db()
    row = db.execute(
        "SELECT * FROM operators WHERE username = ? OR email = ?", (uid, uid)
    ).fetchone()

    if not row:
        # VULNERABLE: user enumeration (distinct response for unknown accounts).
        return render_template("reset.html", step=1,
                               error="No operator account matches that ID or email.")

    # Keep an existing, still-valid code (realistic "resend") so re-requesting
    # does NOT rotate the brute-force target.
    existing = row["reset_code"]
    still_valid = False
    if existing and row["reset_code_expiry"]:
        try:
            still_valid = datetime.utcnow() < row["reset_code_expiry"]
        except Exception:
            still_valid = False

    # VULNERABLE: weak RNG + short 6-digit code (only generated when needed).
    code = existing if still_valid else str(random.randint(100000, 999999))

    # VULNERABLE: expiry absurdly long and never enforced on verify.
    expiry = datetime.utcnow() + timedelta(hours=24)

    # VULNERABLE: requesting a code RESETS the lockout counter and clears the
    # lock -> the per-account limit is bypassable by re-requesting.
    db.execute(
        "UPDATE operators SET reset_code = ?, reset_code_expiry = ?, "
        "failed_reset_attempts = 0, lock_until = NULL WHERE id = ?",
        (code, expiry, row["id"]),
    )

    print(f"[RESET] recovery code for {row['username']}: {code}")   # 'emailed'
    session["reset_uid"] = row["username"]
    session["reset_verified"] = False
    return render_template("reset.html", step=2, uid=row["username"],
                           message="A 6-digit recovery code was sent to your registered email.")


@app.route("/reset/verify", methods=["POST"])
def reset_verify():
    uid = session.get("reset_uid")
    code = request.form.get("code", "").strip()
    if not uid:
        return render_template("reset.html", step=1, error="Start a password reset first.")

    db = get_db()
    row = db.execute("SELECT * FROM operators WHERE username = ?", (uid,)).fetchone()
    if not row:
        return render_template("reset.html", step=1, error="Start a password reset first.")

    # Weak defense 1: rate limit keyed on X-Forwarded-For (spoofable).
    if _rate_blocked(_client_key()):
        log_from_request(request, attack_type="bruteforce", severity="high",
                         operator=uid, blocked=1)
        return render_template("reset.html", step=2, uid=uid,
                               error="Too many attempts from your address. Try again later.")

    # Weak defense 2: per-account lockout (reset whenever a new code is requested).
    if row["lock_until"]:
        try:
            locked = datetime.utcnow() < row["lock_until"]
        except Exception:
            locked = False

        if locked:
            log_from_request(request, attack_type="bruteforce", severity="high",
                             operator=uid, blocked=1)
            return render_template("reset.html", step=2, uid=uid,
                                   error="Account temporarily locked. Request a new code.")

    # VULNERABLE: expiry NOT checked; code NOT invalidated on a wrong guess.
    if code == str(row["reset_code"]):
        session["reset_verified"] = True
        log_from_request(request, attack_type="bruteforce", severity="high",
                         operator=uid, blocked=0)
        return render_template("reset.html", step=3, uid=uid,
                               message="Code accepted. Set a new password.")

    # wrong guess -> bump the per-account counter, lock at the threshold
    attempts = (row["failed_reset_attempts"] or 0) + 1
    lock_val = (datetime.utcnow() + timedelta(minutes=15)) \
        if attempts >= RESET_LOCK_THRESHOLD else None
    db.execute(
        "UPDATE operators SET failed_reset_attempts = ?, lock_until = ? WHERE id = ?",
        (attempts, lock_val, row["id"]),
    )
    log_from_request(request, attack_type="bruteforce", severity="high",
                     operator=uid, blocked=0)
    return render_template("reset.html", step=2, uid=uid, error="Incorrect code.")


@app.route("/reset/set", methods=["POST"])
def reset_set():
    uid = session.get("reset_uid")
    if not uid or not session.get("reset_verified"):
        return render_template("reset.html", step=1, error="Verify a recovery code first.")

    new_pw = request.form.get("password", "")
    confirm = request.form.get("confirm", "")
    if not new_pw or new_pw != confirm:
        return render_template("reset.html", step=3, uid=uid, error="Passwords do not match.")

    db = get_db()
    db.execute(
        "UPDATE operators SET password_hash = ?, reset_code = NULL, "
        "reset_code_expiry = NULL, failed_reset_attempts = 0, lock_until = NULL "
        "WHERE username = ?",
        (generate_password_hash(new_pw), uid),
    )
    session.pop("reset_uid", None)
    session.pop("reset_verified", None)
    flash("Password updated. Please sign in.")
    return redirect(url_for("login"))

# ---------------------------------------------------------------------------
# PLACEHOLDERS for your other two vulns (add when the schema/endpoints are set)
# ---------------------------------------------------------------------------
# VULN 1.3  SSRF (x3 different features)
#   TODO: add a feature (e.g. /device-check) that fetches a user-supplied
#         URL/IP server-side, lettable to reach internal Modbus hosts (port 502).
# ---------------------------------------------------------------------------

ATTACK_TYPES = ["sqli", "ssrf", "bruteforce", "xxe", "traversal", "modbus_write", "none"]
SEVERITIES = ["low", "medium", "high", "critical"]


@app.route("/monitoring")
@login_required
def monitoring():
    """
    Monitoring & attack-classification dashboard.

    Reads attack_logs (written by log_event()/log_from_request() -- the
    shared logging function every team member's code calls) and shows:
      - total events + a per-attack_type breakdown (the "classification")
      - allowed vs. blocked counts (0 = vulnerable build let it through,
        1 = patched build rejected it)
      - a filterable table of individual events with full request detail

    Only ever does parameterized reads -- this page is not supposed to be
    one of the vulnerabilities, so filters are validated against a fixed
    allow-list before they ever touch SQL.
    """
    db = get_db()

    # Validate filters against known values before using them in SQL --
    # anything else is silently ignored rather than passed through.
    f_type = request.args.get("attack_type") or ""
    f_sev = request.args.get("severity") or ""
    f_type = f_type if f_type in ATTACK_TYPES else ""
    f_sev = f_sev if f_sev in SEVERITIES else ""

    where_parts = []
    params = []
    if f_type:
        where_parts.append("attack_type = ?")
        params.append(f_type)
    if f_sev:
        where_parts.append("severity = ?")
        params.append(f_sev)
    where_sql = ("WHERE " + " AND ".join(where_parts)) if where_parts else ""

    rows = db.execute(
        f"SELECT * FROM attack_logs {where_sql} ORDER BY ts DESC LIMIT 200",
        tuple(params) if params else None,
    ).fetchall()

    type_counts_rows = db.execute(
        "SELECT attack_type, COUNT(*) AS cnt FROM attack_logs GROUP BY attack_type"
    ).fetchall()
    type_counts = {r["attack_type"]: r["cnt"] for r in type_counts_rows}

    blocked_rows = db.execute(
        "SELECT blocked, COUNT(*) AS cnt FROM attack_logs GROUP BY blocked"
    ).fetchall()
    blocked_counts = {int(r["blocked"]): r["cnt"] for r in blocked_rows}

    total = sum(type_counts.values())

    return render_template(
        "monitoring.html",
        rows=rows,
        type_counts=type_counts,
        blocked_counts=blocked_counts,
        total=total,
        attack_types=ATTACK_TYPES,
        severities=SEVERITIES,
        f_type=f_type,
        f_sev=f_sev,
    )

@app.route("/reports/import", methods=["GET", "POST"])
@login_required
def reports_import():
    """
    VULN 1.5 -- Classic XXE (XML External Entity injection).

    Feature (legitimate): operators bulk-import a water-consumption report
    that was exported as XML from field equipment or another reservoir's
    system. They paste the XML and the app extracts title/period/region/
    summary from it.

    The vulnerability: the XML parser is configured with
    resolve_entities=True and no_network=False. That means if the submitted
    XML defines a DOCTYPE with an external entity like:

        <!DOCTYPE report [
          <!ENTITY leak SYSTEM "file:///path/to/some/file">
        ]>

    ...and then uses &leak; anywhere in the document, the parser will fetch
    that file's contents and substitute them in -- so whatever field uses
    &leak; (e.g. <summary>&leak;</summary>) comes back containing the
    stolen file's contents instead of a real summary.

    No input is "intentionally left insecure for no reason" -- this is a
    real import feature; the bug is purely in how the XML parser is
    configured (resolve_entities=True + no_network=False), which is exactly
    the kind of misconfiguration real XXE vulnerabilities come from.
    """
    if request.method == "GET":
        return render_template("report_import.html", result=None, error=None)

    xml_data = request.form.get("xml_data", "")
    result = None
    error = None

    try:
        # VULNERABLE PARSER CONFIG:
        #   resolve_entities=True -> expand <!ENTITY ... SYSTEM "..."> entities
        #   no_network=False      -> also allow http(s):// external entities
        parser = etree.XMLParser(resolve_entities=True, no_network=False, dtd_validation=False)
        tree = etree.fromstring(xml_data.encode("utf-8"), parser=parser)

        result = {
            "title": tree.findtext("title", default="(untitled)"),
            "period": tree.findtext("period", default=""),
            "region": tree.findtext("region", default=""),
            "summary": tree.findtext("summary", default=""),
        }

        # Flag it as "critical" severity if the payload actually tried to
        # declare an external entity -- that's the signature of an XXE
        # attempt, vs. someone just importing a normal report.
        suspicious = "<!ENTITY" in xml_data and "SYSTEM" in xml_data
        log_from_request(
            request,
            attack_type="xxe",
            severity="critical" if suspicious else "low",
            operator=session.get("operator"),
        )

    except Exception as e:
        error = str(e)
        log_from_request(
            request,
            attack_type="xxe",
            severity="medium",
            operator=session.get("operator"),
        )

    return render_template("report_import.html", result=result, error=error)



HERE = os.path.dirname(os.path.abspath(__file__))
LOGS_DIR = os.path.join(HERE, "logs")


@app.route("/logs/export", methods=["GET"])
@login_required
def logs_export():
    """
    VULN 1.6 -- File Path Injection (Directory Traversal).

    Feature (legitimate): operators download a generated log file
    (water level readings, pump start/stop events, operator activity) by
    name, e.g.  /logs/export?file=water_level_log.txt

    The vulnerability: the filename from the user is glued onto LOGS_DIR
    with no check that the result stays inside LOGS_DIR. So a value like

        ../config/plc_config.txt

    makes the path walk back out of logs/ and into a totally different
    folder -- in this project, config/plc_config.txt, which holds the
    internal PLC Modbus endpoint IPs. That's the "sensitive data shows
    IPs of the PLCs" step from the scenario: this leak feeds the next
    stage of the attack (reaching those PLCs directly, e.g. via 1.7).

    A real production bug of this type almost always looks exactly like
    this: a convenience "download by filename" feature with no path
    containment check -- not a contrived input field.
    """
    filename = request.args.get("file", "water_level_log.txt")

    # VULNERABLE: naive join, no normalization/containment check.
    path = os.path.join(LOGS_DIR, filename)

    content = None
    error = None
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            content = f.read()

        # Heuristic: does this look like an actual traversal attempt,
        # vs. someone just picking one of the listed, legitimate files?
        suspicious = (".." in filename) or filename.startswith("/") or (":" in filename)
        log_from_request(
            request,
            attack_type="traversal",
            severity="critical" if suspicious else "low",
            operator=session.get("operator"),
        )
    except Exception as e:
        error = str(e)
        log_from_request(
            request,
            attack_type="traversal",
            severity="medium",
            operator=session.get("operator"),
        )

    available = sorted(os.listdir(LOGS_DIR))
    return render_template(
        "logs_export.html",
        filename=filename,
        content=content,
        error=error,
        available=available,
    )

# ---------------------------------------------------------------------------
# VULN 1.2 -- SQLi past a blacklist filter (strip-based) + client-side layer
# ---------------------------------------------------------------------------
# LAYER 1 (client-side JS in search.html): blocks quotes/keywords before submit.
#          Bypass: Burp/curl send the request directly, skipping the browser.
# LAYER 2 (here): 20+ keyword blacklist that REMOVES each keyword once,
#          case-insensitively, then concatenates the result raw into the SQL.
#   Why it fails:
#     a) Recursive nesting: removing the inner keyword reforms it, because the
#        filter does ONE pass and never re-scans. UNUNIONION -> UNION.
#     b) Inline comments: UN/**/ION has no literal "UNION", so it survives;
#        MariaDB runs /**/ as whitespace. (Comment must be INSIDE the word.)
#     c) Hex literals: 0x61646d696e instead of 'admin' smuggles values past it.
# ---------------------------------------------------------------------------

SQLI_BLACKLIST = [
    "SELECT", "UNION", "INSERT", "UPDATE", "DELETE", "DROP", "ALTER",
    "CREATE", "TRUNCATE", "RENAME", "FROM", "WHERE", "JOIN", "HAVING",
    "ORDER", "GROUP", "INTO", "EXEC", "GRANT", "SLEEP", "BENCHMARK",
    "INFORMATION_SCHEMA", "DATABASE", "VERSION", "CONCAT",
    "LOAD_FILE", "OUTFILE",
]

# For the monitoring log only (classify the RAW term, case-insensitive)
SQLI_INDICATORS = ["UNION", "SELECT", "--", "#", "/*", "0X", "SLEEP(",
                   "BENCHMARK(", "INFORMATION_SCHEMA", "'"]


def _strip_blacklist(term):
    """WEAK sanitizer: remove each keyword ONCE, case-insensitive, no re-scan.
    Stripping is not parameterizing -- that gap is the vulnerability."""
    cleaned = term
    for kw in SQLI_BLACKLIST:
        cleaned = re.sub(kw, "", cleaned, flags=re.IGNORECASE)
    return cleaned


@app.route("/reports/search", methods=["GET"])
@login_required
def reports_search():
    term = request.args.get("q", "")
    results = None
    error = None

    if term:
        is_sqli = any(ind in term.upper() for ind in SQLI_INDICATORS)
        cleaned = _strip_blacklist(term)          # layer 2 "defense"

        # VULNERABLE: cleaned term pasted raw into the query, no parameters.
        sql = (
            "SELECT id, title, period, region, summary FROM reports "
            f"WHERE title LIKE '%{cleaned}%' "
            f"OR region LIKE '%{cleaned}%' "
            f"OR summary LIKE '%{cleaned}%'"
        )
        try:
            results = get_db().execute(sql).fetchall()
        except Exception as e:
            error = f"Query error: {e}"

        log_from_request(
            request,
            attack_type="sqli" if is_sqli else "none",
            severity="high" if is_sqli else "low",
            operator=session.get("operator"), blocked=0,
        )

    return render_template("search.html", term=term, results=results, error=error)

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True, threaded=True)
