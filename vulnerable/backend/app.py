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
import os
from functools import wraps

from flask import Flask, render_template, request, redirect, url_for, session, flash
from werkzeug.security import check_password_hash

from db import get_db, init_app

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
# PASSWORD RESET  ->  VULN 1.1 (insecure password reset, brute-force bypass)
# ---------------------------------------------------------------------------
# Build the VULNERABLE version here:
#   - generate a short numeric reset_code (e.g. 6 digits)
#   - store it on the operator row, "send" it (print to console is fine for demo)
#   - verify endpoint accepts UNLIMITED guesses, ignores reset_code_expiry,
#     and has no lockout  ->  brute-forceable with Burp Intruder
#
# The PATCHED version (later, in /patched) will use:
#   - failed_reset_attempts + lock_until  (rate limit / lockout)
#   - reset_code_expiry                   (code expires)
#   - a long random code, single-use
# ---------------------------------------------------------------------------

@app.route("/reset")
def reset():
    return render_template("reset.html")


@app.route("/reset/request", methods=["POST"])
def reset_request():
    # TODO (1.1): create reset_code for request.form['uid'], store it, "send" it.
    return redirect(url_for("reset"))


@app.route("/reset/verify", methods=["POST"])
def reset_verify():
    # TODO (1.1): compare submitted code to operators.reset_code.
    # VULNERABLE: no attempt limit, no expiry check.
    return redirect(url_for("reset"))


@app.route("/reset/set", methods=["POST"])
def reset_set():
    # TODO (1.1): set the new password_hash once the code was accepted.
    return redirect(url_for("login"))


# ---------------------------------------------------------------------------
# PLACEHOLDERS for your other two vulns (add when the schema/endpoints are set)
# ---------------------------------------------------------------------------
# VULN 1.2  SQL injection past a keyword blacklist
#   TODO: add /search that queries the `reports` table by building the SQL
#         with raw string concatenation + a weak keyword blacklist.
#
# VULN 1.3  SSRF (x3 different features)
#   TODO: add a feature (e.g. /device-check) that fetches a user-supplied
#         URL/IP server-side, lettable to reach internal Modbus hosts (port 502).
# ---------------------------------------------------------------------------


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
