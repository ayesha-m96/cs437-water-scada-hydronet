"""
Database helper MySQL/MariaDB version (PyMySQL).

The rest of the app (Ayesha's login, your /search, etc.) was written against
SQLite's style:

    row = db.execute("SELECT * FROM operators WHERE username = ?", (u,)).fetchone()

PyMySQL doesn't offer connection.execute() and uses %s instead of ? for
placeholders. Rather than force everyone to rewrite their queries, this file
wraps the PyMySQL connection in a thin shim that keeps the SQLite-style calls
working. That means:

  * Ayesha's login code does NOT change.
  * Your parameterized queries keep using ? placeholders.
  * Your VULNERABLE /search (raw string concatenation, no params) runs the
    query untouched -- including LIKE '%term%' -- so the SQLi demo behaves.

Rows come back as dicts, so row["username"] works exactly like before.
"""
import os
import pymysql
from flask import g

try:
    from dotenv import load_dotenv
    load_dotenv()           # read DB_* and SECRET_KEY from a local .env if present
except Exception:
    pass


def _connect():
    return pymysql.connect(
        host=os.environ.get("DB_HOST", "127.0.0.1"),
        port=int(os.environ.get("DB_PORT", "3306")),
        user=os.environ.get("DB_USER", "hydronet"),
        password=os.environ.get("DB_PASSWORD", "hydronet"),
        database=os.environ.get("DB_NAME", "hydronet"),
        cursorclass=pymysql.cursors.DictCursor,
        autocommit=True,          # writes persist without an explicit commit()
    )


class _ConnShim:
    """Make a PyMySQL connection behave like the sqlite3 connection the app
    was written against: it exposes .execute(sql, params) returning a cursor
    that has .fetchone()/.fetchall()."""

    def __init__(self, conn):
        self._conn = conn

    def execute(self, sql, params=None):
        cur = self._conn.cursor()
        if params:
            # Safe/parameterized path: translate ? -> %s and let PyMySQL bind.
            # NOTE: this naive replace assumes no literal '?' in the SQL text,
            # which is true for all our queries.
            cur.execute(sql.replace("?", "%s"), params)
        else:
            # No params = raw query (this is how the deliberate SQLi works).
            # Passing args=None means PyMySQL runs the string as-is and does
            # NOT try to interpret % signs, so LIKE '%foo%' is safe.
            cur.execute(sql)
        return cur

    def commit(self):
        self._conn.commit()

    def close(self):
        self._conn.close()

    @property
    def raw(self):
        """Escape hatch if you ever need the real PyMySQL connection/cursor."""
        return self._conn


def get_db():
    if "db" not in g:
        g.db = _ConnShim(_connect())
    return g.db


def close_db(e=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_app(app):
    app.teardown_appcontext(close_db)
