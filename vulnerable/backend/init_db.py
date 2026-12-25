"""
Create the stub `operators` table and seed demo accounts.

Run once:  python init_db.py

Columns match the schema Ayesha is proposing on the contracts call. The last
four (reset_code, reset_code_expiry, failed_reset_attempts, lock_until) are
unused by the vulnerable version but needed by the patched reset, so they are
here from the start to avoid a schema change mid-project.
"""
import os
import sqlite3

from werkzeug.security import generate_password_hash

DB_PATH = os.environ.get("DB_PATH", "hydronet.db")

SCHEMA = """
DROP TABLE IF EXISTS operators;
CREATE TABLE operators (
    id                    INTEGER PRIMARY KEY AUTOINCREMENT,
    username              TEXT UNIQUE NOT NULL,
    email                 TEXT,
    password_hash         TEXT NOT NULL,
    role                  TEXT DEFAULT 'operator',
    reset_code            TEXT,
    reset_code_expiry     TEXT,
    failed_reset_attempts INTEGER DEFAULT 0,
    lock_until            TEXT
);
"""

# (username, email, password, role)
SEED = [
    ("operator1", "operator1@hydronet.local", "Water123!",  "operator"),
    ("operator2", "operator2@hydronet.local", "Reservoir9", "operator"),
    ("admin",     "admin@hydronet.local",     "Admin!2026", "admin"),
]


def main():
    con = sqlite3.connect(DB_PATH)
    con.executescript(SCHEMA)
    for username, email, pw, role in SEED:
        con.execute(
            "INSERT INTO operators (username, email, password_hash, role) VALUES (?, ?, ?, ?)",
            (username, email, generate_password_hash(pw), role),
        )
    con.commit()
    con.close()
    print(f"Initialized {DB_PATH} with {len(SEED)} operators.")
    print("Demo login:  operator1 / Water123!   (admin / Admin!2026)")


if __name__ == "__main__":
    main()
