"""
Create the schema and seed data for Hydronet  MySQL/MariaDB version

Run once (after the DB container is up):

    python init_db.py

It:
  1. waits for MariaDB to accept connections (right after `docker compose up`)
  2. runs schema.sql
  3. seeds operators (hashed passwords)
  4. seeds 120 reports rows
  5. seeds light SCADA data (reservoirs/pumps/valves/readings)

Read env settings from .env (DB_HOST, DB_PORT, DB_USER, DB_PASSWORD, DB_NAME) \
so local and Docker runs both work
"""
import re
import os
import time
import random
from datetime import datetime, timedelta

import pymysql
from werkzeug.security import generate_password_hash

try:
    from dotenv import load_dotenv
    load_dotenv()
except Exception:
    pass

DB = dict(
    host=os.environ.get("DB_HOST", "127.0.0.1"),
    port=int(os.environ.get("DB_PORT", "3306")),
    user=os.environ.get("DB_USER", "hydronet"),
    password=os.environ.get("DB_PASSWORD", "hydronet"),
    database=os.environ.get("DB_NAME", "hydronet"),
    autocommit=True,
)

HERE = os.path.dirname(os.path.abspath(__file__))


def connect_with_retry(tries=30, delay=2):
    """MariaDB takes a few seconds to be ready after `docker compose up -d db`."""
    for i in range(1, tries + 1):
        try:
            return pymysql.connect(**DB)
        except pymysql.err.OperationalError as e:
            print(f"  waiting for database ({i}/{tries})... {e.args[0]}")
            time.sleep(delay)
    raise SystemExit("Could not connect to the database. Make sure the container is up in Docker")

def _strip_sql_comments(sql):
    """Remove -- line comments and /* */ block comments before splitting,
    so comment text can never accidentally become part of an executed
    statement."""
    sql = re.sub(r"--[^\n]*", "", sql)
    sql = re.sub(r"/\*.*?\*/", "", sql, flags=re.DOTALL)
    return sql

def run_schema(conn):
    with open(os.path.join(HERE, "schema.sql"), encoding="utf-8") as f:
        raw = f.read()
    cleaned = _strip_sql_comments(raw)
    statements = [s.strip() for s in cleaned.split(";") if s.strip()]
    with conn.cursor() as cur:
        for i, stmt in enumerate(statements, 1):
            try:
                cur.execute(stmt)
            except Exception as e:
                print(f"\n--- schema.sql statement {i} FAILED ---")
                print(stmt)
                print(f"--- error: {e} ---\n")
                raise
    print(f"Ran schema.sql ({len(statements)} statements).")


def seed_operators(conn):
    seed = [
        ("operator1", "operator1@hydronet.local", "Water123!",  "operator"),
        ("operator2", "operator2@hydronet.local", "Reservoir9", "operator"),
        ("admin",     "admin@hydronet.local",     "Admin!2026", "admin"),
    ]
    with conn.cursor() as cur:
        for username, email, pw, role in seed:
            cur.execute(
                "INSERT INTO operators (username, email, password_hash, role) "
                "VALUES (%s, %s, %s, %s)",
                (username, email, generate_password_hash(pw), role),
            )
    print(f"Seeded {len(seed)} operators.")


def seed_reports(conn):
    """Generate 120 believable water-report rows across regions/periods/types."""
    regions = ["North Reservoir", "Central Reservoir", "South Reservoir",
               "Citywide", "Industrial Zone", "Residential East"]
    rtypes = [
        ("Monthly Water Consumption",
         "Total metered consumption for {region} was {n:,} m3, {d}% {dir} versus the prior period. "
         "Peak demand occurred during morning hours; no supply interruptions recorded."),
        ("Compliance & Water Quality",
         "{region} samples met regulatory limits for turbidity and residual chlorine. "
         "{n} routine tests performed; {d} minor exceedances cleared on re-test."),
        ("Leakage & Non-Revenue Water",
         "Estimated losses in {region} were {d}% of input volume ({n:,} m3). "
         "Two suspected leak segments flagged for field inspection."),
        ("Pressure & Pump Performance",
         "Average pipeline pressure in {region} held at {p} bar. Pump duty cycles nominal; "
         "{d} start/stop events logged, no overspeed alarms."),
        ("Overflow & Alert Summary",
         "{region} recorded {d} high-level alerts and {n} communication status changes. "
         "All reservoirs returned to automatic mode after operator review."),
    ]
    periods = [f"2026-{m:02d}" for m in range(1, 13)] + ["2026-Q1", "2026-Q2", "2026-Q3", "2026-Q4"]

    rows = []
    rng = random.Random(42)  # fixed seed => reproducible data
    for i in range(120):
        region = rng.choice(regions)
        title_tpl, summ_tpl = rng.choice(rtypes)
        period = rng.choice(periods)
        summary = summ_tpl.format(
            region=region,
            n=rng.randint(500, 95000),
            d=rng.randint(1, 18),
            p=round(rng.uniform(2.1, 5.4), 1),
            dir=rng.choice(["up", "down"]),
        )
        title = f"{title_tpl} - {region} ({period})"
        rows.append((title, period, region, summary))

    with conn.cursor() as cur:
        cur.executemany(
            "INSERT INTO reports (title, period, region, summary) VALUES (%s, %s, %s, %s)",
            rows,
        )
    print(f"Seeded {len(rows)} reports.")


def seed_scada(conn):
    reservoirs = [
        ("North Reservoir", "Grid A - North Hills", 50000, 78.5),
        ("Central Reservoir", "Grid B - Downtown", 80000, 64.0),
        ("South Reservoir", "Grid C - South Industrial", 60000, 71.2),
    ]
    with conn.cursor() as cur:
        for name, loc, cap, lvl in reservoirs:
            cur.execute(
                "INSERT INTO reservoirs (name, location, capacity_m3, level_pct) "
                "VALUES (%s, %s, %s, %s)",
                (name, loc, cap, lvl),
            )
        # one pump + one valve per reservoir
        for rid in (1, 2, 3):
            cur.execute(
                "INSERT INTO pumps (reservoir_id, name, speed_rpm, status) VALUES (%s, %s, %s, %s)",
                (rid, f"Pump-{rid}", random.choice([0, 1450, 1720]), "running"),
            )
            cur.execute(
                "INSERT INTO valves (reservoir_id, name, position_pct) VALUES (%s, %s, %s)",
                (rid, f"Valve-{rid}", random.choice([0, 50, 100])),
            )
        # a short run of per-minute readings for each reservoir
        now = datetime.utcnow().replace(second=0, microsecond=0)
        for rid, base in ((1, 78.5), (2, 64.0), (3, 71.2)):
            for m in range(30):
                ts = now - timedelta(minutes=30 - m)
                lvl = round(base + random.uniform(-1.5, 1.5), 2)
                cur.execute(
                    "INSERT INTO readings "
                    "(reservoir_id, ts, level_pct, volume_m3, pressure_bar, inflow_lps, outflow_lps) "
                    "VALUES (%s, %s, %s, %s, %s, %s, %s)",
                    (rid, ts, lvl, int(lvl * 600),
                     round(random.uniform(2.5, 4.8), 2),
                     round(random.uniform(40, 120), 2),
                     round(random.uniform(40, 120), 2)),
                )
    print("Seeded SCADA data (3 reservoirs, pumps, valves, 90 readings).")


def main():
    conn = connect_with_retry()
    run_schema(conn)
    seed_operators(conn)
    seed_reports(conn)
    seed_scada(conn)
    conn.close()
    print("\nDatabase ready.")
    print("Demo login:  operator1 / Water123!   (admin / Admin!2026)")


if __name__ == "__main__":
    main()
