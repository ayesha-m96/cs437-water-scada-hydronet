# Hydronet SCADA - vulnerable backend (skeleton)

Flask app that serves the login, password-reset, and dashboard pages and
handles sessions. This is the clean foundation. The deliberate vulnerabilities
(1.1, 1.2, 1.3) are added into the routes marked `TODO` in `app.py`.

## Run locally

```
python -m venv .venv
.venv\Scripts\activate          # Windows PowerShell
# source .venv/bin/activate     # macOS / Linux

pip install -r requirements.txt
python init_db.py               # creates hydronet.db + demo accounts
python app.py
```

Open http://localhost:5000

## Demo accounts

```
operator1 / Water123!
operator2 / Reservoir9
admin     / Admin!2026
```

## Run with Docker

```
docker build -t hydronet-vuln .
docker run -p 5000:5000 hydronet-vuln
```

## Where the vulns go (TODO markers in app.py)

| Vuln | Route(s) | Notes |
|------|----------|-------|
| 1.1 insecure password reset | `/reset/request`, `/reset/verify`, `/reset/set` | no rate limit, short code, ignore expiry |
| 1.2 SQL injection | add `/search` | query the `reports` table with raw string concat + weak blacklist |
| 1.3 SSRF (x3) | add e.g. `/device-check` | fetch a user-supplied URL/IP server-side, reach Modbus hosts on port 502 |

## Notes

- **Database:** SQLite (`hydronet.db`) for zero-setup. Swap to MySQL/MariaDB
  after the schema call; see the commented block in `db.py`.
- **operators schema:** includes `reset_code`, `reset_code_expiry`,
  `failed_reset_attempts`, `lock_until` from the start so the patched reset
  needs no schema change.
- Login uses a parameterized query on purpose. The SQLi vuln lives on `/search`,
  not login, to keep vulns logical ("no forced vulnerabilities").
