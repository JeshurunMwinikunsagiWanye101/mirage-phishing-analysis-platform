# Setup — Phishing Analysis Platform (P10)

```powershell
python -m pip install -r requirements.txt
$env:PYTHONPATH="src"
python -m uvicorn phishing_platform.app:create_app --factory --host 127.0.0.1 --port 8000
```

Demo accounts: see `.env.example` (override outside a lab).

## Demonstration (synthetic samples only)
```powershell
python scripts/run_demo.py
```
Writes `evidence/demo-transcript.txt` and `evidence/sample-phishing-report.md`.

## Tests
```powershell
python -m pytest -q
```

## Awareness content
Seeded lessons (lookalike domains, Reply-To traps, attachment hygiene, report-don't-engage) are served at `GET /api/awareness`; analysts can add more via `POST /api/awareness`.

## First-run credentials (audit remediation, SEC-01/SEC-02)

There are no default passwords. Before starting the server, set PHISH_ADMIN_PASSWORD, PHISH_ANALYST_PASSWORD and PHISH_VIEWER_PASSWORD in your shell environment (see .env.example for placeholders + optional PHISH_SESSION_TTL_SECONDS / PHISH_LOGIN_MAX_ATTEMPTS / PHISH_LOGIN_LOCKOUT_SECONDS). The app fails fast with a clear message if they are missing. Sessions expire after the TTL (default 8h); repeated failed logins trigger a temporary lockout (429). Tests/demos inject isolated lab passwords explicitly via Settings(seed_passwords=...) against temporary databases only.

