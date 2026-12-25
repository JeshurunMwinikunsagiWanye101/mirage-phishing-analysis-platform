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
