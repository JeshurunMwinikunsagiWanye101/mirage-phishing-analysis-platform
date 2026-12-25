# Contributing

1. Branch from `main`; add tests for new indicators/behaviour.
2. Run `python -m pytest -q` and `ruff check src tests scripts`.
3. Run `python scripts/run_demo.py`; commit only genuine generated evidence.
4. Synthetic samples only — never real mail, real headers, credential-harvesting pages, or malicious attachments/payloads.
