# QA & Security Review — Mirage Phishing Analysis Platform (P10)

**Reviewer:** Portfolio Director (main session) performing the QA checklist directly.
**Delegation limitation:** Independent subagents were unavailable (platform usage limit). Separate post-build verification with claims re-executed; disclosed here and in the master report.
**Date:** 2026-12-25

## Verification executed

| Check | Result |
|---|---|
| `python -m pytest -q` | **11 passed** (every indicator family, verdict bands, legitimate controls score low, validation rejections, create→reanalyze→note→report flow, viewer-can-report + viewer-cannot-create RBAC, awareness seeding) |
| `ruff check src tests scripts` | Clean after fixes |
| `bandit -r src -q` | Exit 0 (B105 `bearer` false positive suppressed) |
| `python scripts/run_demo.py` | Exit 0; 6 samples → 2 LIKELY_LEGITIMATE / 3 LIKELY_PHISHING / 1 SUSPICIOUS; analyst conclusion + user report + awareness + stats/report/dashboard verified. Evidence: `evidence/demo-transcript.txt`, `evidence/sample-phishing-report.md` |

## Findings

- **F-01 MEDIUM (fixed during build, verified here):** Initial lookalike-domain rule missed hyphenated embeddings (`yourbank-login.example`). First broadening (trusted stem anywhere in domain) over-triggered on `supplier.example` vs trusted `example.com`. **Fix:** scope stem matching to the first domain label; final behaviour verified by tests on both cases (lure flagged, supplier invoice only SUSPICIOUS via attachment).
- **F-02 MEDIUM (fixed):** 25 ruff errors initially; fixed via safe + reviewed unsafe fixes and a correctly placed B008 file exemption; final lint clean.
- **F-03 Safety verification (pass):** Code inspection confirms zero network I/O (no requests/urllib fetching of sample URLs — `urlparse` string parsing only), no mail sending, no credential forms, attachment handling limited to filename/size metadata. No real mail or personal data exists in fixtures.

## Gates

G1 PASS · G2 PASS · G3 PASS (11 tests) · G4 PASS · G5 PASS · G6 CONDITIONAL (Director QA; subagent unavailable — disclosed) · G7 PASS pending final master verification.

## Decision

**CONDITIONAL PASS** — no CRITICAL/HIGH findings remain.

## Addendum — Post-audit remediation (2026-12-27)

- SEC-01: removed coded default passwords; Settings.from_env now reads PHISH_*_PASSWORD env vars (or explicit test/demo injection) and require_seed_passwords() fails fast before DB connect. Regression: test_missing_seed_passwords_fail_fast.
- SEC-02: sessions carry expires_at (migration for existing DBs; TTL env-configurable); login throttling with lockout (429). Regressions: test_session_expiry_enforced, test_login_throttling_locks_out.
- Verification: pytest 14 passed (11 original + 3 new); ruff clean (src tests scripts); bandit -r src clean; demo runs green. Evidence refreshed under evidence/.

