# Design — Phishing Analysis and Security Awareness Platform (P10)

## Problem
Users forward suspicious mail to analysts with "is this real?" and no structure. Analysts need header/authentication review, link and attachment indicator scoring, a documented conclusion, and feedback that teaches users to spot the next lure. This platform provides that loop — safely, on synthetic samples only.

## Intended users
Analysts (analyse samples, record conclusions), all staff (report suspicious mail, read awareness content).

## Functional requirements
1. Synthetic sample management (sender/display/Reply-To, SPF/DKIM/DMARC results as recorded, subject/body text representation, links as text+href pairs, attachments as filename/size metadata).
2. Offline indicator engine: auth failures/weakness, Reply-To mismatch, lookalike domains (substring + Levenshtein vs lab trusted set), link text/host mismatch, IP-host links, URL shorteners, '@' tricks, dangerous/double-extension attachments (metadata only), urgency language. Points-based verdicts: LIKELY_PHISHING ≥ 50, SUSPICIOUS ≥ 25, else LIKELY_LEGITIMATE.
3. Analyst notes documenting conclusions; re-analysis endpoint; investigation history via audit log.
4. User-reporting workflow open to every authenticated role (including viewers).
5. Awareness content library (seeded lessons + analyst-authored items).
6. Dashboard/statistics and exportable per-sample Markdown reports.

## Safety requirements (non-negotiable)
Synthetic samples only. No mail sending, no URL fetching/reputation calls, no credential collection, no harvesting pages, no malicious files — attachments exist as filename/size metadata only and are never stored or executed.

## Non-functional requirements
Local SQLite; PBKDF2 auth; parameterized SQL; HTML escaping; bounded inputs (links ≤ 50, attachments ≤ 20, body ≤ 8000 chars).

## Dependencies
Python 3.11, FastAPI, Uvicorn, Pydantic, SQLite (stdlib); pytest/httpx for tests.

## Acceptance criteria
- Demo imports the 6 synthetic samples (2 legitimate controls, 4 suspicious/phishing variants) with expected verdict patterns and writes evidence.
- Each indicator has a unit test; viewer-can-report / viewer-cannot-create RBAC verified.
- `python -m pytest -q` passes.
