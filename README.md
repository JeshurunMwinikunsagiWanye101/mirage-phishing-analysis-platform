# Mirage Phishing Analysis and Security Awareness Platform

[![CI](https://github.com/JeshurunMwinikunsagiWanye101/mirage-phishing-analysis-platform/actions/workflows/ci.yml/badge.svg)](https://github.com/JeshurunMwinikunsagiWanye101/mirage-phishing-analysis-platform/actions/workflows/ci.yml)

**Mirage — Cybersecurity Analyst | SOC Operations | Digital Forensics | Detection Engineering | DevSecOps | Application Security**

Status: **Complete — tested locally (see Testing)**

## Overview
A safe, offline phishing-analysis workbench over **synthetic** email samples: header/authentication review (SPF/DKIM/DMARC), Reply-To and lookalike-domain detection, link analysis (mismatch, IP hosts, shorteners, '@' tricks), attachment-metadata checks, and urgency-language scoring — with analyst conclusions, a user-reporting workflow, awareness lessons, and exportable reports.

## Problem
"Is this phishing?" needs structure: inconsistent sender data, hidden link destinations, and pressure language are separable signals. This platform scores them transparently and turns each case into training material.

## Features
- Indicator engine with 10 signal families and explainable per-indicator points/detail.
- Verdict bands (LIKELY_PHISHING / SUSPICIOUS / LIKELY_LEGITIMATE) with legitimate control examples.
- Analyst notes/conclusions, re-analysis, investigation history (audit log).
- User-reporting workflow open to all authenticated roles; awareness content library (seeded lessons + analyst-authored).
- Dashboard/statistics and Markdown analysis reports.
- Safety by construction: no mail sending, no URL fetching, no credential collection, metadata-only attachments.

## Technology stack
Python 3.11 · FastAPI · Uvicorn · Pydantic · SQLite · pytest/httpx

## Architecture
See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/DESIGN.md](docs/DESIGN.md).

## Installation & configuration
```powershell
python -m pip install -r requirements.txt
$env:PYTHONPATH="src"
python -m uvicorn phishing_platform.app:create_app --factory --host 127.0.0.1 --port 8000
```
See [docs/SETUP.md](docs/SETUP.md), [.env.example](.env.example).

## Usage — reproducible demonstration
```powershell
python scripts/run_demo.py
```
Evidence: [evidence/demo-transcript.txt](evidence/demo-transcript.txt) · [evidence/sample-phishing-report.md](evidence/sample-phishing-report.md)

### Screenshot — phishing analysis dashboard (synthetic samples)

![Phishing analysis dashboard — six synthetic samples with risk scores and verdicts (3 likely phishing, 1 suspicious, 2 legitimate controls)](docs/screenshots/dashboard.png)

*Genuine capture from the running application after importing the bundled synthetic email samples.*

## Testing
`python -m pytest -q` — results in `evidence/test-results.txt` (regenerated at final verification).

## Security considerations
Synthetic samples only; see [docs/SECURITY.md](docs/SECURITY.md).

## Skills demonstrated
Email header & authentication analysis · phishing indicator engineering · lookalike-domain detection · link/attachment metadata review · analyst reporting · security awareness content · safe-by-design system boundaries

## Limitations & future improvements
See [docs/LIMITATIONS.md](docs/LIMITATIONS.md).

## License & contributions
MIT — see [LICENSE](LICENSE) and [CONTRIBUTING.md](CONTRIBUTING.md).
