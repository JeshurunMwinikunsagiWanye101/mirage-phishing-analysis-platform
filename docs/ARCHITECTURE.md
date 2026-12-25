# Architecture — Phishing Analysis Platform (P10)

```mermaid
flowchart LR
    S[Synthetic sample JSON<br/>data/synthetic_emails.json] --> API[POST /api/samples]
    API --> ENG[domain.py indicator engine<br/>auth · domains · links · attachments · language]
    ENG --> DB[(SQLite<br/>samples · notes · user_reports · awareness · audit)]
    DB --> REP[Markdown analysis report]
    DB --> UI[Dashboard / stats]
    USR[Any user] -->|report workflow| DB
```

## Modules
| Module | Responsibility |
|---|---|
| `domain.py` | Validation, Levenshtein, indicator scoring, verdict bands |
| `app.py` | Sample/notes/report/awareness APIs, stats, dashboard; RBAC; audit |
| `db.py` / `security.py` / `config.py` | Schema; PBKDF2/sessions; env config |

## Trust boundaries
- Nothing in the system performs network I/O: links are parsed as strings, never fetched.
- Attachment handling is metadata-only by schema design.
