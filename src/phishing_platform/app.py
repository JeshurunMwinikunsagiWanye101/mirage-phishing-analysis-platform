"""FastAPI application: phishing sample analysis, notes, user reports, awareness.

Safety: only synthetic sample metadata/text is handled. The platform never
sends mail, never fetches URLs, collects no credentials, and hosts no
credential-harvesting pages. Attachments are metadata (filename/size) only.
"""

# ruff: noqa: B008  # FastAPI Depends() in parameter defaults is the framework idiom

from __future__ import annotations

import html
import json
import time
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, PlainTextResponse
from pydantic import BaseModel, Field

from .config import Settings
from .db import audit, connect, expiry_timestamp, utc_now
from .domain import DomainError, analyze_email, validate_sample
from .security import new_session_token, seed_users, token_digest, verify_password

WRITE_ROLES = {"admin", "analyst"}

AWARENESS_SEED = [
    ("Spot the lookalike domain",
     ("Check the sender domain character-by-character. 'yourbank-login.example' is not "
     "'yourbank.example'. Hover (don't click) links to preview the real host."),
     "domains,links"),
    ("Reply-To traps",
     ("If replies go to a different domain than the sender, treat the message as "
     "suspicious and verify through a separate, trusted channel."),
     "headers"),
    ("Attachment hygiene",
     ("Unexpected invoices/archives with double extensions ('invoice.pdf.exe') are a "
     "classic lure. Open attachments only from verified senders through official systems."),
     "attachments"),
    ("Report, don't engage",
     ("Use the report button/flow instead of replying or clicking. Reporting quickly "
     "protects colleagues who received the same lure."),
     "reporting"),
]


class LoginIn(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class SampleIn(BaseModel):
    label: str = Field(default="untitled", max_length=200)
    from_address: str = Field(default="", max_length=320)
    from_display: str = Field(default="", max_length=256)
    reply_to: str = Field(default="", max_length=320)
    spf: str = Field(default="none", max_length=16)
    dkim: str = Field(default="none", max_length=16)
    dmarc: str = Field(default="none", max_length=16)
    subject: str = Field(default="", max_length=512)
    body_text: str = Field(default="", max_length=8000)
    links: list[dict[str, Any]] = Field(default_factory=list, max_length=50)
    attachments: list[dict[str, Any]] = Field(default_factory=list, max_length=20)


class NoteIn(BaseModel):
    body: str = Field(min_length=1, max_length=4000)


class UserReportIn(BaseModel):
    sample_id: int | None = None
    description: str = Field(default="", max_length=2000)


class AwarenessIn(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    body: str = Field(min_length=1, max_length=8000)
    tags: str = Field(default="", max_length=256)


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    seed_passwords = settings.require_seed_passwords()  # fail fast before opening the DB
    conn = connect(settings.db_path)
    seed_users(conn, seed_passwords)
    for title, body, tags in AWARENESS_SEED:
        conn.execute(
            "INSERT INTO awareness_items(title, body, tags, created_at) "
            "SELECT ?, ?, ?, ? WHERE NOT EXISTS (SELECT 1 FROM awareness_items WHERE title = ?)",
            (title, body, tags, utc_now(), title))
    conn.commit()
    app = FastAPI(title="Mirage Phishing Analysis Platform")
    app.state.connection = conn

    def current_user(request: Request) -> dict[str, Any]:
        header = request.headers.get("Authorization", "")
        if not header.lower().startswith("bearer "):
            raise HTTPException(status_code=401, detail="Missing bearer token")
        row = conn.execute(
            "SELECT u.username, u.role FROM sessions s JOIN users u ON u.username = s.username "
            "WHERE s.token_digest = ? AND s.expires_at > ?", (token_digest(header[7:].strip()), utc_now())).fetchone()
        if row is None:
            raise HTTPException(status_code=401, detail="Invalid or expired session")
        return dict(row)

    def require_write(user: dict[str, Any]) -> None:
        if user["role"] not in WRITE_ROLES:
            raise HTTPException(status_code=403, detail="Role may not modify samples")

    def get_sample(sample_id: int) -> dict[str, Any]:
        row = conn.execute("SELECT * FROM samples WHERE id = ?", (sample_id,)).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Sample not found")
        return dict(row)

    def persist_analysis(sample_id: int, analysis: dict[str, Any]) -> None:
        conn.execute(
            "UPDATE samples SET risk_score = ?, verdict = ?, indicators_json = ? WHERE id = ?",
            (analysis["risk_score"], analysis["verdict"],
             json.dumps(analysis["indicators"]), sample_id))
        conn.commit()

    _login_failures: dict[str, tuple[int, float]] = {}

    def _login_locked(username: str) -> bool:
        _count, locked_until = _login_failures.get(username, (0, 0.0))
        return locked_until > time.monotonic()

    def _record_failed_login(username: str) -> None:
        count, _locked_until = _login_failures.get(username, (0, 0.0))
        count += 1
        locked_until = time.monotonic() + settings.login_lockout_seconds if count >= settings.login_max_attempts else 0.0
        _login_failures[username] = (count, locked_until)

    @app.post("/api/auth/login")
    def login(payload: LoginIn) -> dict[str, Any]:
        if _login_locked(payload.username):
            raise HTTPException(status_code=429, detail="Too many failed login attempts; try again later")
        row = conn.execute("SELECT username, role, password_hash FROM users WHERE username = ?",
                           (payload.username,)).fetchone()
        if row is None or not verify_password(payload.password, row["password_hash"]):
            _record_failed_login(payload.username)
            raise HTTPException(status_code=401, detail="Invalid username or password")
        _login_failures.pop(payload.username, None)
        token = new_session_token()
        conn.execute("INSERT INTO sessions(token_digest, username, created_at, expires_at) VALUES (?, ?, ?, ?)",
                     (token_digest(token), row["username"], utc_now(), expiry_timestamp(settings.session_ttl_seconds)))
        conn.commit()
        audit(conn, row["username"], "LOGIN", "user", row["username"])
        return {"access_token": token, "token_type": "bearer",  # nosec B105
                "user": {"username": row["username"], "role": row["role"]}}

    @app.post("/api/samples", status_code=201)
    def create_sample(payload: SampleIn,
                      user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
        require_write(user)
        try:
            analysis = analyze_email(payload.model_dump())
        except DomainError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        sample = analysis["sample"]
        cur = conn.execute(
            "INSERT INTO samples(label, from_address, from_display, reply_to, spf, dkim, dmarc,"
            " subject, body_text, links_json, attachments_json, risk_score, verdict, indicators_json,"
            " created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (sample["label"], sample["from_address"], sample["from_display"], sample["reply_to"],
             sample["spf"], sample["dkim"], sample["dmarc"], sample["subject"], sample["body_text"],
             json.dumps(sample["links"]), json.dumps(sample["attachments"]),
             analysis["risk_score"], analysis["verdict"], json.dumps(analysis["indicators"]),
             utc_now()))
        conn.commit()
        audit(conn, user["username"], "SAMPLE_CREATED", f"sample:{int(cur.lastrowid)}",
              analysis["verdict"])
        result = get_sample(int(cur.lastrowid))
        result["indicators"] = analysis["indicators"]
        return result

    @app.get("/api/samples")
    def list_samples(verdict: str | None = None,
                     user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
        if verdict:
            rows = conn.execute("SELECT * FROM samples WHERE verdict = ? ORDER BY risk_score DESC, id",
                                (verdict.upper(),)).fetchall()
        else:
            rows = conn.execute("SELECT * FROM samples ORDER BY risk_score DESC, id").fetchall()
        return {"samples": [dict(r) for r in rows], "count": len(rows)}

    @app.get("/api/samples/{sample_id}")
    def sample_detail(sample_id: int,
                      user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
        sample = get_sample(sample_id)
        notes = [dict(r) for r in conn.execute(
            "SELECT * FROM notes WHERE sample_id = ? ORDER BY id", (sample_id,)).fetchall()]
        return {"sample": sample, "indicators": json.loads(sample["indicators_json"] or "[]"),
                "notes": notes}

    @app.post("/api/samples/{sample_id}/analyze")
    def reanalyze(sample_id: int, user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
        require_write(user)
        sample = get_sample(sample_id)
        raw = {
            "label": sample["label"], "from_address": sample["from_address"],
            "from_display": sample["from_display"], "reply_to": sample["reply_to"],
            "spf": sample["spf"], "dkim": sample["dkim"], "dmarc": sample["dmarc"],
            "subject": sample["subject"], "body_text": sample["body_text"],
            "links": json.loads(sample["links_json"] or "[]"),
            "attachments": json.loads(sample["attachments_json"] or "[]"),
        }
        try:
            analysis = analyze_email(validate_sample(raw))
        except DomainError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        persist_analysis(sample_id, analysis)
        audit(conn, user["username"], "SAMPLE_ANALYZED", f"sample:{sample_id}", analysis["verdict"])
        return {"sample_id": sample_id, "risk_score": analysis["risk_score"],
                "verdict": analysis["verdict"], "indicators": analysis["indicators"]}

    @app.post("/api/samples/{sample_id}/notes", status_code=201)
    def add_note(sample_id: int, payload: NoteIn,
                 user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
        require_write(user)
        get_sample(sample_id)
        cur = conn.execute(
            "INSERT INTO notes(sample_id, author, body, created_at) VALUES (?, ?, ?, ?)",
            (sample_id, user["username"], payload.body, utc_now()))
        conn.commit()
        audit(conn, user["username"], "NOTE_ADDED", f"sample:{sample_id}", "")
        row = conn.execute("SELECT * FROM notes WHERE id = ?", (int(cur.lastrowid),)).fetchone()
        return dict(row) if row else {}

    @app.post("/api/samples/{sample_id}/report", status_code=201)
    def report_sample(sample_id: int, payload: UserReportIn,
                      user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
        # Any authenticated user (incl. viewer) may report — this is the user-reporting workflow.
        get_sample(sample_id)
        if payload.sample_id is not None and payload.sample_id != sample_id:
            raise HTTPException(status_code=422, detail="sample_id mismatch")
        cur = conn.execute(
            "INSERT INTO user_reports(sample_id, reporter, description, status, created_at)"
            " VALUES (?, ?, ?, 'OPEN', ?)",
            (sample_id, user["username"], payload.description, utc_now()))
        conn.commit()
        audit(conn, user["username"], "USER_REPORT", f"sample:{sample_id}", payload.description[:120])
        row = conn.execute("SELECT * FROM user_reports WHERE id = ?", (int(cur.lastrowid),)).fetchone()
        return dict(row) if row else {}

    @app.get("/api/user-reports")
    def list_user_reports(user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
        rows = conn.execute("SELECT * FROM user_reports ORDER BY id DESC").fetchall()
        return {"reports": [dict(r) for r in rows], "count": len(rows)}

    @app.get("/api/awareness")
    def list_awareness(user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
        rows = conn.execute("SELECT * FROM awareness_items ORDER BY id").fetchall()
        return {"items": [dict(r) for r in rows], "count": len(rows)}

    @app.post("/api/awareness", status_code=201)
    def add_awareness(payload: AwarenessIn,
                      user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
        require_write(user)
        cur = conn.execute(
            "INSERT INTO awareness_items(title, body, tags, created_at) VALUES (?, ?, ?, ?)",
            (payload.title, payload.body, payload.tags, utc_now()))
        conn.commit()
        audit(conn, user["username"], "AWARENESS_ADDED", f"awareness:{int(cur.lastrowid)}", payload.title)
        row = conn.execute("SELECT * FROM awareness_items WHERE id = ?", (int(cur.lastrowid),)).fetchone()
        return dict(row) if row else {}

    @app.get("/api/stats")
    def stats(user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
        by_verdict = {r["verdict"]: r["n"] for r in conn.execute(
            "SELECT verdict, COUNT(*) AS n FROM samples GROUP BY verdict").fetchall()}
        return {
            "samples": conn.execute("SELECT COUNT(*) FROM samples").fetchone()[0],
            "by_verdict": by_verdict,
            "user_reports": conn.execute("SELECT COUNT(*) FROM user_reports").fetchone()[0],
            "awareness_items": conn.execute("SELECT COUNT(*) FROM awareness_items").fetchone()[0],
            "note": "Synthetic samples only; no mail is sent or fetched by this platform.",
        }

    @app.get("/api/samples/{sample_id}/report", response_class=PlainTextResponse)
    def sample_report(sample_id: int,
                      user: dict[str, Any] = Depends(current_user)) -> str:
        detail = sample_detail(sample_id, user)
        s = detail["sample"]
        lines = [
            f"# Phishing Analysis Report — Sample #{s['id']}: {s['label']}",
            "",
            f"- From: {s['from_display']} <{s['from_address']}> | Reply-To: {s['reply_to'] or '(none)'}",
            f"- Auth results (sample headers): SPF={s['spf']}, DKIM={s['dkim']}, DMARC={s['dmarc']}",
            f"- Subject: {s['subject']}",
            f"- Verdict: **{s['verdict']}** (score {s['risk_score']})",
            "", "## Indicators",
        ]
        for ind in detail["indicators"]:
            lines.append(f"- [{ind['points']} pts] {ind['code']}: {ind['detail']}")
        if not detail["indicators"]:
            lines.append("- (none)")
        lines += ["", "## Analyst notes"]
        for note in detail["notes"]:
            lines.append(f"- {note['author']}: {note['body']}")
        if not detail["notes"]:
            lines.append("- (none recorded)")
        lines += ["", ("Analyst conclusion: document your determination (legitimate / suspicious / "
                  "phishing) and recommended user action in a note. Synthetic sample — no real mail involved.")]
        return "\n".join(lines) + "\n"

    @app.get("/", response_class=HTMLResponse)
    def dashboard() -> str:
        rows = conn.execute(
            "SELECT id, label, subject, risk_score, verdict FROM samples ORDER BY risk_score DESC").fetchall()
        body = "".join(
            "<tr>" + "".join(f"<td>{html.escape(str(r[k]))}</td>"
                             for k in ("id", "label", "subject", "risk_score", "verdict")) + "</tr>"
            for r in rows) or "<tr><td colspan='5'>No samples yet — import the synthetic dataset via the API.</td></tr>"
        return (
            "<!doctype html><html><head><meta charset='utf-8'>"
            "<title>Mirage Phishing Analysis Platform</title></head><body>"
            "<h1>Mirage — Phishing Analysis &amp; Security Awareness (synthetic samples)</h1>"
            f"<p>Samples analysed: <strong>{len(rows)}</strong>.</p>"
            "<table border='1' cellspacing='0' cellpadding='4'>"
            "<tr><th>ID</th><th>Label</th><th>Subject</th><th>Score</th><th>Verdict</th></tr>"
            + body + "</table></body></html>"
        )

    return app
