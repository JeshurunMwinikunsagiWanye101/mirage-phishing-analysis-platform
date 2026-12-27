"""Reproducible demonstration (TestClient, isolated DB, synthetic samples).

Imports the bundled synthetic emails, shows per-sample verdicts/indicators,
records an analyst conclusion note, exercises the user-reporting workflow
(as viewer), checks awareness content, and exports a sample report.
No mail is sent; no URLs are fetched; attachments are metadata only.
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import os

from fastapi.testclient import TestClient

from phishing_platform.app import create_app
from phishing_platform.config import Settings


def _require(condition: bool, detail: object = "demo check failed") -> None:
    """Fail the demo loudly (works under `python -O`, unlike bare assert)."""
    if not condition:
        raise SystemExit(f"Demo check failed: {detail}")


_DEMO_PASSWORDS = {
    "admin": os.environ.get("MIRAGE_DEMO_ADMIN_PASSWORD", "MirageAdmin!2026"),
    "analyst": os.environ.get("MIRAGE_DEMO_ANALYST_PASSWORD", "MirageAnalyst!2026"),
    "viewer": os.environ.get("MIRAGE_DEMO_VIEWER_PASSWORD", "MirageViewer!2026"),
}

def main() -> int:
    evidence = ROOT / "evidence"
    evidence.mkdir(parents=True, exist_ok=True)
    samples = json.loads((ROOT / "data" / "synthetic_emails.json").read_text(encoding="utf-8"))
    lines: list[str] = ["Mirage Phishing Analysis Platform — demonstration (synthetic samples only)", ""]

    def log(text: str) -> None:
        lines.append(text)
        print(text)

    with tempfile.TemporaryDirectory() as tmp:
        settings = Settings.from_env(root=ROOT, db_path=Path(tmp) / "demo.db", seed_passwords={"admin": "MirageAdmin!2026", "analyst": "MirageAnalyst!2026", "viewer": "MirageViewer!2026"})
        fastapi_app = create_app(settings)
        client = TestClient(fastapi_app)
        login = client.post("/api/auth/login", json={"username": "analyst",
                                                     "password": _DEMO_PASSWORDS["analyst"]})
        _require(login.status_code == 200, login.text)
        headers = {"Authorization": f"Bearer {login.json()['access_token']}"}
        log("LOGIN analyst -> HTTP 200")

        created_ids: list[int] = []
        for sample in samples:
            resp = client.post("/api/samples", json=sample, headers=headers)
            _require(resp.status_code == 201, resp.text)
            body = resp.json()
            created_ids.append(body["id"])
            codes = ",".join(i["code"] for i in body["indicators"]) or "-"
            log(f"SAMPLE #{body['id']} [{body['verdict']} score={body['risk_score']}] {body['label']}")
            log(f"  indicators: {codes}")

        # Analyst conclusion on the worst sample (lookalike lure, index 1)
        lure_id = created_ids[1]
        note = client.post(f"/api/samples/{lure_id}/notes", headers=headers, json={
            "body": "Conclusion (demo): LIKELY_PHISHING — lookalike domain, auth failures, "
                    "link mismatch, urgency language. Recommend user education + block sender "
                    "domain in mail gateway. Synthetic sample; no real mail involved."})
        _require(note.status_code == 201, note.text)
        log(f"NOTE analyst conclusion recorded on sample #{lure_id}")

        # User-reporting workflow as a viewer (non-analyst may report)
        vlogin = client.post("/api/auth/login", json={"username": "viewer",
                                                      "password": _DEMO_PASSWORDS["viewer"]})
        vheaders = {"Authorization": f"Bearer {vlogin.json()['access_token']}"}
        report = client.post(f"/api/samples/{lure_id}/report", headers=vheaders, json={
            "description": "Reported by demo user: looked like a fake bank lure. (synthetic)"})
        _require(report.status_code == 201, report.text)
        denied = client.post("/api/samples", headers=vheaders, json={"label": "viewer cannot create"})
        log(f"USER-REPORT workflow: viewer report HTTP 201; viewer create-sample HTTP {denied.status_code} (expected 403)")

        awareness = client.get("/api/awareness", headers=headers).json()
        log(f"AWARENESS items={awareness['count']} first='{awareness['items'][0]['title']}'")

        stats = client.get("/api/stats", headers=headers)
        log(f"STATS {json.dumps(stats.json())}")

        exported = client.get(f"/api/samples/{lure_id}/report", headers=headers)
        _require(exported.status_code == 200, "demo check failed")
        (evidence / "sample-phishing-report.md").write_text(exported.text, encoding="utf-8")
        log(f"REPORT written: evidence/sample-phishing-report.md ({len(exported.text)} chars)")

        dash = client.get("/")
        log(f"DASHBOARD GET / -> HTTP {dash.status_code} contains_table={'<table' in dash.text}")

        client.close()
        fastapi_app.state.connection.close()

    (evidence / "demo-transcript.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"\nTranscript saved: {evidence / 'demo-transcript.txt'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
