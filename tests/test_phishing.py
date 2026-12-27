"""Tests: indicator engine per signal + API analysis/notes/reports/RBAC."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from phishing_platform.app import create_app
from phishing_platform.config import Settings
from phishing_platform.domain import (
    DomainError,
    analyze_email,
    levenshtein,
    verdict_for_score,
)

SEED = json.loads((ROOT / "data" / "synthetic_emails.json").read_text(encoding="utf-8"))


@pytest.fixture()
def client(tmp_path: Path) -> TestClient:
    return TestClient(create_app(Settings.from_env(root=ROOT, db_path=tmp_path / "t.db", seed_passwords={"admin": "MirageAdmin!2026", "analyst": "MirageAnalyst!2026", "viewer": "MirageViewer!2026"})))


def auth(client: TestClient, username: str, password: str) -> dict[str, str]:
    resp = client.post("/api/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


@pytest.fixture()
def analyst(client: TestClient) -> dict[str, str]:
    return auth(client, "analyst", "MirageAnalyst!2026")


def codes(result: dict) -> set[str]:
    return {i["code"] for i in result["indicators"]}


# -------------------------------------------------------------------- domain

def test_legitimate_control_scores_low() -> None:
    result = analyze_email(SEED[0])
    assert result["verdict"] == "LIKELY_LEGITIMATE"
    assert result["risk_score"] < 25


def test_lookalike_lure_flags_multiple_indicators() -> None:
    result = analyze_email(SEED[1])
    assert {"SPF_FAIL", "DKIM_FAIL", "DMARC_FAIL", "LOOKALIKE_DOMAIN",
            "LINK_MISMATCH", "URGENCY_LANGUAGE"} <= codes(result)
    assert result["verdict"] == "LIKELY_PHISHING"


def test_reply_to_mismatch_and_shortener() -> None:
    result = analyze_email(SEED[2])
    assert {"REPLY_TO_MISMATCH", "SHORTENED_URL"} <= codes(result)


def test_dangerous_attachment_metadata_only() -> None:
    result = analyze_email(SEED[3])
    assert "DANGEROUS_ATTACHMENT" in codes(result)
    assert result["verdict"] == "SUSPICIOUS"


def test_ip_host_and_at_trick() -> None:
    result = analyze_email(SEED[4])
    assert {"URL_IP_HOST", "URL_AT_TRICK"} <= codes(result)


def test_levenshtein_and_verdict_bands() -> None:
    assert levenshtein("yourbank.example", "yourbank.examp1e") == 1
    assert levenshtein("abc", "abc") == 0
    assert verdict_for_score(50) == "LIKELY_PHISHING"
    assert verdict_for_score(25) == "SUSPICIOUS"
    assert verdict_for_score(0) == "LIKELY_LEGITIMATE"


def test_validation_rejects_bad_inputs() -> None:
    with pytest.raises(DomainError):
        analyze_email({"from_address": "not-an-email"})
    with pytest.raises(DomainError):
        analyze_email({"spf": "maybe"})
    with pytest.raises(DomainError):
        analyze_email({"attachments": [{"filename": "x.pdf", "size_bytes": -1}]})


# ----------------------------------------------------------------------- api

def test_create_analyze_notes_report_flow(client: TestClient, analyst: dict[str, str]) -> None:
    created = client.post("/api/samples", headers=analyst, json=SEED[1])
    assert created.status_code == 201
    sample_id = created.json()["id"]
    assert created.json()["verdict"] == "LIKELY_PHISHING"

    reanalyzed = client.post(f"/api/samples/{sample_id}/analyze", headers=analyst, json={})
    assert reanalyzed.status_code == 200 and reanalyzed.json()["verdict"] == "LIKELY_PHISHING"

    note = client.post(f"/api/samples/{sample_id}/notes", headers=analyst,
                       json={"body": "Conclusion (test): phishing; block domain."})
    assert note.status_code == 201

    report = client.get(f"/api/samples/{sample_id}/report", headers=analyst)
    assert report.status_code == 200 and "LOOKALIKE_DOMAIN" in report.text

    stats = client.get("/api/stats", headers=analyst)
    assert stats.json()["by_verdict"].get("LIKELY_PHISHING") == 1


def test_user_reporting_and_rbac(client: TestClient, analyst: dict[str, str]) -> None:
    created = client.post("/api/samples", headers=analyst, json=SEED[0])
    sample_id = created.json()["id"]
    viewer = auth(client, "viewer", "MirageViewer!2026")

    # Viewers cannot create samples but CAN file user reports (reporting workflow)
    assert client.post("/api/samples", headers=viewer, json={"label": "x"}).status_code == 403
    report = client.post(f"/api/samples/{sample_id}/report", headers=viewer,
                         json={"description": "Seems odd (test report)."})
    assert report.status_code == 201
    listed = client.get("/api/user-reports", headers=analyst)
    assert listed.json()["count"] == 1

    awareness = client.get("/api/awareness", headers=viewer)
    assert awareness.status_code == 200 and awareness.json()["count"] >= 4


def test_invalid_sample_rejected(client: TestClient, analyst: dict[str, str]) -> None:
    resp = client.post("/api/samples", headers=analyst,
                       json={"from_address": "bogus", "spf": "pass"})
    assert resp.status_code == 422


def test_dashboard(client: TestClient) -> None:
    resp = client.get("/")
    assert resp.status_code == 200 and "Phishing Analysis" in resp.text


# --- Audit remediation regression tests (SEC-01 credentials / SEC-02 sessions) ---

def _remediation_passwords() -> dict[str, str]:
    return {"admin": "MirageAdmin!2026", "analyst": "MirageAnalyst!2026", "viewer": "MirageViewer!2026"}


def test_missing_seed_passwords_fail_fast(tmp_path, monkeypatch) -> None:
    for role in ("ADMIN", "ANALYST", "VIEWER"):
        monkeypatch.delenv(f"PHISH_{role}_PASSWORD", raising=False)
    settings = Settings.from_env(root=ROOT, db_path=tmp_path / "nocreds.db")
    with pytest.raises(RuntimeError, match="Missing required environment"):
        settings.require_seed_passwords()
    with pytest.raises(RuntimeError, match="Missing required environment"):
        create_app(settings)


def test_session_expiry_enforced(tmp_path) -> None:
    settings = Settings.from_env(root=ROOT, db_path=tmp_path / "expiry.db",
                                 seed_passwords=_remediation_passwords())
    app = create_app(settings)
    client = TestClient(app)
    login = client.post("/api/auth/login", json={"username": "analyst", "password": "MirageAnalyst!2026"})
    assert login.status_code == 200, login.text
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}
    assert client.get("/api/samples", headers=headers).status_code == 200
    app.state.connection.execute(
        "UPDATE sessions SET expires_at = '2000-01-01T00:00:00Z'")
    app.state.connection.commit()
    assert client.get("/api/samples", headers=headers).status_code == 401


def test_login_throttling_locks_out(tmp_path) -> None:
    import time as _time

    settings = Settings.from_env(root=ROOT, db_path=tmp_path / "throttle.db",
                                 seed_passwords=_remediation_passwords(),
                                 login_max_attempts=3, login_lockout_seconds=1)
    client = TestClient(create_app(settings))
    for _ in range(3):
        resp = client.post("/api/auth/login", json={"username": "analyst", "password": "wrong-password"})
        assert resp.status_code == 401
    locked = client.post("/api/auth/login", json={"username": "analyst", "password": "MirageAnalyst!2026"})
    assert locked.status_code == 429
    _time.sleep(1.2)
    ok = client.post("/api/auth/login", json={"username": "analyst", "password": "MirageAnalyst!2026"})
    assert ok.status_code == 200
