import json
from pathlib import Path

from fastapi.testclient import TestClient

from ops.incident_router.main import app

def test_scrub_route_and_dedupe(tmp_path, monkeypatch):
    monkeypatch.setenv("DRY_RUN", "true")
    monkeypatch.setenv("STATE_DB_PATH", str(tmp_path / "state.db"))
    payload = json.loads(
        Path("ops/incident_router/sample_alert.json").read_text(encoding="utf-8")
    )

    client = TestClient(app)
    first = client.post("/webhook/alert", json=payload).json()
    second = client.post("/webhook/alert", json=payload).json()

    assert first["status"] == "dry_run_created"
    assert first["invited_owners"] == ["U01APIOWNER"]
    assert "s3cr3t" not in " ".join(first["scrubbed_logs"])
    assert "eyJhbGciOiJIUzI1NiJ9" not in " ".join(first["scrubbed_logs"])
    assert second["status"] == "deduplicated"
    assert second["jira_key"] == first["jira_key"]
