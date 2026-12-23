import hashlib
import os
import re
from pathlib import Path
from typing import List

import yaml
from fastapi import FastAPI
from pydantic import BaseModel

from .clients import (
    create_jira_ticket,
    create_slack_war_room,
    post_jira_link_to_slack,
    summarize_with_gemini,
)
from .scrubber import scrub_and_dedupe
from .state import IncidentStore

app = FastAPI(title="SRE Incident Router")

class AlertPayload(BaseModel):
    service: str
    alertname: str
    env: str = "prod"
    logs: List[str]

def _is_dry_run() -> bool:
    return os.getenv("DRY_RUN", "true").lower() == "true"

def _slug(value: str) -> str:
    return re.sub(r"[^a-z0-9-]+", "-", value.lower()).strip("-")

@app.get("/healthz")
def healthz() -> dict:
    return {"status": "ok", "dry_run": _is_dry_run()}

@app.post("/webhook/alert")
def handle_alert(payload: AlertPayload) -> dict:
    dry_run = _is_dry_run()
    catalog_path = Path(
        os.getenv("CATALOG_PATH", "ops/incident_router/service-catalog.yaml")
    )
    db_path = Path(os.getenv("STATE_DB_PATH", "/tmp/incident-router-state.db"))
    model = os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite")

    catalog = yaml.safe_load(catalog_path.read_text(encoding="utf-8"))
    svc = catalog.get("services", {}).get(
        payload.service,
        {
            "slack_owner_ids": [],
            "jira_project": catalog.get("default_jira_project", "OPS"),
            "runbook": "docs/runbooks/general.md",
        },
    )

    raw_key = f"{payload.service}:{payload.alertname}:{payload.env}"
    fingerprint = hashlib.sha256(raw_key.encode("utf-8")).hexdigest()[:12]
    store = IncidentStore(db_path)

    existing = store.get(fingerprint)
    if existing:
        return {
            "status": "deduplicated",
            "fingerprint": fingerprint,
            "slack_channel_id": existing[0],
            "slack_channel": existing[1],
            "jira_key": existing[2],
        }

    scrubbed = scrub_and_dedupe(payload.logs)
    summary = summarize_with_gemini(
        payload.service, payload.alertname, scrubbed, model, dry_run
    )
    channel_name = f"inc-{_slug(payload.service)}-{fingerprint[:6]}"
    channel_id, created_name = create_slack_war_room(
        channel_name=channel_name,
        owner_ids=svc.get("slack_owner_ids", []),
        summary=summary,
        runbook=svc.get("runbook", ""),
        dry_run=dry_run,
    )
    jira_key = create_jira_ticket(
        svc=svc,
        service=payload.service,
        alertname=payload.alertname,
        fingerprint=fingerprint,
        channel_name=created_name,
        summary=summary,
        dry_run=dry_run,
    )
    post_jira_link_to_slack(channel_id, jira_key, dry_run)
    store.save(fingerprint, channel_id, created_name, jira_key)

    return {
        "status": "dry_run_created" if dry_run else "created",
        "fingerprint": fingerprint,
        "slack_channel_id": channel_id,
        "slack_channel": created_name,
        "invited_owners": svc.get("slack_owner_ids", []),
        "jira_key": jira_key,
        "runbook": svc.get("runbook"),
        "scrubbed_logs": scrubbed,
        "root_cause_summary": summary,
    }
