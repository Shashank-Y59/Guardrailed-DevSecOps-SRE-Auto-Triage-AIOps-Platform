import os
from typing import Dict, List, Tuple

import httpx

def _post_slack(method: str, token: str, payload: dict) -> dict:
    resp = httpx.post(
        f"https://slack.com{method}",
        headers={"Authorization": f"Bearer {token}"},
        json=payload,
        timeout=10.0,
    )
    resp.raise_for_status()
    data = resp.json()
    if not data.get("ok"):
        raise RuntimeError(f"Slack {method} failed: {data}")
    return data

def summarize_with_gemini(
    service: str,
    alertname: str,
    scrubbed_logs: List[str],
    model: str,
    dry_run: bool,
) -> str:
    api_key = os.getenv("GEMINI_API_KEY")
    if dry_run or not api_key:
        top = scrubbed_logs[0] if scrubbed_logs else "no log lines provided"
        return f"Suspected root cause in {service} ({alertname}): {top}"

    url = (
        f"https://googleapis.com"
        f"{model}:generateContent"
    )
    prompt = (
        "You are an SRE triage assistant. Return plain text with: "
        "1) Suspected root cause, 2) Two immediate checks, 3) Safe rollback hint.\n"
        f"Service: {service}\nAlert: {alertname}\nLogs:\n"
        + "\n".join(scrubbed_logs[:15])
    )
    resp = httpx.post(
        url,
        headers={"x-goog-api-key": api_key},
        json={"contents": [{"parts": [{"text": prompt}]}]},
        timeout=15.0,
    )
    resp.raise_for_status()
    return resp.json()["candidates"][0]["content"]["parts"][0]["text"]

def create_slack_war_room(
    channel_name: str,
    owner_ids: List[str],
    summary: str,
    runbook: str,
    dry_run: bool,
) -> Tuple[str, str]:
    token = os.getenv("SLACK_BOT_TOKEN")
    if dry_run or not token:
        return (f"C-DRY-{channel_name[-6:].upper()}", channel_name)

    created = _post_slack(
        "conversations.create",
        token,
        {"name": channel_name[:80], "is_private": False},
    )
    channel_id = created["channel"]["id"]

    if owner_ids:
        _post_slack(
            "conversations.invite",
            token,
            {"channel": channel_id, "users": ",".join(owner_ids), "force": True},
        )

    _post_slack(
        "chat.postMessage",
        token,
        {
            "channel": channel_id,
            "text": f"*Automated Triage Summary*\n{summary}\n*Runbook:* `{runbook}`",
        },
    )
    return (channel_id, created["channel"]["name"])

def create_jira_ticket(
    svc: Dict,
    service: str,
    alertname: str,
    fingerprint: str,
    channel_name: str,
    summary: str,
    dry_run: bool,
) -> str:
    base_url = os.getenv("JIRA_BASE_URL", "").rstrip("/")
    email = os.getenv("JIRA_EMAIL", "")
    api_token = os.getenv("JIRA_API_TOKEN", "")
    project_key = svc.get("jira_project", "OPS")

    if dry_run or not (base_url and email and api_token):
        return f"{project_key}-DRYRUN"

    payload = {
        "fields": {
            "project": {"key": project_key},
            "issuetype": {"name": "Task"},
            "summary": f"[{service}] {alertname} ({fingerprint[:6]})",
            "labels": ["ai-triage", f"fp-{fingerprint}"],
            "description": {
                "type": "doc",
                "version": 1,
                "content": [
                    {
                        "type": "paragraph",
                        "content": [
                            {
                                "type": "text",
                                "text": f"Slack channel: #{channel_name}\n\n{summary}",
                            }
                        ],
                    }
                ],
            },
        }
    }
    resp = httpx.post(
        f"{base_url}/rest/api/3/issue",
        auth=(email, api_token),
        json=payload,
        timeout=10.0,
    )
    resp.raise_for_status()
    return resp.json()["key"]

def post_jira_link_to_slack(channel_id: str, jira_key: str, dry_run: bool) -> None:
    token = os.getenv("SLACK_BOT_TOKEN")
    if dry_run or not token:
        return
    _post_slack(
        "chat.postMessage",
        token,
        {"channel": channel_id, "text": f"Tracked in Jira: *{jira_key}*"},
    )
