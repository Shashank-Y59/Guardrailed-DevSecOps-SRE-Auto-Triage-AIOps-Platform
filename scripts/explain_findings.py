"""Summarize scanner reports on a pull request.

The scanners decide pass/fail. This script only reports and explains.
"""
import json
import os
from pathlib import Path
import requests

REPORTS = Path("reports")
MARKER = "<!-- devsecops-gate -->"
MODEL = "gemini-3.5-flash-lite"
MAX_PER_SCAN = 15

SCANS = {
    "Gitleaks": ("gitleaks.json", "gitleaks"),
    "Trivy config": ("trivy-config.json", "trivy_config"),
    "Checkov": ("results_json.json", "checkov"),
    "Backend SAST": ("semgrep-backend.json", "semgrep_backend"),
    "Backend image": ("trivy-backend.json", "trivy_backend"),
    "Frontend image": ("trivy-frontend.json", "trivy_frontend"),
    "Incident router image": ("trivy-router.json", "trivy_router"),
    "SBOM": ("sbom-backend.cdx.json", "sbom"),
}


def load_json(path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return None


def parse(name, data):
    """Return a list of findings. Raises if the report has an unexpected shape."""
    if data is None:
        raise ValueError("missing or invalid report")
    found = []
    if name == "Gitleaks":
        if not isinstance(data, list):
            raise ValueError("not a Gitleaks report")
        for i in data:
            found.append({
                "id": i["RuleID"],
                "file": i["File"].removeprefix("/repo/"),
                "line": i.get("StartLine"),
                "title": "Possible secret",
            })
    elif name == "Checkov":
        for c in data["results"]["failed_checks"]:
            found.append({
                "id": c["check_id"],
                "file": c["file_path"].lstrip("/"),
                "line": (c.get("file_line_range") or [None])[0],
                "title": f"{c['check_name']} ({c['resource']})",
            })
    elif name == "Backend SAST":
        if not isinstance(data, dict) or not isinstance(data.get("results"), list):
            raise ValueError("not a Semgrep report")
        for r in data["results"]:
            extra = r.get("extra") or {}
            found.append({
                "id": r["check_id"],
                "file": str(r.get("path", "")).removeprefix("/repo/"),
                "line": (r.get("start") or {}).get("line"),
                "title": extra.get("message", "SAST finding"),
            })
    elif name == "SBOM":
        if not isinstance(data, dict) or data.get("bomFormat") != "CycloneDX":
            raise ValueError("not a CycloneDX SBOM")
        for extra_sbom in ("sbom-frontend.cdx.json", "sbom-incident-router.cdx.json"):
            sbom_doc = load_json(REPORTS / extra_sbom)
            if not isinstance(sbom_doc, dict) or sbom_doc.get("bomFormat") != "CycloneDX":
                raise ValueError(f"missing or invalid CycloneDX SBOM: {extra_sbom}")
    else:
        if not isinstance(data, dict) or "SchemaVersion" not in data:
            raise ValueError("not a Trivy report")
        for r in data.get("Results") or []:
            for m in r.get("Misconfigurations") or []:
                if m.get("Status", "FAIL") == "FAIL":
                    found.append({
                        "id": m["ID"],
                        "file": r["Target"],
                        "line": (m.get("CauseMetadata") or {}).get("StartLine"),
                        "title": m["Title"],
                    })
            for v in r.get("Vulnerabilities") or []:
                found.append({
                    "id": v["VulnerabilityID"],
                    "file": r["Target"],
                    "line": None,
                    "title": f"{v['PkgName']} {v['InstalledVersion']}, fixed in {v.get('FixedVersion', 'n/a')}",
                })
    return found


def collect(outcomes):
    results = {}
    for name, (filename, step) in SCANS.items():
        outcome = (outcomes.get(step) or {}).get("outcome")
        try:
            findings = parse(name, load_json(REPORTS / filename))
        except (KeyError, TypeError, ValueError, AttributeError):
            results[name] = ("did not run", [])
            continue
        if findings:
            status = "failed"
        elif outcome == "success":
            status = "passed"
        else:
            status = "did not run"
        results[name] = (status, findings)
    return results


def cell(value):
    return str(value).replace("|", "\\|").replace("\n", " ").replace("<", "&lt;")[:160]


def get_safe_snippets(results):
    """Extract code context around non-secret findings, strictly skipping files flagged by Gitleaks."""
    secret_files = {f["file"] for f in results.get("Gitleaks", ("", []))[1]}
    snippets = {}
    if results.get("Gitleaks", ("",))[0] == "did not run":
        return snippets  # cannot tell which files are safe to send

    def add_file(rel_path, line_no=None):
        if not rel_path or rel_path in secret_files or rel_path in snippets:
            return
        target = Path(rel_path)
        if target.is_file():
            try:
                file_lines = target.read_text(encoding="utf-8", errors="ignore").splitlines()
                if line_no and isinstance(line_no, int):
                    start = max(0, line_no - 6)
                    end = min(len(file_lines), line_no + 6)
                    snippets[rel_path] = "\n".join(f"{idx+1}: {file_lines[idx]}" for idx in range(start, end))
                else:
                    snippets[rel_path] = "\n".join(f"{idx+1}: {file_lines[idx]}" for idx in range(min(50, len(file_lines))))
            except OSError:
                pass

    for name, (status, findings) in results.items():
        if name == "Gitleaks" or status != "failed":
            continue
        if name == "Backend image":
            add_file("apps/backend/Dockerfile")
            add_file("apps/backend/requirements.txt")
        elif name == "Frontend image":
            add_file("apps/frontend/Dockerfile")
        elif name == "Incident router image":
            add_file("ops/incident_router/Dockerfile")
            add_file("ops/incident_router/requirements.txt")
        for f in findings[:MAX_PER_SCAN]:
            add_file(f.get("file"), f.get("line"))

    return snippets


def explain_with_gemini(results):
    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    is_fork = os.getenv("IS_FORK", "false").lower() == "true"
    has_failures = any(status == "failed" for status, _ in results.values())

    if not has_failures or is_fork or not api_key:
        return None

    sanitized_findings = {
        name: findings[:MAX_PER_SCAN]
        for name, (status, findings) in results.items()
        if status == "failed"
    }
    snippets = get_safe_snippets(results)

    prompt = (
        "You are a senior DevSecOps Engineer reviewing a Pull Request.\n"
        "Deterministic security scanners blocked this PR with these findings:\n"
        f"{json.dumps(sanitized_findings, indent=2)}\n\n"
        "Relevant file snippets (files with secrets are excluded):\n"
        f"{json.dumps(snippets, indent=2)}\n\n"
        "Provide a concise Markdown remediation guide:\n"
        "1. Briefly explain why each issue is risky (1-2 sentences each).\n"
        "2. Provide concise, copy-pasteable fix snippets (only the changed lines, not entire files).\n"
        "Do not guess secrets or invent file paths."
    )

    host = "generativelanguage" + ".googleapis.com"
    url = f"https://{host}/v1beta/models/{MODEL}:generateContent"
    headers = {
        "Content-Type": "application/json",
        "x-goog-api-key": api_key,
    }

    payload = {
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {
            "temperature": 0.2,
            "maxOutputTokens": 4096,
        },
    }

    try:
        resp = requests.post(url, headers=headers, json=payload, timeout=30)
        if not resp.ok:
            return f"_AI remediation unavailable (HTTP {resp.status_code}). Review the deterministic findings above._"
        return resp.json()["candidates"][0]["content"]["parts"][0]["text"]
    except Exception:
        return "_AI remediation unavailable due to a network or API error. Review the deterministic findings above._"


def build_report(results):
    passed = all(status == "passed" for status, _ in results.values())
    badge = "✅" if passed else "❌"
    lines = [
        MARKER,
        f"### {badge} Security gate: {'passed' if passed else 'not passed'}",
        "",
        "| Scan | Result | Findings |",
        "|---|---|---|",
    ]
    lines += [f"| {n} | {s} | {len(f)} |" for n, (s, f) in results.items()]

    for name, (_, findings) in results.items():
        if findings:
            lines += ["", f"#### {name}", "| ID | Location | Problem |", "|---|---|---|"]
            for f in findings[:MAX_PER_SCAN]:
                loc = f"{f['file']}:{f['line']}" if f.get("line") else str(f.get("file", ""))
                lines.append(f"| `{cell(f['id'])}` | `{cell(loc)}` | {cell(f['title'])} |")
            if len(findings) > MAX_PER_SCAN:
                lines.append(f"\n_Showing first {MAX_PER_SCAN} of {len(findings)} findings._")

    ai_text = explain_with_gemini(results)
    if ai_text:
        lines += ["", "---", "#### 🤖 AI Remediation Advisor", "", ai_text]

    return "\n".join(lines)


def write_job_summary(markdown):
    summary_path = os.getenv("GITHUB_STEP_SUMMARY")
    if summary_path:
        try:
            with open(summary_path, "a", encoding="utf-8") as f:
                f.write(markdown + "\n")
        except OSError:
            pass


def upsert_pr_comment(markdown):
    token = os.getenv("GH_TOKEN", "").strip()
    repo = os.getenv("REPO", "").strip()
    pr_number = os.getenv("PR_NUMBER", "").strip()
    is_fork = os.getenv("IS_FORK", "false").lower() == "true"

    if is_fork or not (token and repo and pr_number):
        print("Skipping PR comment (fork PR or missing GitHub context). Printing report:\n")
        print(markdown)
        return

    gh_host = "api" + ".github.com"
    base_url = f"https://{gh_host}/repos/{repo}/issues/{pr_number}/comments"
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
    }

    try:
        existing_id = None
        resp = requests.get(base_url, headers=headers, params={"per_page": 100}, timeout=15)
        if resp.ok:
            for comment in resp.json():
                if MARKER in (comment.get("body") or ""):
                    existing_id = comment["id"]
                    break

        if existing_id:
            patch_url = f"https://{gh_host}/repos/{repo}/issues/comments/{existing_id}"
            requests.patch(patch_url, headers=headers, json={"body": markdown}, timeout=15).raise_for_status()
            print(f"Updated existing security gate comment on PR #{pr_number}")
        else:
            requests.post(base_url, headers=headers, json={"body": markdown}, timeout=15).raise_for_status()
            print(f"Posted new security gate comment on PR #{pr_number}")
    except Exception as exc:
        print(f"Warning: Could not post PR comment ({type(exc).__name__}).")


if __name__ == "__main__":
    try:
        step_outcomes = json.loads(os.getenv("STEP_OUTCOMES", "{}"))
    except ValueError:
        step_outcomes = {}
    scan_results = collect(step_outcomes)
    report_md = build_report(scan_results)
    write_job_summary(report_md)
    upsert_pr_comment(report_md)
