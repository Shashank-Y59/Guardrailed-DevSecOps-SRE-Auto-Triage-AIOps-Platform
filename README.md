# Guardrailed DevSecOps, SRE, and AIOps Platform

A hardened three-tier application and automated incident triage service for Kubernetes.

The repository combines:

- An Nginx frontend, FastAPI backend, and PostgreSQL database.
- An incident-router API that scrubs sensitive values, deduplicates alerts, resolves service owners, and creates Slack/Jira notifications.
- A GitHub Actions pull-request gate with secret, IaC, SAST, container, and SBOM checks.
- Kyverno admission policies, Falco runtime rules, and keyless Cosign image signing.

## Architecture

```text
Browser
  |
  | HTTP :8080
  v
Nginx frontend
  |
  | /api/* -> backend-service:8000
  v
FastAPI backend
  |
  | PostgreSQL :5432
  v
PostgreSQL StatefulSet

Alert source
  |
  | POST /webhook/alert
  v
Incident router
  |-- scrub and deduplicate
  |-- resolve owner from service-catalog.yaml
  |-- create Slack war room
  `-- create Jira ticket
```

## Components

| Component | Location | Purpose |
|---|---|---|
| Frontend | `apps/frontend/` | Serves the UI and proxies `/api/*` |
| Backend | `apps/backend/` | Provides health, metrics, and order APIs |
| Database | `apps/database/` | Initializes PostgreSQL |
| Incident router | `ops/incident_router/` | Processes and triages alert webhooks |
| Kubernetes manifests | `deploy/` | Deploys the application and router |
| Admission policies | `policies/` | Enforces workload and image controls |
| Security workflow | `.github/workflows/pr-security-gate.yml` | Gates PRs and signs release images |

## Backend API

| Method | Application path | Frontend path | Description |
|---|---|---|---|
| `GET` | `/live` | - | Verifies that the process is running |
| `GET` | `/health` | - | Verifies PostgreSQL connectivity |
| `GET` | `/metrics` | - | Returns Prometheus metrics |
| `GET` | `/orders` | `/api/orders` | Lists stored orders |
| `POST` | `/chaos/error` | `/api/chaos/error` | Returns `500` only when chaos is enabled |

## Incident Router API

| Endpoint | Method | Purpose |
|---|---|---|
| `/healthz` | `GET` | Reports router health and dry-run mode |
| `/webhook/alert` | `POST` | Accepts an alert, triages it, and returns deduplication details |

Example payload:

```json
{
  "service": "backend-api",
  "alertname": "High5xxRate",
  "env": "prod",
  "logs": [
    "ERROR db pool exhausted",
    "WARN retrying database connection"
  ]
}
```

The router:

- Redacts bearer tokens, passwords, secrets, API keys, database URLs, and email addresses.
- Removes duplicate log entries and adds repeat counts.
- Uses `ops/incident_router/service-catalog.yaml` to resolve Slack owners and Jira projects.
- Stores incident fingerprints in SQLite to prevent duplicate processing.
- Runs in dry-run mode by default.

## Prerequisites

- Docker Desktop or Docker Engine
- PowerShell on Windows or Bash on Linux/macOS
- `kubectl`
- A Kubernetes cluster; Docker Desktop Kubernetes or kind is suitable
- Helm for Kyverno installation
- Kind for the local cluster examples

## Build Container Images

Run from the repository root:

```powershell
docker build --pull --provenance=false -t backend:local apps/backend
docker build --pull --provenance=false -t frontend:local apps/frontend
docker build --pull --provenance=false -f ops/incident_router/Dockerfile -t incident-router:local .
```

## Run Local Security Scans

Windows:

```powershell
.\scripts\run_local_scans.ps1
```

Linux or macOS:

```bash
chmod +x scripts/run_local_scans.sh
./scripts/run_local_scans.sh
```

Reports are written to `reports/`. The scripts generate Gitleaks, Trivy, and Checkov output. Use Trivy to scan the locally built images:

```bash
trivy image --severity HIGH,CRITICAL --ignore-unfixed backend:local
trivy image --severity HIGH,CRITICAL --ignore-unfixed frontend:local
trivy image --severity HIGH,CRITICAL --ignore-unfixed incident-router:local
```

## Deploy to a Local kind Cluster

Create the cluster:

```bash
kind create cluster --name devsecops-lab
kubectl get nodes
```

Create the namespace and database resources:

```bash
kubectl apply -f deploy/k8s-3tier.yaml

kubectl create secret generic db-credentials \
  --namespace three-tier-app \
  --from-literal=password='change-me-local-lab' \
  --from-literal=POSTGRES_USER='appuser' \
  --from-literal=POSTGRES_DB='ordersdb'

kubectl create configmap db-init \
  --namespace three-tier-app \
  --from-file=init.sql=apps/database/init.sql
```

Deploy the incident router:

```bash
kubectl apply -f deploy/incident-router.yaml
kubectl rollout status deployment/incident-router --namespace three-tier-app
kubectl get pods,services,networkpolicies --namespace three-tier-app
```

The `k8s-3tier.yaml` manifest includes the frontend, backend, PostgreSQL, Services, and NetworkPolicies.

## Test the Incident Router

Run the unit tests:

```bash
python -m pytest ops/incident_router/test_router.py -v
```

Forward the router and send the sample alert twice:

```bash
kubectl port-forward --namespace three-tier-app service/incident-router 8080:8080
```

In another terminal:

```bash
curl --fail http://127.0.0.1:8080/healthz

curl --fail -X POST http://127.0.0.1:8080/webhook/alert \
  -H "Content-Type: application/json" \
  --data-binary "@ops/incident_router/sample_alert.json"

curl --fail -X POST http://127.0.0.1:8080/webhook/alert \
  -H "Content-Type: application/json" \
  --data-binary "@ops/incident_router/sample_alert.json"
```

The first request reports `dry_run_created`; the second reports `deduplicated`.

## Enable Live Integrations

The router stays in dry-run mode unless Slack, Jira, and Gemini credentials are supplied and `DRY_RUN` is changed to `"false"`.

Create the optional secret:

```bash
kubectl create secret generic incident-router-secrets \
  --namespace three-tier-app \
  --from-literal=GEMINI_API_KEY='your-gemini-key' \
  --from-literal=SLACK_BOT_TOKEN='xoxb-your-bot-token' \
  --from-literal=JIRA_BASE_URL='https://your-domain.atlassian.net' \
  --from-literal=JIRA_EMAIL='you@example.com' \
  --from-literal=JIRA_API_TOKEN='your-jira-api-token'
```

Update `DRY_RUN`, Slack owner IDs, and the catalog settings in `deploy/incident-router.yaml`, then apply it:

```bash
kubectl apply -f deploy/incident-router.yaml
kubectl rollout restart deployment/incident-router --namespace three-tier-app
```

Never commit real API tokens or Jira credentials.

## Pull Request Security Gate

`.github/workflows/pr-security-gate.yml` runs on pull requests and pushes to `main` or `master`. It checks:

- Gitleaks for secrets
- Trivy for IaC misconfiguration
- Checkov for Kubernetes misconfiguration
- Semgrep for FastAPI and Python findings
- Backend, frontend, and incident-router container images
- CycloneDX SBOMs for all three images

The deterministic checks block merge when a required check fails. An optional `GEMINI_API_KEY` repository secret enables concise remediation comments for non-fork pull requests. Secret-bearing files are excluded from Gemini context.

## Kyverno and Falco Policies

Install Kyverno:

```bash
helm repo add kyverno https://kyverno.github.io/kyverno/
helm repo update
helm install kyverno kyverno/kyverno \
  --namespace kyverno \
  --create-namespace \
  --wait
```

Apply the Kubernetes policies:

```bash
kubectl apply -f policies/require-limits.yaml
kubectl apply -f policies/disallow-privileged.yaml
kubectl get clusterpolicies
```

`policies/verify-signed-images.yaml` verifies GHCR images from the repository. `policies/falco-three-tier.yaml` contains runtime detections for shell execution and unexpected outbound connections.

Verify admission enforcement with a non-compliant pod:

```bash
kubectl run policy-smoke-test \
  --namespace three-tier-app \
  --image=nginx:1.27 \
  --dry-run=server \
  --overrides='{"spec":{"containers":[{"name":"policy-smoke-test","image":"nginx:1.27","securityContext":{"allowPrivilegeEscalation":true}}]}}'
```

## Supply Chain Verification

On a push to `main` or `master`, the workflow builds, pushes, and signs the backend, frontend, and incident-router images in GHCR using GitHub OIDC and Cosign.

Verify the pinned incident-router digest:

```bash
docker run --rm ghcr.io/sigstore/cosign/cosign:v3.1.1 verify \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  --certificate-identity "https://github.com/Shashank-Y59/Guardrailed-DevSecOps-SRE-Auto-Triage-AIOps-Platform/.github/workflows/pr-security-gate.yml@refs/heads/main" \
  "ghcr.io/shashank-y59/guardrailed-devsecops-sre-auto-triage-aiops-platform/incident-router@sha256:006bb0e5995f85fdb9bd34747e429d67868a28703d11f243b475823341bd5279"
```

## Repository Layout

```text
.github/workflows/    PR security gate and release signing
apps/backend/         FastAPI backend
apps/frontend/        Nginx frontend
apps/database/        PostgreSQL initialization
deploy/               Kubernetes manifests
ops/incident_router/  Alert triage service
policies/             Kyverno and Falco policies
scripts/              Local scans and PR reporting
```
