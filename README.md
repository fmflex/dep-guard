# dep-guard

Automated dependency vulnerability and end-of-life (EOL) remediation service, powered by the [Devin API v3](https://docs.devin.ai/api-reference/common-flows).

dep-guard receives security webhook events (CVE or EOL). **Triage** only gates on **CVSS score** (CVE) or **EOL date** (EOL), then Devin verifies whether the repository’s pinned version is actually affected. `requirements/base.txt` is a recommended optional hint (format: `name==version`); if it’s missing, Devin searches the repo for the pinned dependency information.

When a finding is actionable, dep-guard runs a Devin remediation session and reports progress by creating/updating a GitHub issue, then opens a PR with the changes.

## How it works

```
Webhook (CVE/EOL)
    → Fetch requirements/base.txt from GitHub (optional hint for prompts/issues)
    → Triage (CVSS thresholds or EOL date window only)
    → [If actionable] Devin session + GitHub issue
    → Devin Step 1: Find pinned version in repo + confirm affected
    → Devin Step 2: Migration plan
    → Devin Step 3: Execute plan + open PR
    → Progress comments on GitHub issue during each step
    → Final outcome comment on GitHub issue
```

The HTTP handler returns **202 Accepted** immediately; all remediation runs asynchronously in the background.

## Business value
dep-guard turns security findings into actual engineering work: it automatically decides which alerts are actionable, uses Devin to locate the pinned dependency and generate a migration plan, and then opens a PR. The GitHub issue provides an audit trail of what was found, what Devin did, and where the result landed—so teams don’t have to manually coordinate fixes across multiple tools.

## Prerequisites

| Requirement | Notes |
|-------------|--------|
| [Devin service user API key](https://docs.devin.ai/api-reference/common-flows) | Starts with `cog_`; create under **Settings → Service Users** |
| Devin organization ID | Same settings page as your API key |
| GitHub personal access token | **Classic PAT**: `repo` scope. **Fine-grained PAT**: grant repository access + **Issues: Read and write** and **Contents: Read-only**. If your org uses SSO, authorize the token. |
| GitHub fork | Target repo. `requirements/base.txt` is recommended as an optional pinned-dependency hint (format: `name==version`); if it’s missing, Devin searches the repository instead. (The included example payloads assume a Superset-style fork.) |
| Docker (optional) | For containerized deployment |

## Platforms

dep-guard runs in a **Linux container** (`node:20-slim`), so behavior is the same on **Windows, macOS, and Linux** hosts. Install [Docker Desktop](https://www.docker.com/products/docker-desktop/) (or Docker Engine on Linux), copy `.env`, and use `docker compose` from the `dep-guard` directory.

Local event simulators (optional) only **POST payloads to localhost:3000**; they do not run inside the container:

| Host | Scripts |
|------|---------|
| macOS / Linux | `./demo/send-cve.sh`, `./demo/send-eol.sh` (requires `curl`) |
| Windows | `.\demo\send-cve.ps1`, `.\demo\send-eol.ps1` |

Optional local run without Docker: **Node.js 20+** on any OS (`npm install` && `npm start`).

## Configuration

Copy the example environment file and fill in your values:

```bash
cp .env.example .env
```

### Environment variables

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `DEVIN_API_KEY` | Yes | — | Devin service user API key (`cog_...`) |
| `DEVIN_ORG_ID` | Yes | — | Organization ID from Devin settings |
| `DEVIN_BASE_URL` | No | `https://api.devin.ai/v3` | Devin API base URL |
| `GITHUB_TOKEN` | Yes | — | GitHub token. Classic PAT: `repo` scope. Fine-grained PAT: repo access + **Issues: Read and write** and **Contents: Read-only** (SSO orgs must authorize the token). |
| `GITHUB_REPO` | Yes | — | Target repo as `owner/repo-name` |
| `GITHUB_BRANCH` | No | `master` | Branch for `requirements/base.txt` |
| `CVSS_CRITICAL_THRESHOLD` | No | `9.0` | CVSS at or above → `CRITICAL` (immediate action) |
| `CVSS_HIGH_THRESHOLD` | No | `7.0` | CVSS at or above → `HIGH` |
| `EOL_WARNING_DAYS` | No | `90` | Flag EOL within this many days |
| `DEVIN_POLL_INTERVAL_MS` | No | `30000` | Poll interval for Devin sessions (ms) |
| `DEVIN_SESSION_TIMEOUT_MS` | No | `7200000` | Max wait per Devin session (2 hours) |
| `GITHUB_PROGRESS_INTERVAL_MS` | No | `120000` | Minimum time between “in progress” issue comments during polling |
| `PORT` | No | `3000` | HTTP listen port |
| `NODE_ENV` | No | `production` | App environment |
| `LOG_PRETTY` | No | `false` | `true` → colorized, readable logs (enabled in `docker-compose.yml`) |
| `LOG_LEVEL` | No | `info` | Log verbosity (`debug`, `info`, `warn`, `error`) |

On startup, dep-guard calls `GET /v3/self` to verify your Devin credentials before accepting traffic.

## Running with Docker

From the `dep-guard` directory:

```bash
# Build and start (reads variables from .env in this directory)
docker compose up --build
```

The service listens on **http://localhost:3000**.

Useful commands:

```bash
# Run in background
docker compose up -d --build

# Follow logs
docker compose logs -f

# Stop
docker compose down
```

Health check: `GET http://localhost:3000/health`

## Running locally (Node.js)

Requires **Node.js 20+**.

```bash
npm install
npm start
```

For human-readable logs during development:

```bash
# PowerShell
$env:NODE_ENV="development"; npm start

# Bash
NODE_ENV=development npm start
```

## API endpoints

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/` | App name, version, monitored repo |
| `GET` | `/health` | Health check (`{ status: "ok", uptime: "Ns" }`) |
| `POST` | `/webhook` | Ingest CVE or EOL events |

## Webhook usage

Send a `POST` to `/webhook` with `Content-Type: application/json`.

The server validates the payload, returns **202** immediately, and processes the event in the background. Watch structured JSON logs (or `docker compose logs -f`) to follow progress.

### Local event simulators (optional)

Use the checked-in payload and script to simulate an upstream security feed (NVD, Snyk, etc.):

**Terminal 1 — follow logs:**

```bash
docker compose logs -f
```

**Terminal 2 — deliver the event** (from the `dep-guard` directory):

macOS / Linux (one-time: `chmod +x demo/*.sh`):

```bash
./demo/send-cve.sh    # critical CVE (pyarrow)
./demo/send-eol.sh    # SQLAlchemy out of support
```

Windows (PowerShell):

```powershell
.\demo\send-cve.ps1
.\demo\send-eol.ps1
```

Optional: `-BaseUrl` / `--base-url` if not using `http://localhost:3000`.

| Script | Payload | What it shows |
|--------|---------|----------------|
| `send-cve` | `payloads/cve-critical.json` | `pyarrow` vulnerability, CVSS 9.8 → `CRITICAL` remediation |
| `send-eol` | `payloads/eol-sqlalchemy.json` | `sqlalchemy` 1.4.x below 2.x successor, past EOL date → `EOL` remediation |

Adjust JSON under `demo/payloads/` to match your repo’s dependency inventory (`requirements/base.txt`). The demo is set up so the sample payloads will be triaged as **CRITICAL/HIGH** (CVE) or **EOL** (EOL).

`send-event.ps1` / `send-event.sh` remain available for custom payloads (`-Payload` / `--payload`).

**curl** (any platform, from `dep-guard`):

```bash
curl -s -X POST http://localhost:3000/webhook \
  -H "Content-Type: application/json" \
  -d @demo/payloads/cve-critical.json
```

### Sample CVE event

`demo/payloads/cve-critical.json`:

```json
{
  "type": "CVE",
  "cve_id": "CVE-2023-47248",
  "package": "pyarrow",
  "ecosystem": "PyPI",
  "affected_range": ">=0.14.0,<14.0.1",
  "cvss_score": 9.8,
  "severity": "CRITICAL",
  "description": "Deserialization of untrusted data in IPC and Parquet readers allows arbitrary code execution when reading from untrusted sources.",
  "published": "2023-11-09",
  "source": "NVD"
}
```

### Sample EOL event

`demo/payloads/eol-sqlalchemy.json` (simulates [endoflife.date](https://endoflife.date) reporting 1.x out of support):

```json
{
  "type": "EOL",
  "package": "sqlalchemy",
  "ecosystem": "PyPI",
  "eol_range": "<2.0.0",
  "eol_date": "2024-01-01",
  "successor_version": "2.x",
  "source": "endoflife.date"
}
```

**curl:**

```bash
curl -s -X POST http://localhost:3000/webhook \
  -H "Content-Type: application/json" \
  -d @demo/payloads/eol-sqlalchemy.json
```

### Low-severity CVE (log-only)

Findings below `CVSS_HIGH_THRESHOLD` are logged but do **not** create a GitHub issue or start Devin sessions—useful for demonstrating threshold behavior:

```json
{
  "type": "CVE",
  "cve_id": "CVE-EXAMPLE-LOW",
  "package": "pyarrow",
  "ecosystem": "PyPI",
  "affected_range": ">=0.14.0,<14.0.1",
  "cvss_score": 4.5,
  "severity": "MEDIUM",
  "description": "Example low-severity finding for threshold testing.",
  "published": "2023-11-09",
  "source": "NVD"
}
```

## Triage behavior

| Event | Affected when (triage) | Action |
|-------|--------------------------|--------|
| **CVE** | `cvss_score` >= `CVSS_HIGH_THRESHOLD` | Start Devin remediation (`HIGH` / `CRITICAL`); Devin Step 1 confirms whether the repo’s pinned version is actually within the affected range. |
| **CVE** | `cvss_score` < `CVSS_HIGH_THRESHOLD` | `LOG_ONLY` (no GitHub issue, no Devin session). |
| **EOL** | `eol_date` is within `EOL_WARNING_DAYS` (or already past) | Start Devin remediation; Devin Step 1 confirms the pinned version vs successor/EOL range. |

## What to expect during an event run

1. Start dep-guard: `docker compose up --build`
2. Tail logs: `docker compose logs -f`
3. Fire the event: `./demo/send-cve.sh` or `./demo/send-eol.sh` (or `.ps1` on Windows)
4. Walk through log lines as orchestration progresses

After a successful **202** response, logs should show a clear story:

1. Webhook received  
2. Inventory fetched (package count, if `requirements/base.txt` is present)  
3. Triage decision (`CRITICAL`, `HIGH`, `EOL`, or `LOG_ONLY`)  
4. GitHub issue created (if actionable)  
5. One Devin session: assess → plan → execute via follow-up messages (`POST .../sessions/{id}/messages`)  
6. GitHub issue comment with plan summary, PR link, and session URL  

Example log line:

```json
{"level":"info","package":"pyarrow","step":3,"prUrl":"https://github.com/.../pull/42","message":"PR opened — remediation complete"}
```

Devin sessions can take a long time (poll interval defaults to 30 seconds; timeout defaults to 2 hours for the full run). Plan accordingly for real runs (and interview demos).

For steps 1 and 2, `waiting_for_user` means Devin finished that turn; dep-guard sends the next prompt in the **same** session and continues. On the final step, dep-guard waits for `exit` or `finished`. If Devin blocks on step 3 without a real completion, orchestration stops and comments on the GitHub issue with the session link.

## Project structure

```
dep-guard/
├── demo/
│   ├── payloads/
│   │   ├── cve-critical.json   # Example: critical CVE (pyarrow)
│   │   └── eol-sqlalchemy.json # Example: EOL / out of support (sqlalchemy 1.4.x)
│   ├── send-cve.sh / send-eol.sh   # Local simulator entry points (macOS / Linux)
│   ├── send-cve.ps1 / send-eol.ps1 # Local simulator entry points (Windows)
│   ├── send-event.sh / send-event.ps1 # Custom payload (low-level)
├── src/
│   ├── index.js              # Express entry point
│   ├── routes/webhook.js     # POST /webhook
│   ├── services/
│   │   ├── inventory.js      # GitHub requirements/base.txt
│   │   ├── triage.js         # Impact assessment
│   │   ├── devin.js          # Devin API v3 client
│   │   ├── github.js         # Issues and comments
│   │   └── orchestrator.js   # Three-step flow
│   └── prompts/              # Devin prompt templates
├── Dockerfile
├── docker-compose.yml
└── .env.example
```

## Troubleshooting

| Symptom | Likely cause |
|---------|----------------|
| Process exits on startup | Missing `DEVIN_API_KEY`, `DEVIN_ORG_ID`, `GITHUB_TOKEN`, or `GITHUB_REPO` |
| Devin credential check failed | Invalid API key or org ID |
| `401` on inventory fetch | Invalid or expired `GITHUB_TOKEN` |
| `404` on inventory fetch | Wrong `GITHUB_REPO`, branch, or missing `requirements/base.txt` |
| Webhook `400` | Malformed JSON or missing required fields |
| No Devin sessions after webhook | Package not in inventory, version out of range, or `LOG_ONLY` decision |
| Logs stuck on `waiting_for_user` during step 3 | Devin waiting for input on the execute step; check the session UI or prompts — steps 1–2 should auto-continue via API messages |

## References

- [Devin API — Common Flows](https://docs.devin.ai/api-reference/common-flows)
- [GitHub Contents API](https://docs.github.com/en/rest/repos/contents)

## License

See repository root for license information.
