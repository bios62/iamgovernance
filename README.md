# OCI IAM Governance System

A Python-based Identity & Access Management governance platform built on Oracle Cloud Infrastructure (OCI). The system combines MCP servers, a Streamlit management UI, and a batch audit fetcher to provide full IAM lifecycle visibility across all Identity Domains in a tenancy.

---

## Architecture

```
┌──────────────────────────────────────────────┐
│        Streamlit Management App              │
│        iam_app_mcp_client.py                 │
└────────────────────┬─────────────────────────┘
                     │ HTTP / SSE (MCP Protocol)
        ┌────────────┼────────────┐
        ▼            ▼            ▼
┌──────────────┐ ┌───────────┐ ┌──────────────────────┐
│ MCP Server 1 │ │MCP Server │ │    MCP Server 3      │
│ IAM Domain   │ │2 Audit    │ │ Governance Snapshot  │
│ Manager      │ │Trail      │ │ Manager              │
│ :8001        │ │:8002      │ │ :8003                │
└──────┬───────┘ └─────┬─────┘ └──────────┬───────────┘
       │               │                  │
       ▼               ▼                  ▼
┌──────────────┐ ┌───────────┐ ┌──────────────────────┐
│ OCI Identity │ │OCI Audit  │ │  MySQL Governance DB │
│ Domains      │ │Service    │ │  iam_governance      │
│ (all domains)│ │           │ │                      │
└──────────────┘ └───────────┘ └──────────────────────┘

  Separate standalone tool:
┌──────────────────────────────────────────────┐
│  audit_fetcher.py                            │
│  Batch audit export → OCI Object Storage     │
└──────────────────────────────────────────────┘
```

---

## Repository Layout

| File | Description |
|---|---|
| `mcp_iam_domain.py` | MCP Server 1 — OCI IAM Domain Manager (port 8001) |
| `mcp_iam_audit.py` | MCP Server 2 — OCI IAM Audit Trail (port 8002) |
| `mcp_governance_snapshot.py` | MCP Server 3 — Governance Snapshot Manager (port 8003) |
| `iam_app_mcp_client.py` | Streamlit management app — MCP client edition |
| `iam_app.py` | Streamlit management app — direct MySQL edition (legacy) |
| `audit_fetcher.py` | Standalone idempotent batch audit fetcher to OCI Object Storage |
| `iam_governance.sql` | MySQL schema + seed data (tables, stored procedures, demo data) |
| `iam_governance_db.json` | Demo data source (Norwegian names, 60 users, audit trail, snapshot) |
| `oci_iam_governance_architecture.drawio` | Draw.io architecture diagram |
| `requirements.txt` | Dependencies for `iam_app.py` (direct MySQL edition) |
| `requirements_mcp.txt` | Dependencies for the three MCP servers |
| `requirements_mcp_client.txt` | Dependencies for `iam_app_mcp_client.py` |
| `README_MCP.md` | Detailed MCP server setup, tool reference, and agent integration guide |

---

## Quick Start

### Prerequisites

- Python 3.11+ (3.14 supported)
- MySQL 8.0+ (local or OCI MySQL HeatWave)
- An OCI account with Identity Domains and Audit Service access
- OCI CLI config at `~/.oci/config` with a valid API key

### 1 — Set up the database

```bash
mysql -u root -p < iam_governance.sql
```

This creates the `iam_governance` database with all tables, indexes, stored procedures, and loads the demo dataset (60 Norwegian-named users, audit trail, governance snapshot).

### 2 — Install dependencies

```bash
# For the MCP servers
pip install -r requirements_mcp.txt

# For the Streamlit app (MCP client edition)
pip install -r requirements_mcp_client.txt
```

### 3 — Configure OCI

Create or edit `~/.oci/config`:

```ini
[DEFAULT]
user        = ocid1.user.oc1..aaaa<your-user-ocid>
fingerprint = aa:bb:cc:dd:ee:ff:...
tenancy     = ocid1.tenancy.oc1..aaaa<your-tenancy-ocid>
region      = eu-frankfurt-1
key_file    = ~/.oci/oci_api_key.pem

# Optional — MCP Server 1 uses this if present; otherwise auto-discovers
# domain_url = https://idcs-<your-hash>.identity.oraclecloud.com
```

Secure the config files:

```bash
chmod 600 ~/.oci/config ~/.oci/oci_api_key.pem
```

> **Note:** `domain_url` is optional. MCP Server 1 (domain manager) requires it or will auto-discover via `list_domains()`. MCP Server 3 (governance snapshot) always auto-discovers — no `domain_url` needed.

### 4 — Start the MCP servers

Open four terminals:

**Terminal 1 — IAM Domain Manager**
```bash
python mcp_iam_domain.py \
    --oci-config ~/.oci/config \
    --oci-profile DEFAULT \
    --host 0.0.0.0 \
    --port 8001
```

> Automatically discovers all active Identity Domains in the tenancy. No `domain_url` required in config. Add `--compartment-id <ocid>` to target a specific compartment (defaults to tenancy root).

**Terminal 2 — IAM Audit Trail**
```bash
python mcp_iam_audit.py \
    --oci-config ~/.oci/config \
    --oci-profile DEFAULT \
    --compartment-id ocid1.compartment.oc1..aaaa<your-compartment-ocid> \
    --host 0.0.0.0 \
    --port 8002
```

**Terminal 3 — Governance Snapshot Manager**
```bash
python mcp_governance_snapshot.py \
    --oci-config ~/.oci/config \
    --oci-profile DEFAULT \
    --db-host localhost \
    --db-port 3306 \
    --db-user root \
    --db-password <your-mysql-password> \
    --db-name iam_governance \
    --host 0.0.0.0 \
    --port 8003
```

> OCI connectivity is optional at startup. If OCI is unavailable, the server starts and all database-only tools remain functional.

**Terminal 4 — Streamlit App**
```bash
streamlit run iam_app_mcp_client.py
```

Open `http://localhost:8501` in your browser, enter the three MCP server URLs in the sidebar, and click **Connect & Test**.

---

## Streamlit App — Pages

| Page | Description |
|---|---|
| 🏠 Dashboard | Live metrics, department bar chart, recent audit event feed |
| 👥 Manage Live Users | Search/filter users across all domains; create, edit, deactivate, delete |
| 🔍 Governance & Snapshots | Compare any snapshot to live OCI IAM; take new snapshots; view history |
| 📋 Audit Trail | Search, filter, and export OCI Audit events with time-range selector |
| ⚠️ Recommendations | Risk report with configurable inactivity + failed-login thresholds |

---

## Audit Fetcher — `audit_fetcher.py`

A standalone command-line tool for batch-exporting OCI Audit events to OCI Object Storage. Idempotent — safe to run on a schedule (e.g. daily cron) without re-fetching data that was already collected.

### How it works

1. Reads a JSON **status file** from the bucket to find which date blocks are already fetched.
2. Splits the requested range into batches of up to 7 days each (OCI API limit).
3. Skips blocks marked `"complete"` in the status file.
4. Fetches remaining blocks from the OCI Audit Service, converts all SDK objects to clean JSON.
5. Saves each batch as `audit_YYYYMMDD_YYYYMMDD.json` in the bucket.
6. Updates the status file **immediately after each batch** — crash-safe by design.

### Usage

```bash
python audit_fetcher.py \
    --oci-config     ~/.oci/config \
    --oci-profile    DEFAULT \
    --compartment-id ocid1.compartment.oc1..aaaa<tenancy-or-compartment-ocid> \
    --bucket         iam-audit-archive \
    --namespace      <your-tenancy-namespace> \
    --start-date     2026-01-01 \
    --end-date       2026-04-14
```

Preview what would be fetched without making any API calls:

```bash
python audit_fetcher.py \
    --compartment-id ocid1.compartment.oc1..xxxx \
    --bucket iam-audit-archive \
    --namespace mytenancy \
    --start-date 2026-01-01 \
    --end-date   2026-04-14 \
    --dry-run
```

### All CLI arguments

**OCI authentication**

| Argument | Default | Description |
|---|---|---|
| `--oci-config PATH` | `~/.oci/config` | Path to the OCI config file |
| `--oci-profile PROFILE` | `DEFAULT` | Profile name inside the OCI config file |

**OCI target resources** *(required)*

| Argument | Description |
|---|---|
| `--compartment-id OCID` | Compartment to fetch audit events from. Use tenancy root OCID for full-tenancy coverage |
| `--bucket BUCKET_NAME` | Object Storage bucket where audit JSON files will be written |
| `--namespace NAMESPACE` | Object Storage namespace string (tenancy namespace) |

**Status tracking**

| Argument | Default | Description |
|---|---|---|
| `--status-file FILENAME` | `audit_fetch_status.json` | Name of the JSON status tracking file stored in the bucket |

**Date range** *(start and end required)*

| Argument | Default | Description |
|---|---|---|
| `--start-date YYYY-MM-DD` | — | First date to fetch (inclusive) |
| `--end-date YYYY-MM-DD` | — | Last date to fetch (inclusive) |
| `--batch-days DAYS` | `7` | Days per fetch batch. Capped at 7 (OCI API best practice) |

**Fetch tuning**

| Argument | Default | Description |
|---|---|---|
| `--page-size N` | `1000` | Events per OCI API call (max 1000) |
| `--retry-delay SECONDS` | `5.0` | Base pause before retrying a failed page. Actual wait = `delay × attempt` |
| `--max-retries N` | `5` | Max retries per page before marking the batch as failed |

**Execution control**

| Argument | Default | Description |
|---|---|---|
| `--dry-run` | `False` | Preview what would be fetched — no API calls or writes |
| `--log-level LEVEL` | `INFO` | Verbosity: `DEBUG`, `INFO`, `WARNING`, `ERROR` |

### Output files

Each completed batch creates one file in the bucket:

```
audit_20260101_20260107.json    ← 1–7 Jan
audit_20260108_20260114.json    ← 8–14 Jan
...
```

The status file (`audit_fetch_status.json`) tracks every block:

```json
{
  "schema_version": 1,
  "compartment_id": "ocid1.compartment...",
  "fetched_blocks": {
    "20260101_20260107": {
      "status": "complete",
      "object_name": "audit_20260101_20260107.json",
      "fetched_at": "2026-04-14T08:00:00+00:00",
      "event_count": 1247
    }
  }
}
```

### Exit codes

| Code | Meaning |
|---|---|
| `0` | All blocks fetched (or skipped) successfully |
| `1` | One or more blocks failed — re-run to retry |
| `2` | Configuration error or unhandled exception |

### Use as a library

```python
from audit_fetcher import fetch_audit_range

result = fetch_audit_range(
    oci_config_path  = "~/.oci/config",
    oci_profile      = "DEFAULT",
    compartment_id   = "ocid1.compartment.oc1..xxxx",
    bucket_name      = "iam-audit-archive",
    namespace        = "mytenancy",
    status_file_name = "audit_fetch_status.json",
    start_date       = "2026-01-01",
    end_date         = "2026-04-14",
    batch_size_days  = 7,
)
# result = {"blocks_total": 15, "blocks_skipped": 12, "blocks_fetched": 3,
#           "blocks_failed": 0, "events_fetched": 3842}
```

### Scheduling (daily cron example)

```bash
# Fetch previous day's audit events every morning at 06:00
0 6 * * * /usr/bin/python3 /path/to/audit_fetcher.py \
    --compartment-id ocid1.compartment.oc1..xxxx \
    --bucket iam-audit-archive \
    --namespace mytenancy \
    --start-date $(date -d '1 year ago' +\%Y-\%m-\%d) \
    --end-date   $(date -d 'yesterday'  +\%Y-\%m-\%d) \
    --log-level WARNING \
    >> /var/log/audit_fetcher.log 2>&1
```

---

## Database — `iam_governance.sql`

MySQL schema with three main tables and two helper tables:

| Table | Description |
|---|---|
| `iam_dictionary` | Live IAM user catalog — source of truth for active accounts |
| `iam_audit_trail` | Immutable audit event log |
| `governance_snapshot` | Timestamped IAM copies for governance reviews (includes `domain_name`, `tenancy_name`, `last_failed_logon`, `failed_logons_14d`) |
| `governance_snapshot_registry` | Registry of all snapshots taken |

Key stored procedures:

| Procedure | Description |
|---|---|
| `sp_take_governance_snapshot(label, taken_by, domain_names, tenancy_name, OUT id)` | Copy all active users into a new timestamped snapshot |
| `sp_compare_snapshot_to_live(snapshot_id)` | Flag deviations between a snapshot and current live data |

Migration scripts for existing databases are included at the bottom of the SQL file under the `-- MIGRATION` section.

---

## MCP Servers — Detailed Reference

For full tool-by-tool documentation, OCI config setup, agent integration (Claude, etc.), and security notes, see:

➡️ **[README_MCP.md](README_MCP.md)**

---

## Security notes

- Never commit `~/.oci/config` or API key files to version control.
- Do not pass `--db-password` on the command line in production — use the `DB_PASSWORD` environment variable.
- The `delete_user` and `delete_snapshot` MCP tools require explicit `force=True` / `confirm=True` to prevent accidental destruction.
- Run MCP servers behind a reverse proxy (nginx / Caddy) with TLS when exposing outside localhost.
- The audit fetcher exit code `1` means partial failure — re-run the same command. Already-fetched blocks are never re-fetched.
