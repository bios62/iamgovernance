# OCI IAM Governance — MCP Server Setup Guide

## Files

| File | Description |
|---|---|
| `mcp_iam_domain.py` | MCP Server 1 — OCI IAM Domain Manager (port 8001) |
| `mcp_iam_audit.py` | MCP Server 2 — OCI IAM Audit Trail (port 8002) |
| `mcp_governance_snapshot.py` | MCP Server 3 — Governance Snapshot DB (port 8003) |
| `iam_app_mcp_client.py` | Streamlit management app (MCP client edition) |
| `requirements_mcp.txt` | Python dependencies for MCP servers |
| `requirements_mcp_client.txt` | Python dependencies for the Streamlit app |

---

## 1 — Install dependencies

```bash
pip install -r requirements_mcp.txt
```

---

## 2 — OCI config file

Create or edit `~/.oci/config`. Add the standard OCI fields. `domain_url` is **optional** — MCP Server 1 uses it if present, and both Server 1 and Server 3 auto-discover domains via `list_domains()` if it is absent:

```ini
[DEFAULT]
user        = ocid1.user.oc1..aaaa<your-user-ocid>
fingerprint = aa:bb:cc:dd:ee:ff:...
tenancy     = ocid1.tenancy.oc1..aaaa<your-tenancy-ocid>
region      = eu-frankfurt-1
key_file    = ~/.oci/oci_api_key.pem

# Optional — speeds up startup if provided; otherwise domains are auto-discovered
# domain_url = https://idcs-<your-hash>.identity.oraclecloud.com

# Optional: a second profile for a different environment
[PROD]
user        = ocid1.user.oc1..bbbb...
fingerprint = ...
tenancy     = ocid1.tenancy.oc1..bbbb...
region      = eu-amsterdam-1
key_file    = ~/.oci/oci_api_key_prod.pem
# domain_url = https://idcs-<prod-hash>.identity.oraclecloud.com
```

> **Finding your `domain_url` (optional):**  
> OCI Console → Identity & Security → Domains → *your domain* → Domain URL

---

## 3 — Start the MCP servers

Open three separate terminals:

**Terminal 1 — IAM Domain Manager**
```bash
python mcp_iam_domain.py \
    --oci-config ~/.oci/config \
    --oci-profile DEFAULT \
    --host 0.0.0.0 \
    --port 8001
```

> Add `--compartment-id <tenancy-ocid>` to target a specific root compartment. Defaults to the `tenancy` value in the config profile. All active Identity Domains in that compartment are discovered automatically at startup.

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

**Terminal 4 — Streamlit Management App**
```bash
pip install -r requirements_mcp_client.txt
streamlit run iam_app_mcp_client.py
```

---

## 4 — Verify servers are running

Each server exposes an SSE endpoint. Test with `curl`:

```bash
curl http://localhost:8001/sse    # IAM Domain Manager
curl http://localhost:8002/sse    # Audit Trail
curl http://localhost:8003/sse    # Governance Snapshot
```

---

## 5 — MCP tool reference

### MCP Server 1 — `mcp_iam_domain.py` (port 8001)

| Tool | Description |
|---|---|
| `list_domains` | List all Identity Domains discovered in the tenancy at startup |
| `list_users` | List users with optional SCIM filter (all domains or one) |
| `get_user` | Get user by OCID or username (all domains or one) |
| `create_user` | Create a new user in a named domain and assign groups |
| `deactivate_user` | Disable a user account (`PATCH active=false`) |
| `activate_user` | Re-enable a user account |
| `delete_user` | Permanently delete (requires `force=True`) |
| `update_user` | Update name, email, department |
| `list_groups` | List groups with optional filter (all domains or one) |
| `assign_group` | Add user to a group |
| `remove_group` | Remove user from a group |
| `get_user_groups` | List all groups a user belongs to |

### MCP Server 2 — `mcp_iam_audit.py` (port 8002)

| Tool | Description |
|---|---|
| `get_audit_events` | Retrieve events in a time range |
| `get_events_by_user` | Filter events by actor/principal name |
| `get_events_by_type` | Filter events by event type (substring match) |
| `get_events_by_resource` | Filter by resource OCID or display name |
| `get_iam_events` | Only IAM-related events (identity control plane) |
| `summarise_activity` | Count events grouped by type, user, or hour |
| `get_failed_events` | Events with 4xx/5xx responses |

### MCP Server 3 — `mcp_governance_snapshot.py` (port 8003)

| Tool | Description |
|---|---|
| `take_snapshot` | Pull live OCI IAM → timestamped DB snapshot (captures last successful logon, last failed logon, failed attempt count per user) |
| `list_snapshots` | List all snapshots in the registry |
| `get_snapshot` | Retrieve all user rows from a snapshot |
| `compare_to_live` | Diff a snapshot vs live OCI IAM and write deviation flags |
| `get_deviations` | Return only deviation-flagged rows |
| `get_snapshot_summary` | Stats: group/dept distribution and deviation count |
| `delete_snapshot` | Permanently remove a snapshot (requires `confirm=True`) |
| `flag_deviation` | Manually annotate a deviation on a row |
| `get_risk_report` | Risk report combining inactivity + failed login signals (10+ failures in 14 days escalates to CRITICAL/HIGH; privileged accounts escalated further) |
| `get_login_activity` | Per-user login activity report: last successful logon, last failed logon, failed count over a configurable window; supports filtering by min failures and domain |

---

## 6 — Connect to a Claude agent

Register all three servers as MCP sources in your agent configuration:

```json
[
  {
    "name": "iam-domain",
    "url":  "http://localhost:8001/sse",
    "transport": "sse"
  },
  {
    "name": "iam-audit",
    "url":  "http://localhost:8002/sse",
    "transport": "sse"
  },
  {
    "name": "governance",
    "url":  "http://localhost:8003/sse",
    "transport": "sse"
  }
]
```

---

## 7 — Security notes

- Keep `~/.oci/config` and the API key (`oci_api_key.pem`) readable only by the process owner:
  ```bash
  chmod 600 ~/.oci/config ~/.oci/oci_api_key.pem
  ```
- **Do not** pass `--db-password` on the command line in production. Use the `DB_PASSWORD` environment variable and read it with `os.environ` instead.
- Run the MCP servers behind a reverse proxy (nginx / Caddy) with TLS when deploying outside localhost.
- The `delete_user` and `delete_snapshot` tools require explicit `force=True` / `confirm=True` flags as a safety gate against accidental destructive calls.
