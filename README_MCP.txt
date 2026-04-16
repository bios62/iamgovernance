# ═══════════════════════════════════════════════════════════════════════════
# OCI IAM Governance — MCP Server Setup Guide
# ═══════════════════════════════════════════════════════════════════════════

## Files

    mcp_iam_domain.py           MCP Server 1 — OCI IAM Domain Manager (port 8001)
    mcp_iam_audit.py            MCP Server 2 — OCI IAM Audit Trail     (port 8002)
    mcp_governance_snapshot.py  MCP Server 3 — Governance Snapshot DB  (port 8003)
    requirements_mcp.txt        Python dependencies


## 1 — Install dependencies

    pip install -r requirements_mcp.txt


## 2 — OCI config file

Create or edit ~/.oci/config.  Add the standard OCI fields PLUS the custom
'domain_url' key required by MCP servers 1 and 3:

    [DEFAULT]
    user        = ocid1.user.oc1..aaaa<your-user-ocid>
    fingerprint = aa:bb:cc:dd:ee:ff:...
    tenancy     = ocid1.tenancy.oc1..aaaa<your-tenancy-ocid>
    region      = eu-frankfurt-1
    key_file    = ~/.oci/oci_api_key.pem

    # Required by MCP servers 1 and 3 — Identity Domains endpoint
    domain_url  = https://idcs-<your-hash>.identity.oraclecloud.com

    # Optional: a second profile for a different environment
    [PROD]
    user        = ocid1.user.oc1..bbbb...
    fingerprint = ...
    tenancy     = ocid1.tenancy.oc1..bbbb...
    region      = eu-amsterdam-1
    key_file    = ~/.oci/oci_api_key_prod.pem
    domain_url  = https://idcs-<prod-hash>.identity.oraclecloud.com

Finding your domain_url:
    OCI Console → Identity & Security → Domains → <your domain> → Domain URL


## 3 — Start the MCP servers

# Terminal 1 — IAM Domain Manager
python mcp_iam_domain.py \
    --oci-config ~/.oci/config \
    --oci-profile DEFAULT \
    --host 0.0.0.0 \
    --port 8001

# Terminal 2 — IAM Audit Trail
python mcp_iam_audit.py \
    --oci-config ~/.oci/config \
    --oci-profile DEFAULT \
    --compartment-id ocid1.compartment.oc1..aaaa<your-compartment-ocid> \
    --host 0.0.0.0 \
    --port 8002

# Terminal 3 — Governance Snapshot Manager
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


## 4 — Verify servers are running

Each server exposes an SSE endpoint.  Test with curl:

    curl http://localhost:8001/sse          # IAM Domain Manager
    curl http://localhost:8002/sse          # Audit Trail
    curl http://localhost:8003/sse          # Governance Snapshot


## 5 — MCP tool reference

┌─────────────────────────────────────────────────────────────────────┐
│ MCP Server 1  —  mcp_iam_domain.py  (port 8001)                     │
├──────────────────────┬──────────────────────────────────────────────┤
│ list_users           │ List users with optional SCIM filter          │
│ get_user             │ Get user by OCID or username                  │
│ create_user          │ Create a new user and assign groups           │
│ deactivate_user      │ Disable a user account (PATCH active=false)   │
│ activate_user        │ Re-enable a user account                      │
│ delete_user          │ Permanently delete (requires force=True)      │
│ update_user          │ Update name, email, department                │
│ list_groups          │ List groups with optional filter              │
│ assign_group         │ Add user to a group                           │
│ remove_group         │ Remove user from a group                      │
│ get_user_groups      │ List all groups a user belongs to             │
└──────────────────────┴──────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────────────┐
│ MCP Server 2  —  mcp_iam_audit.py  (port 8002)                      │
├──────────────────────┬──────────────────────────────────────────────┤
│ get_audit_events     │ Retrieve events in a time range               │
│ get_events_by_user   │ Filter events by actor/principal name         │
│ get_events_by_type   │ Filter events by event type (substring)       │
│ get_events_by_resource│ Filter by resource OCID or display name      │
│ get_iam_events       │ Only IAM-related events (identity plane)      │
│ summarise_activity   │ Count events grouped by type/user/hour        │
│ get_failed_events    │ Events with 4xx/5xx responses                 │
└──────────────────────┴──────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────────────┐
│ MCP Server 3  —  mcp_governance_snapshot.py  (port 8003)            │
├──────────────────────┬──────────────────────────────────────────────┤
│ take_snapshot        │ Pull live OCI IAM → timestamped DB snapshot   │
│ list_snapshots       │ List all snapshots in the registry            │
│ get_snapshot         │ Retrieve all user rows from a snapshot        │
│ compare_to_live      │ Diff a snapshot vs live OCI IAM; write flags  │
│ get_deviations       │ Return only deviation-flagged rows            │
│ get_snapshot_summary │ Stats: group/dept distribution, deviations    │
│ delete_snapshot      │ Permanently remove a snapshot (confirm=True)  │
│ flag_deviation       │ Manually annotate a deviation on a row        │
│ get_risk_report      │ Inactivity-based risk report from live data   │
└──────────────────────┴──────────────────────────────────────────────┘


## 6 — Connect to Claude (agent)

In your agent configuration, register all three servers as MCP sources:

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


## 7 — Security notes

- Keep ~/.oci/config and the API key (oci_api_key.pem) readable only by
  the process owner:  chmod 600 ~/.oci/config ~/.oci/oci_api_key.pem
- Do NOT pass --db-password on the command line in production; use the
  DB_PASSWORD environment variable instead and read it with os.environ.
- Run the MCP servers behind a reverse proxy (nginx/caddy) with TLS when
  deploying outside localhost.
- The delete_user and delete_snapshot tools require explicit force/confirm
  flags as a safety gate against accidental destructive calls.
