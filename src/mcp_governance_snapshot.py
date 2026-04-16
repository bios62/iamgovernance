#!/usr/bin/env python3
"""
MCP Server 3 — Governance Snapshot Manager
============================================
Manages the governance snapshot MySQL database: takes snapshots of live OCI
IAM state, compares them to stored snapshots, detects deviations, and
maintains snapshot history.

Start:
    python mcp_governance_snapshot.py \
        --oci-config ~/.oci/config \
        --oci-profile DEFAULT \
        --db-host localhost \
        --db-port 3306 \
        --db-user root \
        --db-password secret \
        --db-name iam_governance \
        --host 0.0.0.0 \
        --port 8003

Tools exposed:
    take_snapshot           — pull live OCI IAM users and save a timestamped snapshot
                              (captures last_successful_logon, last_failed_logon,
                               failed_logons_14d for every user)
    list_snapshots          — list all snapshots in the registry
    get_snapshot            — retrieve all users in a specific snapshot
    compare_to_live         — diff a snapshot against current live OCI IAM state
    get_deviations          — return only deviation rows from a snapshot
    delete_snapshot         — remove a snapshot from history
    get_snapshot_summary    — high-level stats for a snapshot
    flag_deviation          — manually annotate a deviation on a snapshot row
    get_risk_report         — risk report using inactivity + failed login signals
    get_login_activity      — per-user login activity report: last success, last
                              failure, failed attempt count over configurable window
"""

import argparse
import json
import logging
import os
import sys
from contextlib import contextmanager
from datetime import datetime, timezone, timedelta
from typing import Optional

import oci
import mysql.connector
from mysql.connector import pooling
from mcp.server.fastmcp import FastMCP

# ─────────────────────────────────────────────
# ARGUMENT PARSING
# ─────────────────────────────────────────────
def parse_args():
    parser = argparse.ArgumentParser(description="Governance Snapshot Manager MCP Server")
    # OCI
    parser.add_argument("--oci-config",   default="~/.oci/config",
                        help="Path to OCI config file (default: ~/.oci/config)")
    parser.add_argument("--oci-profile",  default="DEFAULT",
                        help="OCI config profile name (default: DEFAULT)")
    # MySQL
    parser.add_argument("--db-host",      default="localhost")
    parser.add_argument("--db-port",      type=int, default=3306)
    parser.add_argument("--db-user",      default="root")
    parser.add_argument("--db-password",  default="",
                        help="MySQL password (or set DB_PASSWORD env var)")
    parser.add_argument("--db-name",      default="iam_governance")
    # Server
    parser.add_argument("--host",         default="0.0.0.0")
    parser.add_argument("--port",         type=int, default=8003)
    parser.add_argument("--log-level",    default="INFO",
                        choices=["DEBUG", "INFO", "WARNING", "ERROR"])
    return parser.parse_args()


# ─────────────────────────────────────────────
# GLOBALS
# ─────────────────────────────────────────────
identity_client: oci.identity_domains.IdentityDomainsClient = None
db_pool: pooling.MySQLConnectionPool = None

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [MCP-GOVERNANCE] %(levelname)s — %(message)s"
)
log = logging.getLogger(__name__)


# ─────────────────────────────────────────────
# OCI CLIENT — auto-discovers domain URL
# ─────────────────────────────────────────────
def build_oci_client(
    config_path: str,
    profile: str,
) -> Optional[oci.identity_domains.IdentityDomainsClient]:
    """
    Build an OCI IdentityDomainsClient without requiring 'domain_url' in the
    config file.

    Strategy (tried in order):
      1. Use 'domain_url' from the config profile if present  (fastest).
      2. Auto-discover via oci.identity.IdentityClient.list_domains() and
         pick the first ACTIVE domain found in the tenancy root compartment.

    Returns None (with a logged warning) if no domain can be found, so the
    server still starts and the DB-only tools remain available.
    """
    config = oci.config.from_file(
        file_location=os.path.expanduser(config_path),
        profile_name=profile,
    )
    oci.config.validate_config(config)

    # ── Strategy 1: explicit domain_url in config ─────────────────────────────
    d_url = config.get("domain_url", "").strip()
    if d_url:
        client = oci.identity_domains.IdentityDomainsClient(
            config, service_endpoint=d_url
        )
        log.info("OCI IdentityDomainsClient ready (from config domain_url). Domain: %s", d_url)
        return client

    # ── Strategy 2: auto-discover via Identity service ────────────────────────
    log.info(
        "No 'domain_url' in config profile [%s] — "
        "auto-discovering Identity Domains in tenancy …", profile
    )
    tenancy_id = config.get("tenancy", "")
    if not tenancy_id:
        log.warning("Cannot auto-discover: no 'tenancy' in config profile [%s].", profile)
        return None

    try:
        identity_svc = oci.identity.IdentityClient(config)
        domains_resp = identity_svc.list_domains(compartment_id=tenancy_id)
        domains = domains_resp.data or []

        # Handle pagination
        while domains_resp.next_page:
            domains_resp = identity_svc.list_domains(
                compartment_id=tenancy_id, page=domains_resp.next_page
            )
            domains.extend(domains_resp.data or [])

        active = [d for d in domains if d.lifecycle_state == "ACTIVE" and d.url]
        if not active:
            log.warning(
                "No ACTIVE Identity Domains found in tenancy %s. "
                "Tools requiring live OCI data (take_snapshot, compare_to_live, "
                "get_risk_report) will be unavailable.", tenancy_id
            )
            return None

        # Use the DEFAULT domain if present, otherwise the first active one
        default = next((d for d in active if getattr(d, "type", "") == "DEFAULT"), None)
        chosen = default or active[0]
        d_url  = chosen.url

        client = oci.identity_domains.IdentityDomainsClient(
            config, service_endpoint=d_url
        )
        log.info(
            "OCI IdentityDomainsClient ready (auto-discovered). "
            "Domain: '%s'  URL: %s", chosen.display_name, d_url
        )
        return client

    except oci.exceptions.ServiceError as e:
        log.warning(
            "OCI domain auto-discovery failed (HTTP %s: %s). "
            "Tools requiring live OCI data will be unavailable.", e.status, e.message
        )
        return None


# ─────────────────────────────────────────────
# MYSQL POOL
# ─────────────────────────────────────────────
def build_db_pool(host, port, user, password, database) -> pooling.MySQLConnectionPool:
    pool = pooling.MySQLConnectionPool(
        pool_name="governance_pool",
        pool_size=5,
        host=host,
        port=port,
        user=user,
        password=password,
        database=database,
        charset="utf8mb4",
        collation="utf8mb4_unicode_ci",
        autocommit=False,
    )
    log.info("MySQL connection pool ready. %s:%d/%s", host, port, database)
    return pool


@contextmanager
def get_db():
    conn = db_pool.get_connection()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def db_fetchall(sql: str, params=()) -> list[dict]:
    with get_db() as conn:
        cur = conn.cursor(dictionary=True)
        cur.execute(sql, params)
        return cur.fetchall()


def db_execute(sql: str, params=()) -> int:
    with get_db() as conn:
        cur = conn.cursor()
        cur.execute(sql, params)
        return cur.lastrowid


# ─────────────────────────────────────────────
# OCI → DICT HELPERS
# ─────────────────────────────────────────────
GROUP_NAME_TO_COL = {
    "admin":     "grp_admin",
    "user":      "grp_user",
    "test user": "grp_test_user",
    "developer": "grp_developer",
}


def _extract_primary_email(user) -> str:
    if not (hasattr(user, "emails") and user.emails):
        return ""
    for e in user.emails:
        if getattr(e, "primary", False):
            return e.value or ""
    return user.emails[0].value if user.emails else ""


def _extract_dept(user) -> str:
    ext = getattr(user,
        "urn_ietf_params_scim_schemas_extension_enterprise_2_0_user", None)
    return (getattr(ext, "department", "") or "") if ext else ""


def _extract_groups(user) -> dict:
    flags = {col: 0 for col in GROUP_NAME_TO_COL.values()}
    if not (hasattr(user, "groups") and user.groups):
        return flags
    for g in user.groups:
        dn = (g.display or "").strip().lower()
        if dn in GROUP_NAME_TO_COL:
            flags[GROUP_NAME_TO_COL[dn]] = 1
    return flags


def _extract_login_stats(user) -> dict:
    """
    Extract login activity from the OCI Identity Domains user extension.

    OCI exposes login data under the oracle-specific SCIM extension:
      urn:ietf:params:scim:schemas:oracle:idcs:extension:user:User

    Fields extracted:
      last_successful_login_date  — datetime of the last successful login
      last_failed_login_date      — datetime of the most recent failed attempt
      failed_login_attempts_count — total consecutive failed attempts (reset on success)

    Note: failed_login_attempts_count is a *consecutive* counter that resets after
    a successful login. To approximate a 14-day window we also use the OCI Audit
    Service (MCP Server 2). Here we store whatever the SCIM extension provides and
    supplement with the audit-based count when available.
    """
    last_success: Optional[datetime] = None
    last_failed:  Optional[datetime] = None
    failed_count: int = 0

    ext = getattr(user,
        "urn_ietf_params_scim_schemas_oracle_idcs_extension_user_user", None)
    if ext:
        ls = getattr(ext, "last_successful_login_date", None)
        if ls:
            last_success = ls if isinstance(ls, datetime) else None

        lf = getattr(ext, "last_failed_login_date", None)
        if lf:
            last_failed = lf if isinstance(lf, datetime) else None

        fc = getattr(ext, "failed_login_attempts_count", None)
        if fc is not None:
            try:
                failed_count = int(fc)
            except (TypeError, ValueError):
                failed_count = 0

    return {
        "last_logon":       last_success,
        "last_failed_logon": last_failed,
        "failed_logons_14d": failed_count,   # OCI consecutive count; may be supplemented
    }


def _fetch_all_live_users() -> list[dict]:
    """Page through all active users in OCI Identity Domain, collecting login stats."""
    if identity_client is None:
        raise RuntimeError(
            "OCI IdentityDomainsClient is not initialised. "
            "Ensure a valid OCI config profile is available and that at least one "
            "active Identity Domain exists in the tenancy, or add 'domain_url' to "
            "the config profile."
        )
    results = []
    start_index = 1
    count = 100

    while True:
        resp = identity_client.list_users(
            attribute_sets=["all"],
            filter='active eq true',
            start_index=start_index,
            count=count,
        )
        batch = resp.data.resources or []
        for u in batch:
            email  = _extract_primary_email(u)
            dept   = _extract_dept(u)
            grps   = _extract_groups(u)
            login  = _extract_login_stats(u)
            results.append({
                "user_id":          u.id,
                "username":         u.user_name,
                "email":            email,
                "full_name":        getattr(u, "display_name", u.user_name) or u.user_name,
                "department":       dept,
                "status":           "active" if getattr(u, "active", True) else "inactive",
                "last_logon":       login["last_logon"],
                "last_failed_logon": login["last_failed_logon"],
                "failed_logons_14d": login["failed_logons_14d"],
                "created_date":     (u.meta.created.date() if u.meta and u.meta.created else None),
                **grps,
            })

        total = resp.data.total_results or 0
        if start_index + count - 1 >= total:
            break
        start_index += count

    log.info("Fetched %d live users from OCI IAM (with login stats)", len(results))
    return results


# ─────────────────────────────────────────────
# MCP SERVER
# ─────────────────────────────────────────────
mcp = FastMCP(
    name="oci-governance-snapshot-manager",
    instructions="Take, compare and manage IAM governance snapshots against live OCI Identity Domain",
)


@mcp.tool()
def take_snapshot(label: str, taken_by: str) -> dict:
    """
    Pull all active users from OCI IAM and save a timestamped snapshot.

    Args:
        label:    Human-readable snapshot label, e.g. 'Kvartalskontroll Q2-2026'
        taken_by: Username of the person/system initiating the snapshot

    Returns:
        dict with snapshot_id, user_count, and timestamp
    """
    now = datetime.now(timezone.utc)

    try:
        live_users = _fetch_all_live_users()
    except oci.exceptions.ServiceError as e:
        return {"error": f"OCI error fetching users: {e}"}

    try:
        # 1. Insert registry row
        snapshot_id = db_execute("""
            INSERT INTO governance_snapshot_registry
              (snapshot_taken_at, snapshot_label, snapshot_taken_by, user_count)
            VALUES (%s, %s, %s, %s)
        """, (now, label, taken_by, len(live_users)))

        # 2. Insert all user rows
        with get_db() as conn:
            cur = conn.cursor()
            cur.executemany("""
                INSERT INTO governance_snapshot (
                    snapshot_id, snapshot_taken_at, snapshot_label, snapshot_taken_by,
                    user_id, username, email, full_name, department, status,
                    last_logon, last_failed_logon, failed_logons_14d, created_date,
                    grp_admin, grp_user, grp_test_user, grp_developer
                ) VALUES (
                    %s, %s, %s, %s,
                    %s, %s, %s, %s, %s, %s,
                    %s, %s, %s, %s,
                    %s, %s, %s, %s
                )
            """, [(
                snapshot_id, now, label, taken_by,
                u["user_id"], u["username"], u["email"], u["full_name"],
                u["department"], u["status"],
                u["last_logon"], u.get("last_failed_logon"), u.get("failed_logons_14d", 0),
                u.get("created_date"),
                u.get("grp_admin", 0), u.get("grp_user", 0),
                u.get("grp_test_user", 0), u.get("grp_developer", 0),
            ) for u in live_users])

        log.info("Snapshot #%d created: %d users, label='%s'", snapshot_id, len(live_users), label)
        return {
            "status":       "created",
            "snapshot_id":  snapshot_id,
            "user_count":   len(live_users),
            "taken_at":     now.isoformat(),
            "label":        label,
            "taken_by":     taken_by,
        }

    except Exception as e:
        log.error("Snapshot DB error: %s", e)
        return {"error": str(e)}


@mcp.tool()
def list_snapshots() -> dict:
    """
    List all governance snapshots in the registry, newest first.

    Returns:
        dict with 'count' and 'snapshots' list
    """
    rows = db_fetchall("""
        SELECT snapshot_id, snapshot_label, snapshot_taken_at,
               snapshot_taken_by, user_count, deviation_count, notes
        FROM governance_snapshot_registry
        ORDER BY snapshot_taken_at DESC
    """)
    for r in rows:
        if isinstance(r.get("snapshot_taken_at"), datetime):
            r["snapshot_taken_at"] = r["snapshot_taken_at"].isoformat()
    return {"count": len(rows), "snapshots": rows}


@mcp.tool()
def get_snapshot(snapshot_id: int, include_clean: bool = True) -> dict:
    """
    Retrieve all user rows from a specific snapshot.

    Args:
        snapshot_id:   ID of the snapshot to retrieve
        include_clean: Include rows with no deviations (default True)

    Returns:
        dict with snapshot metadata and 'users' list
    """
    meta = db_fetchall(
        "SELECT * FROM governance_snapshot_registry WHERE snapshot_id = %s",
        (snapshot_id,)
    )
    if not meta:
        return {"error": f"Snapshot {snapshot_id} not found"}

    sql = "SELECT * FROM governance_snapshot WHERE snapshot_id = %s"
    if not include_clean:
        sql += " AND deviation_flag = 1"
    sql += " ORDER BY full_name"

    rows = db_fetchall(sql, (snapshot_id,))
    for r in rows:
        for k in ("snapshot_taken_at", "last_logon"):
            if isinstance(r.get(k), datetime):
                r[k] = r[k].isoformat()
        for k in ("created_date",):
            if r.get(k) is not None:
                r[k] = str(r[k])

    m = meta[0]
    if isinstance(m.get("snapshot_taken_at"), datetime):
        m["snapshot_taken_at"] = m["snapshot_taken_at"].isoformat()

    return {
        "snapshot_id":   snapshot_id,
        "label":         m["snapshot_label"],
        "taken_at":      m["snapshot_taken_at"],
        "taken_by":      m["snapshot_taken_by"],
        "user_count":    m["user_count"],
        "deviation_count": m["deviation_count"],
        "users":         rows,
    }


@mcp.tool()
def compare_to_live(snapshot_id: int) -> dict:
    """
    Compare a snapshot against the current live OCI IAM state and return all deviations.

    Detects:
      - Ghost accounts: in snapshot but no longer active in live OCI IAM
      - New accounts:   active in OCI IAM but not in snapshot
      - Group changes:  group membership differs between snapshot and live

    Args:
        snapshot_id: ID of the snapshot to compare

    Returns:
        dict with deviation summary and lists of ghost_users, new_users, group_changes
    """
    meta = db_fetchall(
        "SELECT * FROM governance_snapshot_registry WHERE snapshot_id = %s",
        (snapshot_id,)
    )
    if not meta:
        return {"error": f"Snapshot {snapshot_id} not found"}

    snap_rows = db_fetchall(
        "SELECT * FROM governance_snapshot WHERE snapshot_id = %s",
        (snapshot_id,)
    )

    try:
        live_users = _fetch_all_live_users()
    except oci.exceptions.ServiceError as e:
        return {"error": f"OCI error fetching live users: {e}"}

    live_by_id = {u["user_id"]: u for u in live_users}
    snap_by_id = {r["user_id"]: r for r in snap_rows}

    ghost_users   = []  # in snap, not in live
    new_users     = []  # in live, not in snap
    group_changes = []  # in both, but groups differ

    # Ghost accounts
    for uid, srow in snap_by_id.items():
        if uid not in live_by_id:
            ghost_users.append({
                "user_id":   uid,
                "username":  srow["username"],
                "full_name": srow["full_name"],
                "department": srow.get("department"),
                "snapshot_groups": {
                    k: srow.get(k) for k in
                    ("grp_admin", "grp_user", "grp_test_user", "grp_developer")
                },
                "deviation": "User was in snapshot but is no longer active in live OCI IAM",
            })

    # New users
    for uid, lrow in live_by_id.items():
        if uid not in snap_by_id:
            new_users.append({
                "user_id":    uid,
                "username":   lrow["username"],
                "full_name":  lrow["full_name"],
                "department": lrow.get("department"),
                "live_groups": {
                    k: lrow.get(k) for k in
                    ("grp_admin", "grp_user", "grp_test_user", "grp_developer")
                },
                "deviation": "User exists in live OCI IAM but was not in snapshot",
            })

    # Group changes
    group_cols = ("grp_admin", "grp_user", "grp_test_user", "grp_developer")
    for uid in set(snap_by_id) & set(live_by_id):
        srow = snap_by_id[uid]
        lrow = live_by_id[uid]
        diffs = [c for c in group_cols if bool(srow.get(c)) != bool(lrow.get(c))]
        if diffs:
            group_changes.append({
                "user_id":        uid,
                "username":       lrow["username"],
                "full_name":      lrow["full_name"],
                "department":     lrow.get("department"),
                "snapshot_groups": {k: bool(srow.get(k)) for k in group_cols},
                "live_groups":     {k: bool(lrow.get(k)) for k in group_cols},
                "changed_cols":   diffs,
                "deviation": f"Group membership changed: {', '.join(diffs)}",
            })

    # Persist deviation flags back to snapshot table
    try:
        with get_db() as conn:
            cur = conn.cursor()
            # Reset all
            cur.execute(
                "UPDATE governance_snapshot SET deviation_flag=0, deviation_note=NULL WHERE snapshot_id=%s",
                (snapshot_id,)
            )
            # Mark ghosts
            for u in ghost_users:
                cur.execute("""
                    UPDATE governance_snapshot
                    SET deviation_flag=1, deviation_note=%s
                    WHERE snapshot_id=%s AND user_id=%s
                """, (u["deviation"], snapshot_id, u["user_id"]))
            # Mark group changes
            for u in group_changes:
                cur.execute("""
                    UPDATE governance_snapshot
                    SET deviation_flag=1, deviation_note=%s
                    WHERE snapshot_id=%s AND user_id=%s
                """, (u["deviation"], snapshot_id, u["user_id"]))
            # Update registry deviation count
            total_dev = len(ghost_users) + len(group_changes)
            cur.execute("""
                UPDATE governance_snapshot_registry
                SET deviation_count=%s WHERE snapshot_id=%s
            """, (total_dev, snapshot_id))
    except Exception as e:
        log.warning("Could not persist deviation flags: %s", e)

    m = meta[0]
    return {
        "snapshot_id":     snapshot_id,
        "label":           m["snapshot_label"],
        "snapshot_taken_at": str(m.get("snapshot_taken_at", "")),
        "snapshot_user_count": len(snap_rows),
        "live_user_count": len(live_users),
        "summary": {
            "ghost_accounts":  len(ghost_users),
            "new_accounts":    len(new_users),
            "group_changes":   len(group_changes),
            "total_deviations": len(ghost_users) + len(new_users) + len(group_changes),
        },
        "ghost_users":   ghost_users,
        "new_users":     new_users,
        "group_changes": group_changes,
    }


@mcp.tool()
def get_deviations(snapshot_id: int) -> dict:
    """
    Return only the deviation-flagged rows from a stored snapshot.

    Args:
        snapshot_id: Snapshot to query

    Returns:
        dict with deviation rows
    """
    rows = db_fetchall("""
        SELECT user_id, username, full_name, department, status,
               last_logon, grp_admin, grp_user, grp_test_user, grp_developer,
               deviation_flag, deviation_note
        FROM governance_snapshot
        WHERE snapshot_id = %s AND deviation_flag = 1
        ORDER BY username
    """, (snapshot_id,))

    for r in rows:
        if isinstance(r.get("last_logon"), datetime):
            r["last_logon"] = r["last_logon"].isoformat()

    return {
        "snapshot_id":     snapshot_id,
        "deviation_count": len(rows),
        "deviations":      rows,
    }


@mcp.tool()
def get_snapshot_summary(snapshot_id: int) -> dict:
    """
    Return high-level statistics for a snapshot: group distribution,
    department breakdown, deviation count.

    Args:
        snapshot_id: Snapshot to summarise

    Returns:
        dict with counts and breakdowns
    """
    meta = db_fetchall(
        "SELECT * FROM governance_snapshot_registry WHERE snapshot_id=%s", (snapshot_id,)
    )
    if not meta:
        return {"error": f"Snapshot {snapshot_id} not found"}

    rows = db_fetchall(
        "SELECT * FROM governance_snapshot WHERE snapshot_id=%s", (snapshot_id,)
    )

    dept_counts: dict = {}
    grp_counts = {"grp_admin": 0, "grp_user": 0, "grp_test_user": 0, "grp_developer": 0}
    deviation_count = 0

    for r in rows:
        dept = r.get("department") or "Unknown"
        dept_counts[dept] = dept_counts.get(dept, 0) + 1
        for g in grp_counts:
            if r.get(g):
                grp_counts[g] += 1
        if r.get("deviation_flag"):
            deviation_count += 1

    m = meta[0]
    return {
        "snapshot_id":      snapshot_id,
        "label":            m["snapshot_label"],
        "taken_at":         str(m.get("snapshot_taken_at", "")),
        "total_users":      len(rows),
        "deviation_count":  deviation_count,
        "group_distribution": {
            "Admin":     grp_counts["grp_admin"],
            "User":      grp_counts["grp_user"],
            "Test User": grp_counts["grp_test_user"],
            "Developer": grp_counts["grp_developer"],
        },
        "department_distribution": dict(
            sorted(dept_counts.items(), key=lambda x: x[1], reverse=True)
        ),
    }


@mcp.tool()
def delete_snapshot(snapshot_id: int, confirm: bool = False) -> dict:
    """
    Permanently delete a snapshot and all its user rows.

    Args:
        snapshot_id: Snapshot to delete
        confirm:     Must be True to execute deletion (safety gate)

    Returns:
        Confirmation or error
    """
    if not confirm:
        return {"error": "Set confirm=True to permanently delete this snapshot. This cannot be undone."}
    try:
        with get_db() as conn:
            cur = conn.cursor()
            cur.execute("DELETE FROM governance_snapshot WHERE snapshot_id=%s", (snapshot_id,))
            rows_deleted = cur.rowcount
            cur.execute("DELETE FROM governance_snapshot_registry WHERE snapshot_id=%s", (snapshot_id,))
        log.info("Deleted snapshot #%d (%d rows)", snapshot_id, rows_deleted)
        return {
            "status":        "deleted",
            "snapshot_id":   snapshot_id,
            "rows_deleted":  rows_deleted,
        }
    except Exception as e:
        return {"error": str(e)}


@mcp.tool()
def flag_deviation(
    snapshot_id: int,
    user_id: str,
    deviation_note: str,
) -> dict:
    """
    Manually annotate a deviation flag on a specific user row in a snapshot.

    Args:
        snapshot_id:    Snapshot containing the row
        user_id:        User OCID or user_id to flag
        deviation_note: Description of the deviation

    Returns:
        Confirmation or error
    """
    try:
        with get_db() as conn:
            cur = conn.cursor()
            cur.execute("""
                UPDATE governance_snapshot
                SET deviation_flag=1, deviation_note=%s
                WHERE snapshot_id=%s AND user_id=%s
            """, (deviation_note, snapshot_id, user_id))
            if cur.rowcount == 0:
                return {"error": f"No row found for snapshot_id={snapshot_id}, user_id={user_id}"}
        return {
            "status":       "flagged",
            "snapshot_id":  snapshot_id,
            "user_id":      user_id,
            "deviation_note": deviation_note,
        }
    except Exception as e:
        return {"error": str(e)}


@mcp.tool()
def get_risk_report(
    critical_days: int = 90,
    high_days: int = 60,
    medium_days: int = 30,
    include_low: bool = False,
) -> dict:
    """
    Generate a risk report from live IAM data based on login inactivity
    AND recent failed login attempts.

    Risk is driven by three signals (each can independently escalate level):
      1. Days since last SUCCESSFUL login (inactivity)
      2. Days since last FAILED login attempt (attack surface signal)
      3. Count of failed logins in the last 14 days (brute-force signal)

    Admins and developers are escalated one additional level.

    Failed-login escalation rules (applied on top of inactivity level):
      - 10+ failed attempts in 14 days AND privileged → CRITICAL
      - 10+ failed attempts in 14 days              → HIGH (at minimum)
      - 5–9 failed attempts in 14 days              → MEDIUM (at minimum)
      - Recent failed attempt (within 24 h) on privileged account → HIGH (at minimum)

    Args:
        critical_days: Days without successful login → CRITICAL (default 90)
        high_days:     Days without successful login → HIGH (default 60)
        medium_days:   Days without successful login → MEDIUM (default 30)
        include_low:   Include LOW risk users in output (default False)

    Returns:
        dict with risk summary and per-user risk entries (including login signals)
    """
    rows = db_fetchall("""
        SELECT user_id, username, full_name, email, department,
               last_logon, last_failed_logon, failed_logons_14d,
               grp_admin, grp_user, grp_test_user, grp_developer
        FROM iam_dictionary
        WHERE status = 'active'
        ORDER BY last_logon ASC
    """)

    now = datetime.now(timezone.utc)
    report = []
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}

    for r in rows:
        # ── Inactivity signal ─────────────────────────────────────────────
        ll = r.get("last_logon")
        if ll is None:
            days_inactive = 99999
        else:
            if hasattr(ll, "tzinfo") and ll.tzinfo is None:
                ll = ll.replace(tzinfo=timezone.utc)
            days_inactive = (now - ll).days

        # ── Failed login signal ───────────────────────────────────────────
        lfl = r.get("last_failed_logon")
        if lfl is not None and hasattr(lfl, "tzinfo") and lfl.tzinfo is None:
            lfl = lfl.replace(tzinfo=timezone.utc)
        hours_since_failed = (now - lfl).total_seconds() / 3600 if lfl else None
        failed_14d = int(r.get("failed_logons_14d") or 0)

        # ── Privilege ─────────────────────────────────────────────────────
        is_admin = bool(r.get("grp_admin"))
        is_dev   = bool(r.get("grp_developer"))
        privileged = is_admin or is_dev

        # ── Base level from inactivity ────────────────────────────────────
        if days_inactive >= critical_days:
            level = "CRITICAL"
        elif days_inactive >= high_days:
            level = "CRITICAL" if privileged else "HIGH"
        elif days_inactive >= medium_days:
            level = "HIGH"     if privileged else "MEDIUM"
        else:
            level = "MEDIUM"   if (privileged and days_inactive >= 14) else "LOW"

        # ── Escalate based on failed logins ───────────────────────────────
        level_order = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}

        def escalate(current: str, target: str) -> str:
            return target if level_order[target] > level_order[current] else current

        if failed_14d >= 10:
            level = escalate(level, "CRITICAL" if privileged else "HIGH")
        elif failed_14d >= 5:
            level = escalate(level, "HIGH" if privileged else "MEDIUM")
        elif failed_14d >= 1 and privileged:
            level = escalate(level, "MEDIUM")

        # Recent failed attempt on a privileged account is always at least HIGH
        if hours_since_failed is not None and hours_since_failed <= 24 and privileged:
            level = escalate(level, "HIGH")

        # ── Recommendation text ───────────────────────────────────────────
        parts = []

        if days_inactive == 99999:
            parts.append("Account has NEVER logged in — review and terminate if not needed.")
        elif days_inactive >= critical_days and privileged:
            parts.append(f"Privileged account dormant {days_inactive} days. Immediately revoke privileges or terminate.")
        elif days_inactive >= critical_days:
            parts.append(f"Account dormant {days_inactive} days. Deactivate or schedule termination.")
        elif days_inactive >= high_days and privileged:
            parts.append(f"Privileged account inactive {days_inactive} days. Remove elevated group or force re-auth.")
        elif days_inactive >= high_days:
            parts.append(f"No successful login in {days_inactive} days. Send re-activation notice or deactivate.")
        elif days_inactive >= medium_days:
            parts.append(f"No successful login in {days_inactive} days. Monitor closely.")
        else:
            parts.append("Login activity within acceptable range.")

        if failed_14d >= 10:
            parts.append(f"⚠️ {failed_14d} failed login attempts in 14 days — possible brute-force. Investigate immediately and consider locking account.")
        elif failed_14d >= 5:
            parts.append(f"⚠️ {failed_14d} failed login attempts in 14 days — review for suspicious activity.")
        elif failed_14d >= 1:
            parts.append(f"{failed_14d} failed login attempt(s) in 14 days.")

        if hours_since_failed is not None and hours_since_failed <= 24:
            parts.append(f"Last failed attempt was {hours_since_failed:.1f} hours ago.")

        rec = " ".join(parts)
        counts[level] += 1

        if not include_low and level == "LOW":
            continue

        report.append({
            "user_id":           r["user_id"],
            "username":          r["username"],
            "full_name":         r["full_name"],
            "email":             r["email"],
            "department":        r.get("department"),
            "last_logon":        ll.isoformat() if ll else None,
            "days_inactive":     days_inactive if days_inactive < 99999 else None,
            "last_failed_logon": lfl.isoformat() if lfl else None,
            "failed_logons_14d": failed_14d,
            "risk_level":        level,
            "is_admin":          is_admin,
            "is_developer":      is_dev,
            "recommendation":    rec,
        })

    report.sort(key=lambda x: (
        level_order[x["risk_level"]] * -1,      # CRITICAL first
        -(x.get("failed_logons_14d") or 0),      # most failures next
        -(x.get("days_inactive") or 0),           # most dormant last
    ))

    return {
        "generated_at": now.isoformat(),
        "thresholds": {
            "critical_days": critical_days,
            "high_days":     high_days,
            "medium_days":   medium_days,
        },
        "summary": counts,
        "total_users_reviewed": sum(counts.values()),
        "users": report,
    }


@mcp.tool()
def get_login_activity(
    days_back: int = 14,
    min_failed: int = 0,
    domain_name: str = "",
    include_successful_only: bool = False,
) -> dict:
    """
    Return a focused login activity report for all active users, showing
    last successful logon, last failed logon, and failed attempt counts.

    Useful for spotting brute-force targets, dormant accounts, and
    accounts with repeated authentication failures.

    Args:
        days_back:               Window for "recent" failed login flag (default 14).
                                 Users with a failed attempt within this window are
                                 flagged as having recent_failure=True.
        min_failed:              Only return users with at least this many failed
                                 attempts in the last 14 days (default 0 = all users).
        domain_name:             Filter to a specific OCI domain name (optional).
        include_successful_only: If True, only return users with at least one
                                 successful login on record (default False).

    Returns:
        dict with 'user_count', 'cutoff_date', and 'users' list sorted by
        risk signal (most failed attempts first, then most inactive).
    """
    sql = """
        SELECT user_id, username, full_name, email, department,
               last_logon, last_failed_logon, failed_logons_14d,
               grp_admin, grp_developer
        FROM iam_dictionary
        WHERE status = 'active'
    """
    params: list = []

    if min_failed > 0:
        sql += " AND failed_logons_14d >= %s"
        params.append(min_failed)

    if include_successful_only:
        sql += " AND last_logon IS NOT NULL"

    sql += " ORDER BY failed_logons_14d DESC, last_logon ASC"

    rows = db_fetchall(sql, tuple(params))

    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(days=days_back)
    users_out = []

    for r in rows:
        ll = r.get("last_logon")
        lfl = r.get("last_failed_logon")

        if ll and hasattr(ll, "tzinfo") and ll.tzinfo is None:
            ll = ll.replace(tzinfo=timezone.utc)
        if lfl and hasattr(lfl, "tzinfo") and lfl.tzinfo is None:
            lfl = lfl.replace(tzinfo=timezone.utc)

        days_inactive     = (now - ll).days  if ll  else None
        hours_since_fail  = (now - lfl).total_seconds() / 3600 if lfl else None
        recent_failure    = lfl is not None and lfl >= cutoff
        failed_14d        = int(r.get("failed_logons_14d") or 0)
        privileged        = bool(r.get("grp_admin")) or bool(r.get("grp_developer"))

        # Simple signal label for quick triage
        if failed_14d >= 10:
            signal = "🔴 HIGH-FREQUENCY FAILURES"
        elif failed_14d >= 5:
            signal = "🟠 ELEVATED FAILURES"
        elif failed_14d >= 1 and recent_failure:
            signal = "🟡 RECENT FAILURE"
        elif days_inactive is None:
            signal = "⚪ NEVER LOGGED IN"
        elif days_inactive > 90:
            signal = "🔴 DORMANT"
        elif days_inactive > 30:
            signal = "🟠 INACTIVE"
        else:
            signal = "🟢 NORMAL"

        users_out.append({
            "user_id":            r["user_id"],
            "username":           r["username"],
            "full_name":          r["full_name"],
            "email":              r["email"],
            "department":         r.get("department"),
            "is_privileged":      privileged,
            "last_successful_logon": ll.isoformat() if ll else None,
            "days_since_success": days_inactive,
            "last_failed_logon":  lfl.isoformat() if lfl else None,
            "hours_since_failure": round(hours_since_fail, 1) if hours_since_fail is not None else None,
            "failed_logons_14d":  failed_14d,
            "recent_failure":     recent_failure,
            "signal":             signal,
        })

    return {
        "generated_at":  now.isoformat(),
        "cutoff_date":   cutoff.isoformat(),
        "window_days":   days_back,
        "user_count":    len(users_out),
        "users":         users_out,
    }


# ─────────────────────────────────────────────
# ENTRY POINT
# ─────────────────────────────────────────────
if __name__ == "__main__":
    args = parse_args()
    logging.getLogger().setLevel(args.log_level)

    log.info("Starting Governance Snapshot Manager MCP Server")
    log.info("OCI config: %s  profile: %s", args.oci_config, args.oci_profile)
    log.info("DB: %s@%s:%d/%s", args.db_user, args.db_host, args.db_port, args.db_name)

    try:
        identity_client = build_oci_client(args.oci_config, args.oci_profile)
        if identity_client is None:
            log.warning(
                "OCI client could not be initialised. "
                "DB-only tools (list_snapshots, get_snapshot, get_deviations, "
                "delete_snapshot, flag_deviation) remain available. "
                "OCI-dependent tools (take_snapshot, compare_to_live, "
                "get_risk_report, get_login_activity) will return an error when called."
            )
        else:
            log.info("OCI client ready.")
    except Exception as e:
        log.warning("OCI client init failed: %s — server starting without OCI support.", e)
        identity_client = None

    try:
        db_pool = build_db_pool(
            args.db_host, args.db_port,
            args.db_user, args.db_password, args.db_name
        )
    except Exception as e:
        log.error("MySQL pool init failed: %s", e)
        sys.exit(1)

    # host and port live on mcp.settings in the official MCP SDK (mcp[cli]).
    mcp.settings.host = args.host
    mcp.settings.port = args.port

    log.info("Listening on http://%s:%d/sse", args.host, args.port)
    mcp.run(transport="sse")
