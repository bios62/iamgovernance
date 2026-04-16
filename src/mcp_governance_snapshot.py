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
    list_snapshots          — list all snapshots in the registry
    get_snapshot            — retrieve all users in a specific snapshot
    compare_to_live         — diff a snapshot against current live OCI IAM state
    get_deviations          — return only deviation rows from a snapshot
    delete_snapshot         — remove a snapshot from history
    get_snapshot_summary    — high-level stats for a snapshot
    flag_deviation          — manually annotate a deviation on a snapshot row
    get_risk_report         — return users with stale logins across live IAM data
"""

import argparse
import json
import logging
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
# OCI CLIENT
# ─────────────────────────────────────────────
def build_oci_client(config_path: str, profile: str) -> oci.identity_domains.IdentityDomainsClient:
    config = oci.config.from_file(file_location=config_path, profile_name=profile)
    oci.config.validate_config(config)
    d_url = config.get("domain_url", "")
    if not d_url:
        raise ValueError(
            f"Profile [{profile}] in {config_path} must contain 'domain_url', e.g.:\n"
            "  domain_url = https://idcs-<hash>.identity.oraclecloud.com"
        )
    client = oci.identity_domains.IdentityDomainsClient(config, service_endpoint=d_url)
    log.info("OCI IdentityDomainsClient ready. Domain: %s", d_url)
    return client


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


def _last_logon(user) -> Optional[datetime]:
    """
    OCI Identity Domains does not expose lastLogonTime in the standard SCIM
    response; it's available in the OCI-specific extension. We return None
    if unavailable so the snapshot row stores NULL.
    """
    ext = getattr(user,
        "urn_ietf_params_scim_schemas_oracle_idcs_extension_user_user", None)
    if ext:
        ll = getattr(ext, "last_successful_login_date", None)
        if ll:
            return ll
    return None


def _fetch_all_live_users() -> list[dict]:
    """Page through all active users in OCI Identity Domain."""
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
            email = _extract_primary_email(u)
            dept  = _extract_dept(u)
            grps  = _extract_groups(u)
            ll    = _last_logon(u)
            results.append({
                "user_id":      u.id,
                "username":     u.user_name,
                "email":        email,
                "full_name":    getattr(u, "display_name", u.user_name) or u.user_name,
                "department":   dept,
                "status":       "active" if getattr(u, "active", True) else "inactive",
                "last_logon":   ll,
                "created_date": (u.meta.created.date() if u.meta and u.meta.created else None),
                **grps,
            })

        total = resp.data.total_results or 0
        if start_index + count - 1 >= total:
            break
        start_index += count

    log.info("Fetched %d live users from OCI IAM", len(results))
    return results


# ─────────────────────────────────────────────
# MCP SERVER
# ─────────────────────────────────────────────
mcp = FastMCP(
    name="oci-governance-snapshot-manager",
    description="Take, compare and manage IAM governance snapshots against live OCI Identity Domain",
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
                    last_logon, created_date,
                    grp_admin, grp_user, grp_test_user, grp_developer
                ) VALUES (
                    %s, %s, %s, %s,
                    %s, %s, %s, %s, %s, %s,
                    %s, %s,
                    %s, %s, %s, %s
                )
            """, [(
                snapshot_id, now, label, taken_by,
                u["user_id"], u["username"], u["email"], u["full_name"],
                u["department"], u["status"],
                u["last_logon"], u.get("created_date"),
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
    Generate a risk report from live IAM data based on login inactivity.
    Admins and developers are escalated one risk level.

    Args:
        critical_days: Days without login → CRITICAL (default 90)
        high_days:     Days without login → HIGH (default 60)
        medium_days:   Days without login → MEDIUM (default 30)
        include_low:   Include LOW risk users in the output (default False)

    Returns:
        dict with risk summary and per-user risk entries
    """
    rows = db_fetchall("""
        SELECT user_id, username, full_name, email, department,
               last_logon, grp_admin, grp_user, grp_test_user, grp_developer
        FROM iam_dictionary
        WHERE status = 'active'
        ORDER BY last_logon ASC
    """)

    now = datetime.now(timezone.utc)
    report = []
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}

    for r in rows:
        ll = r.get("last_logon")
        if ll is None:
            days = 99999
        else:
            if ll.tzinfo is None:
                ll = ll.replace(tzinfo=timezone.utc)
            days = (now - ll).days

        is_admin = bool(r.get("grp_admin"))
        is_dev   = bool(r.get("grp_developer"))
        privileged = is_admin or is_dev

        # Base classification
        if days >= critical_days:
            level = "CRITICAL"
        elif days >= high_days:
            level = "CRITICAL" if privileged else "HIGH"
        elif days >= medium_days:
            level = "HIGH" if privileged else "MEDIUM"
        else:
            level = "MEDIUM" if (privileged and days >= 14) else "LOW"

        # Recommendation text
        if days == 99999:
            rec = "Account has NEVER logged in — review and terminate if not needed."
        elif days >= critical_days and privileged:
            rec = f"Privileged account dormant {days} days. Immediately revoke privileges or terminate."
        elif days >= critical_days:
            rec = f"Account dormant {days} days. Deactivate or schedule termination."
        elif days >= high_days and privileged:
            rec = f"Privileged account inactive {days} days. Remove elevated group or force re-auth."
        elif days >= high_days:
            rec = f"No login in {days} days. Send re-activation notice or deactivate."
        elif days >= medium_days:
            rec = f"No login in {days} days. Monitor closely."
        else:
            rec = "Activity within acceptable range."

        counts[level] += 1

        if not include_low and level == "LOW":
            continue

        report.append({
            "user_id":       r["user_id"],
            "username":      r["username"],
            "full_name":     r["full_name"],
            "email":         r["email"],
            "department":    r.get("department"),
            "last_logon":    ll.isoformat() if ll else None,
            "days_inactive": days if days < 99999 else None,
            "risk_level":    level,
            "is_admin":      is_admin,
            "is_developer":  is_dev,
            "recommendation": rec,
        })

    # Sort: CRITICAL first, then by days_inactive descending
    level_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    report.sort(key=lambda x: (level_order[x["risk_level"]], -(x["days_inactive"] or 0)))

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


# ─────────────────────────────────────────────
# ENTRY POINT
# ─────────────────────────────────────────────
if __name__ == "__main__":
    args = parse_args()
    logging.getLogger().setLevel(args.log_level)

    log.info("Starting Governance Snapshot Manager MCP Server")
    log.info("OCI config: %s  profile: %s", args.oci_config, args.oci_profile)
    log.info("DB: %s@%s:%d/%s", args.db_user, args.db_host, args.db_port, args.db_name)
    log.info("Listening on http://%s:%d", args.host, args.port)

    try:
        identity_client = build_oci_client(args.oci_config, args.oci_profile)
    except Exception as e:
        log.error("OCI client init failed: %s", e)
        sys.exit(1)

    try:
        db_pool = build_db_pool(
            args.db_host, args.db_port,
            args.db_user, args.db_password, args.db_name
        )
    except Exception as e:
        log.error("MySQL pool init failed: %s", e)
        sys.exit(1)

    mcp.run(transport="sse", host=args.host, port=args.port)
