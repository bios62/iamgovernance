#!/usr/bin/env python3
"""
MCP Server 2 — OCI IAM Audit Trail
=====================================
Exposes OCI Audit Service event retrieval as MCP tools over HTTP (SSE).

Start:
    python mcp_iam_audit.py \
        --oci-config ~/.oci/config \
        --oci-profile DEFAULT \
        --compartment-id ocid1.compartment.oc1..xxx \
        --host 0.0.0.0 \
        --port 8002

Tools exposed:
    get_audit_events        — retrieve audit events in a time range
    get_events_by_user      — filter events by user/actor
    get_events_by_type      — filter events by event type name
    get_events_by_resource  — filter events targeting a specific resource
    get_iam_events          — shortcut: only IAM-related events
    summarise_activity      — aggregate event counts by type/user for a period
    get_failed_events       — retrieve events where the response was an error
"""

import argparse
import json
import logging
import sys
from datetime import datetime, timezone, timedelta
from typing import Optional

import oci
from mcp.server.fastmcp import FastMCP

# ─────────────────────────────────────────────
# ARGUMENT PARSING
# ─────────────────────────────────────────────
def parse_args():
    parser = argparse.ArgumentParser(description="OCI IAM Audit Trail MCP Server")
    parser.add_argument("--oci-config",      default="~/.oci/config",
                        help="Path to OCI config file (default: ~/.oci/config)")
    parser.add_argument("--oci-profile",     default="DEFAULT",
                        help="OCI config profile name (default: DEFAULT)")
    parser.add_argument("--compartment-id",  required=True,
                        help="OCI Compartment OCID to query audit events in")
    parser.add_argument("--host",            default="0.0.0.0",
                        help="Host to bind (default: 0.0.0.0)")
    parser.add_argument("--port",            type=int, default=8002,
                        help="Port to listen on (default: 8002)")
    parser.add_argument("--log-level",       default="INFO",
                        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
                        help="Logging level")
    return parser.parse_args()


# ─────────────────────────────────────────────
# GLOBALS
# ─────────────────────────────────────────────
audit_client: oci.audit.AuditClient = None
compartment_id: str = ""

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [MCP-IAM-AUDIT] %(levelname)s — %(message)s"
)
log = logging.getLogger(__name__)

# IAM-related event type prefixes used by OCI Audit
IAM_EVENT_PREFIXES = (
    "com.oraclecloud.identitycontrolplane",
    "com.oraclecloud.identity",
    "com.oraclecloud.identitydomains",
)


# ─────────────────────────────────────────────
# OCI CLIENT FACTORY
# ─────────────────────────────────────────────
def build_client(config_path: str, profile: str) -> oci.audit.AuditClient:
    config = oci.config.from_file(file_location=config_path, profile_name=profile)
    oci.config.validate_config(config)
    client = oci.audit.AuditClient(config)
    log.info("OCI AuditClient initialised. Region: %s", config.get("region", "unknown"))
    return client


# ─────────────────────────────────────────────
# HELPERS
# ─────────────────────────────────────────────
def _parse_dt(dt_str: str, default_offset_hours: int = 0) -> datetime:
    """Parse ISO datetime string or return now() ± offset."""
    if dt_str:
        dt = datetime.fromisoformat(dt_str.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    return datetime.now(timezone.utc) - timedelta(hours=abs(default_offset_hours))


def _event_to_dict(event) -> dict:
    """Flatten an OCI AuditEvent to a plain dict."""
    req  = event.data.request  if event.data else None
    resp = event.data.response if event.data else None
    identity = event.data.identity if event.data else None
    state_change = event.data.state_change if event.data else None

    return {
        "event_id":        event.data.event_id       if event.data else None,
        "event_time":      str(event.event_time)      if event.event_time else None,
        "event_type":      event.data.event_name      if event.data else None,
        "event_source":    event.data.event_source    if event.data else None,
        "compartment_id":  event.data.compartment_id  if event.data else None,
        "compartment_name":event.data.compartment_name if event.data else None,
        "actor": {
            "user_id":       identity.principal_id   if identity else None,
            "user_name":     identity.principal_name if identity else None,
            "ip_address":    identity.ip_address     if identity else None,
            "credentials":   identity.credentials    if identity else None,
            "call_type":     identity.call_type      if identity else None,
        } if identity else {},
        "request": {
            "id":      req.id      if req else None,
            "action":  req.action  if req else None,
            "path":    req.path    if req else None,
            "headers": dict(req.headers) if req and req.headers else {},
        } if req else {},
        "response": {
            "status":  resp.status  if resp else None,
            "message": resp.message if resp else None,
        } if resp else {},
        "resource": {
            "id":           state_change.current.get("id")            if state_change and state_change.current else None,
            "display_name": state_change.current.get("displayName")   if state_change and state_change.current else None,
        } if state_change else {},
    }


def _fetch_events(
    start_time: datetime,
    end_time: datetime,
    limit: int = 200,
) -> list[dict]:
    """Core pagination loop over OCI list_events."""
    results = []
    page = None

    while len(results) < limit:
        batch_limit = min(limit - len(results), 1000)
        kwargs = {
            "compartment_id": compartment_id,
            "start_time":     start_time,
            "end_time":       end_time,
            "limit":          batch_limit,
        }
        if page:
            kwargs["page"] = page

        try:
            resp = audit_client.list_events(**kwargs)
        except oci.exceptions.ServiceError as e:
            log.error("OCI Audit list_events error: %s", e)
            break

        batch = resp.data or []
        results.extend([_event_to_dict(ev) for ev in batch])

        if resp.next_page and len(batch) >= batch_limit:
            page = resp.next_page
        else:
            break

    return results


# ─────────────────────────────────────────────
# MCP SERVER
# ─────────────────────────────────────────────
mcp = FastMCP(
    name="oci-iam-audit-trail",
    instructions="Retrieve and filter OCI Audit Service events for IAM governance",
)


@mcp.tool()
def get_audit_events(
    start_time: str = "",
    end_time: str = "",
    hours_back: int = 24,
    limit: int = 200,
) -> dict:
    """
    Retrieve audit events from OCI Audit Service.

    Args:
        start_time:  ISO datetime string (e.g. '2026-04-01T00:00:00Z').
                     If omitted, defaults to (now - hours_back).
        end_time:    ISO datetime string. If omitted, defaults to now.
        hours_back:  How many hours back to look when start_time is not provided (default 24).
        limit:       Max events to return (default 200, max 5000).

    Returns:
        dict with 'count', 'start_time', 'end_time', and 'events' list
    """
    end_dt   = _parse_dt(end_time)
    start_dt = _parse_dt(start_time, default_offset_hours=hours_back) if not start_time \
               else _parse_dt(start_time)

    log.info("Fetching audit events from %s to %s (limit %d)", start_dt, end_dt, limit)
    events = _fetch_events(start_dt, end_dt, limit=min(limit, 5000))

    return {
        "count":      len(events),
        "start_time": start_dt.isoformat(),
        "end_time":   end_dt.isoformat(),
        "events":     events,
    }


@mcp.tool()
def get_events_by_user(
    user_name: str,
    hours_back: int = 168,
    limit: int = 200,
) -> dict:
    """
    Retrieve audit events performed by a specific user/actor.

    Args:
        user_name:  The OCI principal name (username or OCID) to filter on
        hours_back: How many hours back to search (default 168 = 7 days)
        limit:      Max events (default 200)

    Returns:
        dict with 'user_name', 'count', and 'events' list
    """
    end_dt   = datetime.now(timezone.utc)
    start_dt = end_dt - timedelta(hours=hours_back)

    all_events = _fetch_events(start_dt, end_dt, limit=5000)
    filtered = [
        ev for ev in all_events
        if user_name.lower() in (ev.get("actor", {}).get("user_name") or "").lower()
        or user_name.lower() in (ev.get("actor", {}).get("user_id") or "").lower()
    ][:limit]

    return {
        "user_name": user_name,
        "count":     len(filtered),
        "period":    f"Last {hours_back} hours",
        "events":    filtered,
    }


@mcp.tool()
def get_events_by_type(
    event_type: str,
    hours_back: int = 168,
    limit: int = 200,
) -> dict:
    """
    Retrieve audit events matching a specific event type/name.

    Args:
        event_type: Full or partial event type string, e.g. 'CreateUser', 'DeletePolicy'
                    (case-insensitive substring match)
        hours_back: How many hours back to search (default 168 = 7 days)
        limit:      Max events (default 200)

    Returns:
        dict with 'event_type', 'count', and 'events' list
    """
    end_dt   = datetime.now(timezone.utc)
    start_dt = end_dt - timedelta(hours=hours_back)

    all_events = _fetch_events(start_dt, end_dt, limit=5000)
    filtered = [
        ev for ev in all_events
        if event_type.lower() in (ev.get("event_type") or "").lower()
    ][:limit]

    return {
        "event_type": event_type,
        "count":      len(filtered),
        "period":     f"Last {hours_back} hours",
        "events":     filtered,
    }


@mcp.tool()
def get_events_by_resource(
    resource_id: str = "",
    resource_name: str = "",
    hours_back: int = 168,
    limit: int = 200,
) -> dict:
    """
    Retrieve audit events targeting a specific resource (by OCID or display name).

    Args:
        resource_id:   Resource OCID to match
        resource_name: Resource display name (partial match, case-insensitive)
        hours_back:    How many hours back to search (default 168 = 7 days)
        limit:         Max events (default 200)

    Returns:
        dict with matching events
    """
    if not resource_id and not resource_name:
        return {"error": "Provide resource_id or resource_name"}

    end_dt   = datetime.now(timezone.utc)
    start_dt = end_dt - timedelta(hours=hours_back)

    all_events = _fetch_events(start_dt, end_dt, limit=5000)
    filtered = []
    for ev in all_events:
        res = ev.get("resource", {})
        if resource_id and resource_id == res.get("id"):
            filtered.append(ev)
        elif resource_name and resource_name.lower() in (res.get("display_name") or "").lower():
            filtered.append(ev)
        if len(filtered) >= limit:
            break

    return {
        "resource_id":   resource_id,
        "resource_name": resource_name,
        "count":         len(filtered),
        "period":        f"Last {hours_back} hours",
        "events":        filtered,
    }


@mcp.tool()
def get_iam_events(
    hours_back: int = 48,
    limit: int = 300,
) -> dict:
    """
    Retrieve only IAM-related audit events (user/group/policy operations).

    Args:
        hours_back: How many hours back to search (default 48)
        limit:      Max events (default 300)

    Returns:
        dict with 'count' and 'events' filtered to IAM event types
    """
    end_dt   = datetime.now(timezone.utc)
    start_dt = end_dt - timedelta(hours=hours_back)

    all_events = _fetch_events(start_dt, end_dt, limit=5000)
    filtered = [
        ev for ev in all_events
        if any(
            (ev.get("event_type") or "").lower().startswith(prefix)
            for prefix in IAM_EVENT_PREFIXES
        )
    ][:limit]

    return {
        "count":   len(filtered),
        "period":  f"Last {hours_back} hours",
        "events":  filtered,
    }


@mcp.tool()
def summarise_activity(
    hours_back: int = 168,
    group_by: str = "event_type",
) -> dict:
    """
    Aggregate event counts for a time period — useful for spotting anomalies.

    Args:
        hours_back: How many hours back to include (default 168 = 7 days)
        group_by:   Field to group by: 'event_type', 'user_name', or 'hour'

    Returns:
        dict with sorted summary counts
    """
    end_dt   = datetime.now(timezone.utc)
    start_dt = end_dt - timedelta(hours=hours_back)

    all_events = _fetch_events(start_dt, end_dt, limit=5000)

    counts: dict[str, int] = {}
    for ev in all_events:
        if group_by == "event_type":
            key = ev.get("event_type") or "unknown"
        elif group_by == "user_name":
            key = (ev.get("actor") or {}).get("user_name") or "unknown"
        elif group_by == "hour":
            ts = ev.get("event_time") or ""
            key = ts[:13] if ts else "unknown"   # YYYY-MM-DDTHH
        else:
            key = "unknown"
        counts[key] = counts.get(key, 0) + 1

    sorted_counts = dict(sorted(counts.items(), key=lambda x: x[1], reverse=True))

    return {
        "period":     f"Last {hours_back} hours",
        "total":      len(all_events),
        "group_by":   group_by,
        "summary":    sorted_counts,
    }


@mcp.tool()
def get_failed_events(
    hours_back: int = 48,
    limit: int = 200,
) -> dict:
    """
    Retrieve events where the API response was an error (4xx/5xx).
    Useful for detecting unauthorised access attempts or policy violations.

    Args:
        hours_back: How many hours back to search (default 48)
        limit:      Max events (default 200)

    Returns:
        dict with failed events
    """
    end_dt   = datetime.now(timezone.utc)
    start_dt = end_dt - timedelta(hours=hours_back)

    all_events = _fetch_events(start_dt, end_dt, limit=5000)
    failed = [
        ev for ev in all_events
        if (ev.get("response") or {}).get("status") not in (None, "200", "201", "204", 200, 201, 204)
    ][:limit]

    return {
        "count":  len(failed),
        "period": f"Last {hours_back} hours",
        "events": failed,
    }


# ─────────────────────────────────────────────
# ENTRY POINT
# ─────────────────────────────────────────────
if __name__ == "__main__":
    args = parse_args()
    logging.getLogger().setLevel(args.log_level)
    compartment_id = args.compartment_id

    log.info("Starting OCI IAM Audit Trail MCP Server")
    log.info("OCI config: %s  profile: %s", args.oci_config, args.oci_profile)
    log.info("Compartment: %s", compartment_id)

    try:
        audit_client = build_client(args.oci_config, args.oci_profile)
    except Exception as e:
        log.error("Failed to initialise OCI client: %s", e)
        sys.exit(1)

    # host and port live on mcp.settings in the official MCP SDK (mcp[cli]).
    mcp.settings.host = args.host
    mcp.settings.port = args.port

    log.info("Listening on http://%s:%d/sse", args.host, args.port)
    mcp.run(transport="sse")
