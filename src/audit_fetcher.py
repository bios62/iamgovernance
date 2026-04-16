#!/usr/bin/env python3
"""
OCI IAM Audit Fetcher — Idempotent Batch Fetcher with Object Storage
=====================================================================
Fetches OCI Audit events in configurable date-range batches (max 7 days
per batch) and stores each batch as a clean JSON file in an OCI Object
Storage bucket.

A JSON status file in the same bucket tracks which date-range blocks have
already been fetched, so the function can be run repeatedly (daily, via
cron, or after a crash) without re-fetching data.

Usage — as a standalone script:
    python audit_fetcher.py \\
        --oci-config   ~/.oci/config \\
        --oci-profile  DEFAULT \\
        --compartment-id ocid1.compartment.oc1..xxxx \\
        --bucket        iam-audit-archive \\
        --namespace     mytenancy \\
        --status-file   audit_fetch_status.json \\
        --start-date    2026-01-01 \\
        --end-date      2026-04-14 \\
        --batch-days    7

Usage — as an imported function:
    from audit_fetcher import fetch_audit_range

    fetch_audit_range(
        oci_config_path  = "~/.oci/config",
        oci_profile      = "DEFAULT",
        compartment_id   = "ocid1.compartment.oc1..xxxx",
        bucket_name      = "iam-audit-archive",
        namespace        = "mytenancy",          # Object Storage namespace
        status_file_name = "audit_fetch_status.json",
        start_date       = "2026-01-01",
        end_date         = "2026-04-14",
        batch_size_days  = 7,                    # max 7
    )

Output files in the bucket
--------------------------
Each batch produces one file named:
    audit_YYYYMMDD_YYYYMMDD.json

The status file contains a JSON object mapping each block key to its fetch
metadata so re-runs skip already-completed blocks:
    {
      "fetched_blocks": {
        "20260101_20260107": {
          "status": "complete",
          "object_name": "audit_20260101_20260107.json",
          "fetched_at": "2026-04-14T08:00:00Z",
          "event_count": 1234
        },
        ...
      }
    }

Crash safety
------------
Each batch is written to the bucket and the status file is updated
immediately after, so a crash only means the in-progress batch is
re-fetched on the next run.  Completed batches are never re-fetched.

OCI Audit event format
----------------------
The OCI Python SDK returns events as oci.audit.models.AuditEvent objects
with nested sub-objects.  This module converts every event to a flat,
serialisable dict with standard Python types before storing — no OCI SDK
objects ever reach the JSON file.
"""

from __future__ import annotations

import argparse
import io
import json
import logging
import os
import sys
import time
from datetime import date, datetime, timedelta, timezone
from typing import Any, Optional

import oci

# ─────────────────────────────────────────────────────────────────────────────
# LOGGING
# ─────────────────────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [AUDIT-FETCHER] %(levelname)s — %(message)s",
)
log = logging.getLogger(__name__)


# ─────────────────────────────────────────────────────────────────────────────
# OCI EVENT → CLEAN DICT
# ─────────────────────────────────────────────────────────────────────────────

def _safe_str(val: Any) -> Optional[str]:
    """Convert any OCI SDK value to a JSON-safe string, or None."""
    if val is None:
        return None
    if isinstance(val, datetime):
        # Ensure timezone-aware ISO 8601
        if val.tzinfo is None:
            val = val.replace(tzinfo=timezone.utc)
        return val.isoformat()
    if isinstance(val, (int, float, bool)):
        return val                      # keep native type
    return str(val)


def _safe_dict(mapping: Any) -> dict:
    """Convert an OCI SDK mapping (dict-like or object) to a plain dict."""
    if mapping is None:
        return {}
    if isinstance(mapping, dict):
        return {k: _safe_str(v) for k, v in mapping.items()}
    # Some OCI SDK objects expose __dict__
    if hasattr(mapping, "__dict__"):
        return {k: _safe_str(v) for k, v in vars(mapping).items()
                if not k.startswith("_")}
    return {}


def event_to_dict(event: oci.audit.models.AuditEvent) -> dict:
    """
    Convert a raw OCI AuditEvent SDK object to a fully serialisable dict.

    Handles all known nested sub-objects:
      data.identity     — actor information
      data.request      — HTTP request details
      data.response     — HTTP response details
      data.state_change — before/after resource state
      data.additional_details — service-specific extras
    """
    d = event.data if event.data else None

    # ── Identity / actor ─────────────────────────────────────────────────────
    identity = d.identity if d else None
    actor: dict = {}
    if identity:
        actor = {
            "principal_id":   _safe_str(identity.principal_id),
            "principal_name": _safe_str(identity.principal_name),
            "auth_type":      _safe_str(getattr(identity, "auth_type", None)),
            "caller_id":      _safe_str(getattr(identity, "caller_id", None)),
            "caller_name":    _safe_str(getattr(identity, "caller_name", None)),
            "ip_address":     _safe_str(identity.ip_address),
            "credentials":    _safe_str(identity.credentials),
            "user_agent":     _safe_str(getattr(identity, "user_agent", None)),
            "console_session_id": _safe_str(getattr(identity, "console_session_id", None)),
            "call_type":      _safe_str(identity.call_type),
        }

    # ── Request ──────────────────────────────────────────────────────────────
    req = d.request if d else None
    request: dict = {}
    if req:
        headers = {}
        if req.headers:
            headers = {k: str(v) for k, v in req.headers.items()} \
                if isinstance(req.headers, dict) else _safe_dict(req.headers)
        request = {
            "id":        _safe_str(req.id),
            "path":      _safe_str(req.path),
            "action":    _safe_str(req.action),
            "headers":   headers,
            "parameters": _safe_dict(getattr(req, "parameters", None)),
        }

    # ── Response ─────────────────────────────────────────────────────────────
    resp = d.response if d else None
    response: dict = {}
    if resp:
        response = {
            "status":  _safe_str(resp.status),
            "message": _safe_str(resp.message),
            "headers": _safe_dict(getattr(resp, "headers", None)),
            "payload": _safe_dict(getattr(resp, "payload", None)),
        }

    # ── State change (before / after) ────────────────────────────────────────
    sc = d.state_change if d else None
    state_change: dict = {}
    if sc:
        current  = sc.current  if isinstance(sc.current,  dict) else _safe_dict(sc.current)
        previous = sc.previous if isinstance(sc.previous, dict) else _safe_dict(sc.previous)
        state_change = {"current": current, "previous": previous}

    # ── Additional details ───────────────────────────────────────────────────
    additional: dict = {}
    if d and d.additional_details:
        additional = d.additional_details if isinstance(d.additional_details, dict) \
                     else _safe_dict(d.additional_details)

    # ── Top-level event ──────────────────────────────────────────────────────
    event_time = event.event_time
    if isinstance(event_time, datetime) and event_time.tzinfo is None:
        event_time = event_time.replace(tzinfo=timezone.utc)

    return {
        "event_id":          _safe_str(d.event_id)          if d else None,
        "event_time":        _safe_str(event_time),
        "event_type":        _safe_str(d.event_name)         if d else None,
        "event_source":      _safe_str(d.event_source)       if d else None,
        "event_type_version":_safe_str(d.event_type_version) if d else None,
        "cloud_events_version": _safe_str(d.cloud_events_version) if d else None,
        "compartment_id":    _safe_str(d.compartment_id)    if d else None,
        "compartment_name":  _safe_str(d.compartment_name)  if d else None,
        "resource_name":     _safe_str(d.resource_name)     if d else None,
        "resource_id":       _safe_str(d.resource_id)       if d else None,
        "availability_domain": _safe_str(d.availability_domain) if d else None,
        "source":            _safe_str(event.source)         if hasattr(event, "source") else None,
        "actor":             actor,
        "request":           request,
        "response":          response,
        "state_change":      state_change,
        "additional_details": additional,
    }


# ─────────────────────────────────────────────────────────────────────────────
# PAGINATION HELPER
# ─────────────────────────────────────────────────────────────────────────────

def fetch_events_for_window(
    audit_client: oci.audit.AuditClient,
    compartment_id: str,
    start_dt: datetime,
    end_dt: datetime,
    page_size: int = 1000,
    retry_delay: float = 5.0,
    max_retries: int = 5,
) -> list[dict]:
    """
    Fetch ALL audit events in [start_dt, end_dt) via the OCI Audit API,
    handling pagination exhaustively.

    Args:
        audit_client:    Initialised oci.audit.AuditClient.
        compartment_id:  Compartment OCID (usually the tenancy root).
        start_dt:        Window start (UTC, inclusive).
        end_dt:          Window end   (UTC, exclusive).
        page_size:       Records per API call (max 1 000, OCI default).
        retry_delay:     Seconds to wait before retrying on throttle/500.
        max_retries:     Number of retry attempts per page before giving up.

    Returns:
        List of clean event dicts ready for JSON serialisation.
    """
    events: list[dict] = []
    next_page: Optional[str] = None
    page_num = 0

    log.info(
        "  Fetching events %s → %s",
        start_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        end_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
    )

    while True:
        page_num += 1
        kwargs: dict[str, Any] = {
            "compartment_id": compartment_id,
            "start_time":     start_dt,
            "end_time":       end_dt,
            "limit":          page_size,
        }
        if next_page:
            kwargs["page"] = next_page

        # ── Retry loop for transient errors ──────────────────────────────────
        last_exc: Optional[Exception] = None
        for attempt in range(1, max_retries + 1):
            try:
                resp = audit_client.list_events(**kwargs)
                last_exc = None
                break
            except oci.exceptions.ServiceError as exc:
                last_exc = exc
                if exc.status in (429, 500, 502, 503, 504):
                    wait = retry_delay * attempt
                    log.warning(
                        "    Page %d attempt %d/%d — HTTP %s, retrying in %.0fs …",
                        page_num, attempt, max_retries, exc.status, wait,
                    )
                    time.sleep(wait)
                else:
                    # Non-retryable (e.g. 401, 404)
                    raise
        if last_exc:
            log.error("    Page %d failed after %d attempts: %s", page_num, max_retries, last_exc)
            raise last_exc

        # ── Convert and accumulate ────────────────────────────────────────────
        batch = resp.data or []
        converted = []
        for raw_event in batch:
            try:
                converted.append(event_to_dict(raw_event))
            except Exception as exc:
                log.warning("    Could not convert event: %s — skipping. Error: %s",
                            getattr(raw_event, "event_id", "?"), exc)

        events.extend(converted)
        log.debug("    Page %d: %d events (total so far: %d)", page_num, len(batch), len(events))

        # ── Pagination: continue if there are more pages ──────────────────────
        next_page = resp.next_page if hasattr(resp, "next_page") else None
        if not next_page or not batch:
            break

    log.info("  Window complete — %d events fetched", len(events))
    return events


# ─────────────────────────────────────────────────────────────────────────────
# OBJECT STORAGE HELPERS
# ─────────────────────────────────────────────────────────────────────────────

def _os_get_json(
    os_client: oci.object_storage.ObjectStorageClient,
    namespace: str,
    bucket: str,
    object_name: str,
) -> Optional[dict]:
    """
    Download and parse a JSON object from Object Storage.
    Returns None if the object does not exist.
    """
    try:
        resp = os_client.get_object(namespace, bucket, object_name)
        raw = resp.data.content
        return json.loads(raw)
    except oci.exceptions.ServiceError as exc:
        if exc.status == 404:
            return None
        raise


def _os_put_json(
    os_client: oci.object_storage.ObjectStorageClient,
    namespace: str,
    bucket: str,
    object_name: str,
    data: Any,
    *,
    content_type: str = "application/json",
) -> None:
    """
    Serialise `data` to JSON and upload to Object Storage.
    Overwrites any existing object with the same name.
    """
    body = json.dumps(data, ensure_ascii=False, indent=2, default=str)
    body_bytes = body.encode("utf-8")
    os_client.put_object(
        namespace_name=namespace,
        bucket_name=bucket,
        object_name=object_name,
        put_object_body=io.BytesIO(body_bytes),
        content_type=content_type,
        content_length=len(body_bytes),
    )
    log.info("  ✓ Written to bucket: %s (%d bytes)", object_name, len(body_bytes))


# ─────────────────────────────────────────────────────────────────────────────
# STATUS FILE SCHEMA
# ─────────────────────────────────────────────────────────────────────────────
#
# {
#   "schema_version": 1,
#   "compartment_id": "ocid1.compartment...",
#   "fetched_blocks": {
#     "20260101_20260107": {
#       "status":       "complete",          # "complete" | "partial" | "empty"
#       "object_name":  "audit_20260101_20260107.json",
#       "fetched_at":   "2026-04-14T08:00:00+00:00",
#       "event_count":  1234,
#       "start_date":   "2026-01-01",
#       "end_date":     "2026-01-07"
#     }
#   }
# }


def _block_key(start: date, end: date) -> str:
    return f"{start.strftime('%Y%m%d')}_{end.strftime('%Y%m%d')}"


def _object_name(start: date, end: date) -> str:
    return f"audit_{start.strftime('%Y%m%d')}_{end.strftime('%Y%m%d')}.json"


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


# ─────────────────────────────────────────────────────────────────────────────
# DATE-RANGE SPLITTER
# ─────────────────────────────────────────────────────────────────────────────

def _split_into_blocks(
    start: date,
    end: date,
    batch_days: int,
) -> list[tuple[date, date]]:
    """
    Split [start, end] into non-overlapping blocks of at most `batch_days` days.
    Each block is [block_start, block_end] inclusive on both ends.
    The last block may be shorter than `batch_days`.

    Args:
        start:      First day to include (inclusive).
        end:        Last day to include (inclusive).
        batch_days: Maximum days per block (capped at 7).

    Returns:
        List of (block_start, block_end) date tuples.
    """
    batch_days = max(1, min(batch_days, 7))
    blocks: list[tuple[date, date]] = []
    cursor = start
    while cursor <= end:
        block_end = min(cursor + timedelta(days=batch_days - 1), end)
        blocks.append((cursor, block_end))
        cursor = block_end + timedelta(days=1)
    return blocks


# ─────────────────────────────────────────────────────────────────────────────
# MAIN PUBLIC FUNCTION
# ─────────────────────────────────────────────────────────────────────────────

def fetch_audit_range(
    oci_config_path: str,
    oci_profile: str,
    compartment_id: str,
    bucket_name: str,
    namespace: str,
    status_file_name: str,
    start_date: str,
    end_date: str,
    batch_size_days: int = 7,
    page_size: int = 1000,
    retry_delay: float = 5.0,
    max_retries: int = 5,
    dry_run: bool = False,
) -> dict:
    """
    Fetch OCI Audit events for a date range in idempotent batches and store
    each batch as a JSON file in an OCI Object Storage bucket.

    The function reads a JSON status file from the same bucket to discover
    which date blocks have already been fetched, skips those, fetches the
    remainder, saves each result file immediately, then persists the updated
    status file.  This makes the function safe to re-run after a crash.

    Args:
        oci_config_path:  Path to ~/.oci/config (e.g. '~/.oci/config').
        oci_profile:      Config profile name (e.g. 'DEFAULT').
        compartment_id:   OCI Compartment OCID to fetch audit events from.
                          Use the tenancy root OCID for full-tenancy coverage.
        bucket_name:      Object Storage bucket name.
        namespace:        Object Storage namespace (tenancy namespace string).
        status_file_name: Name of the JSON status file in the bucket
                          (e.g. 'audit_fetch_status.json').
        start_date:       First date to include, 'YYYY-MM-DD'.
        end_date:         Last date to include, 'YYYY-MM-DD'.
        batch_size_days:  Days per fetch batch. Capped at 7 (OCI API limit).
        page_size:        Events per API call (default 1 000).
        retry_delay:      Base delay in seconds between retries on errors.
        max_retries:      Max retry attempts per paginated page.
        dry_run:          If True, log what would be fetched but do not call
                          any OCI APIs or write anything to the bucket.

    Returns:
        Summary dict:
        {
          "blocks_total":    int,  # total date blocks in requested range
          "blocks_skipped":  int,  # already fetched
          "blocks_fetched":  int,  # fetched in this run
          "blocks_failed":   int,  # errors during this run
          "events_fetched":  int,  # total new events stored
        }
    """
    # ── Parse dates ───────────────────────────────────────────────────────────
    try:
        start = date.fromisoformat(start_date)
        end   = date.fromisoformat(end_date)
    except ValueError as exc:
        raise ValueError(f"Invalid date format — use YYYY-MM-DD: {exc}") from exc

    if end < start:
        raise ValueError(f"end_date ({end_date}) must be >= start_date ({start_date})")

    if batch_size_days > 7:
        log.warning("batch_size_days capped at 7 (was %d)", batch_size_days)
        batch_size_days = 7

    blocks = _split_into_blocks(start, end, batch_size_days)
    log.info(
        "fetch_audit_range: %s → %s, %d block(s), batch=%d days%s",
        start_date, end_date, len(blocks), batch_size_days,
        " [DRY RUN]" if dry_run else "",
    )

    if dry_run:
        for bs, be in blocks:
            log.info("  [DRY RUN] Would fetch %s → %s → %s",
                     bs, be, _object_name(bs, be))
        return {
            "blocks_total":   len(blocks),
            "blocks_skipped": 0,
            "blocks_fetched": 0,
            "blocks_failed":  0,
            "events_fetched": 0,
        }

    # ── Initialise OCI clients ────────────────────────────────────────────────
    config = oci.config.from_file(
        file_location=os.path.expanduser(oci_config_path),
        profile_name=oci_profile,
    )
    oci.config.validate_config(config)

    audit_client = oci.audit.AuditClient(config)
    os_client    = oci.object_storage.ObjectStorageClient(config)

    log.info(
        "OCI clients ready. Region: %s  Namespace: %s  Bucket: %s",
        config.get("region", "?"), namespace, bucket_name,
    )

    # ── Load status file ──────────────────────────────────────────────────────
    log.info("Loading status file: %s", status_file_name)
    status = _os_get_json(os_client, namespace, bucket_name, status_file_name)

    if status is None:
        log.info("Status file not found — starting fresh")
        status = {
            "schema_version": 1,
            "compartment_id": compartment_id,
            "fetched_blocks": {},
        }
    else:
        log.info(
            "Status file loaded — %d block(s) already recorded",
            len(status.get("fetched_blocks", {})),
        )
        # Guard against compartment mismatch
        if status.get("compartment_id") and status["compartment_id"] != compartment_id:
            log.warning(
                "Status file was created for compartment %s but current compartment is %s. "
                "Proceeding — blocks will be added to existing status.",
                status["compartment_id"], compartment_id,
            )

    fetched_blocks: dict = status.setdefault("fetched_blocks", {})

    # ── Process each block ────────────────────────────────────────────────────
    counters = {
        "blocks_total":   len(blocks),
        "blocks_skipped": 0,
        "blocks_fetched": 0,
        "blocks_failed":  0,
        "events_fetched": 0,
    }

    for block_start, block_end in blocks:
        key  = _block_key(block_start, block_end)
        oname = _object_name(block_start, block_end)

        # ── Skip if already successfully fetched ──────────────────────────────
        existing = fetched_blocks.get(key, {})
        if existing.get("status") == "complete":
            log.info(
                "SKIP  %s → %s (already fetched: %d events on %s)",
                block_start, block_end,
                existing.get("event_count", 0),
                existing.get("fetched_at", "?")[:10],
            )
            counters["blocks_skipped"] += 1
            continue

        log.info("FETCH %s → %s  → %s", block_start, block_end, oname)

        # ── OCI Audit API uses exclusive end time — add one day ───────────────
        # The OCI list_events API treats start_time as inclusive and end_time
        # as exclusive (i.e. events strictly before end_time are returned).
        # To capture the full end_date we query up to midnight of the next day.
        window_start = datetime(
            block_start.year, block_start.month, block_start.day,
            0, 0, 0, tzinfo=timezone.utc
        )
        window_end = datetime(
            block_end.year, block_end.month, block_end.day,
            0, 0, 0, tzinfo=timezone.utc
        ) + timedelta(days=1)

        # ── Fetch ─────────────────────────────────────────────────────────────
        try:
            events = fetch_events_for_window(
                audit_client=audit_client,
                compartment_id=compartment_id,
                start_dt=window_start,
                end_dt=window_end,
                page_size=page_size,
                retry_delay=retry_delay,
                max_retries=max_retries,
            )
        except Exception as exc:
            log.error("FAIL  %s → %s: %s", block_start, block_end, exc)
            fetched_blocks[key] = {
                "status":      "error",
                "object_name": oname,
                "fetched_at":  _now_iso(),
                "event_count": 0,
                "start_date":  str(block_start),
                "end_date":    str(block_end),
                "error":       str(exc),
            }
            # Persist status immediately so partial progress is not lost
            try:
                _os_put_json(os_client, namespace, bucket_name, status_file_name, status)
            except Exception as se:
                log.error("Could not write status file after error: %s", se)

            counters["blocks_failed"] += 1
            continue   # Move on to next block — do not abort the whole run

        # ── Build output payload ───────────────────────────────────────────────
        payload = {
            "schema_version": 1,
            "compartment_id": compartment_id,
            "block_start":    str(block_start),
            "block_end":      str(block_end),
            "window_start":   window_start.isoformat(),
            "window_end":     window_end.isoformat(),
            "fetched_at":     _now_iso(),
            "event_count":    len(events),
            "events":         events,
        }

        # ── Store audit data in bucket ────────────────────────────────────────
        try:
            _os_put_json(os_client, namespace, bucket_name, oname, payload)
        except Exception as exc:
            log.error("FAIL  Could not write %s: %s", oname, exc)
            fetched_blocks[key] = {
                "status":      "upload_error",
                "object_name": oname,
                "fetched_at":  _now_iso(),
                "event_count": len(events),
                "start_date":  str(block_start),
                "end_date":    str(block_end),
                "error":       str(exc),
            }
            try:
                _os_put_json(os_client, namespace, bucket_name, status_file_name, status)
            except Exception as se:
                log.error("Could not write status file after upload error: %s", se)

            counters["blocks_failed"] += 1
            continue

        # ── Update status ─────────────────────────────────────────────────────
        block_status = "empty" if not events else "complete"
        fetched_blocks[key] = {
            "status":       block_status,
            "object_name":  oname,
            "fetched_at":   _now_iso(),
            "event_count":  len(events),
            "start_date":   str(block_start),
            "end_date":     str(block_end),
        }

        # ── Persist status after every block ──────────────────────────────────
        # This is the crash-safety guarantee: if the process dies here,
        # on the next run this block will be skipped.
        try:
            _os_put_json(os_client, namespace, bucket_name, status_file_name, status)
        except Exception as exc:
            log.error(
                "WARNING: Could not persist status file after block %s. "
                "This block may be re-fetched on the next run. Error: %s",
                key, exc,
            )
            # Do not abort — the audit data was already saved successfully.

        counters["blocks_fetched"] += 1
        counters["events_fetched"] += len(events)
        log.info(
            "DONE  %s → %s — %d events stored as %s",
            block_start, block_end, len(events), oname,
        )

    # ── Final summary ─────────────────────────────────────────────────────────
    log.info(
        "Run complete. Total blocks: %d  |  Skipped: %d  |  Fetched: %d  |  "
        "Failed: %d  |  New events: %d",
        counters["blocks_total"],
        counters["blocks_skipped"],
        counters["blocks_fetched"],
        counters["blocks_failed"],
        counters["events_fetched"],
    )
    return counters


# ─────────────────────────────────────────────────────────────────────────────
# CLI WRAPPER
# ─────────────────────────────────────────────────────────────────────────────

def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="OCI IAM Audit Fetcher — idempotent batch fetch to Object Storage",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("--oci-config",      default="~/.oci/config",
                        help="OCI config file path")
    parser.add_argument("--oci-profile",     default="DEFAULT",
                        help="OCI config profile")
    parser.add_argument("--compartment-id",  required=True,
                        help="Compartment OCID (use tenancy OCID for full coverage)")
    parser.add_argument("--bucket",          required=True,
                        help="Object Storage bucket name")
    parser.add_argument("--namespace",       required=True,
                        help="Object Storage namespace (tenancy namespace string)")
    parser.add_argument("--status-file",     default="audit_fetch_status.json",
                        help="Name of the status tracking JSON file in the bucket")
    parser.add_argument("--start-date",      required=True,
                        help="Start date YYYY-MM-DD (inclusive)")
    parser.add_argument("--end-date",        required=True,
                        help="End date   YYYY-MM-DD (inclusive)")
    parser.add_argument("--batch-days",      type=int, default=7,
                        help="Days per batch (max 7)")
    parser.add_argument("--page-size",       type=int, default=1000,
                        help="Events per OCI API page (max 1000)")
    parser.add_argument("--retry-delay",     type=float, default=5.0,
                        help="Base retry delay in seconds")
    parser.add_argument("--max-retries",     type=int, default=5,
                        help="Max retries per page on transient errors")
    parser.add_argument("--dry-run",         action="store_true",
                        help="Log what would be fetched without calling any APIs")
    parser.add_argument("--log-level",       default="INFO",
                        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
                        help="Logging verbosity")
    return parser.parse_args()


if __name__ == "__main__":
    args = _parse_args()
    logging.getLogger().setLevel(args.log_level)

    try:
        result = fetch_audit_range(
            oci_config_path  = args.oci_config,
            oci_profile      = args.oci_profile,
            compartment_id   = args.compartment_id,
            bucket_name      = args.bucket,
            namespace        = args.namespace,
            status_file_name = args.status_file,
            start_date       = args.start_date,
            end_date         = args.end_date,
            batch_size_days  = args.batch_days,
            page_size        = args.page_size,
            retry_delay      = args.retry_delay,
            max_retries      = args.max_retries,
            dry_run          = args.dry_run,
        )
        sys.exit(0 if result["blocks_failed"] == 0 else 1)
    except Exception as exc:
        log.critical("Unhandled error: %s", exc, exc_info=True)
        sys.exit(2)
