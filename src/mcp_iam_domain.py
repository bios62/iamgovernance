#!/usr/bin/env python3
"""
MCP Server 1 — OCI IAM Domain Manager  (multi-domain edition)
==============================================================
Discovers ALL Identity Domains in the tenancy automatically at startup,
then exposes every domain's users and groups as MCP tools.

No 'domain_url' is needed in the OCI config — the server queries the
Identity service to find every domain and builds one client per domain.

Start:
    python mcp_iam_domain.py \\
        --oci-config ~/.oci/config \\
        --oci-profile DEFAULT \\
        --compartment-id ocid1.tenancy.oc1..aaaa<tenancy-ocid> \\
        --host 0.0.0.0 \\
        --port 8001

    --compartment-id  Root compartment (tenancy OCID) to search for domains.
                      Defaults to the 'tenancy' value in the config profile.

Tools exposed:
    list_domains        — list all discovered Identity Domains in the tenancy
    list_users          — list users across all domains (or one domain)
    get_user            — get a single user by ID or username (all domains or one)
    create_user         — create a user in a named domain
    deactivate_user     — deactivate a user (domain required)
    activate_user       — re-activate a user (domain required)
    delete_user         — permanently delete a user (domain required, force=True)
    update_user         — update user attributes (domain required)
    list_groups         — list groups across all domains (or one domain)
    assign_group        — add a user to a group (domain required)
    remove_group        — remove a user from a group (domain required)
    get_user_groups     — list groups a user belongs to (domain required)
"""

import argparse
import logging
import sys
from dataclasses import dataclass, field
from typing import Optional

import oci
from mcp.server.fastmcp import FastMCP

# ─────────────────────────────────────────────
# ARGUMENT PARSING
# ─────────────────────────────────────────────
def parse_args():
    parser = argparse.ArgumentParser(
        description="OCI IAM Domain Manager MCP Server — multi-domain edition"
    )
    parser.add_argument("--oci-config",      default="~/.oci/config",
                        help="Path to OCI config file (default: ~/.oci/config)")
    parser.add_argument("--oci-profile",     default="DEFAULT",
                        help="OCI config profile name (default: DEFAULT)")
    parser.add_argument("--compartment-id",  default="",
                        help="Root compartment OCID to search (defaults to tenancy OCID in config)")
    parser.add_argument("--host",            default="0.0.0.0")
    parser.add_argument("--port",            type=int, default=8001)
    parser.add_argument("--log-level",       default="INFO",
                        choices=["DEBUG", "INFO", "WARNING", "ERROR"])
    return parser.parse_args()


# ─────────────────────────────────────────────
# GLOBALS
# ─────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [MCP-IAM-DOMAIN] %(levelname)s — %(message)s"
)
log = logging.getLogger(__name__)


@dataclass
class DomainEntry:
    """Holds per-domain metadata and a ready-to-use IdentityDomainsClient."""
    ocid:         str
    name:         str           # lower-case key used for lookups
    display_name: str           # original OCI display name
    url:          str
    type:         str           # DEFAULT, SECONDARY, etc.
    lifecycle:    str           # ACTIVE, INACTIVE, …
    tenancy_name: str
    tenancy_ocid: str
    client:       oci.identity_domains.IdentityDomainsClient = field(repr=False)


# Registry: domain_name (lower) → DomainEntry
domain_registry: dict[str, DomainEntry] = {}
tenancy_name_global: str = ""
tenancy_ocid_global: str = ""


# ─────────────────────────────────────────────
# DOMAIN DISCOVERY
# ─────────────────────────────────────────────
def discover_domains(config_path: str, profile: str, compartment_id: str) -> None:
    """
    Use oci.identity.IdentityClient to list all Identity Domains in the
    tenancy, then build one IdentityDomainsClient per active domain.
    Populates the global domain_registry dict.
    """
    global domain_registry, tenancy_name_global, tenancy_ocid_global

    config = oci.config.from_file(file_location=config_path, profile_name=profile)
    oci.config.validate_config(config)

    tenancy_ocid = compartment_id or config["tenancy"]
    tenancy_ocid_global = tenancy_ocid

    # ── Resolve tenancy display name ──────────────────────────────────────
    identity_client = oci.identity.IdentityClient(config)
    try:
        tenancy = identity_client.get_tenancy(tenancy_id=tenancy_ocid).data
        tenancy_name_global = tenancy.name or tenancy_ocid
        log.info("Tenancy: %s  (%s)", tenancy_name_global, tenancy_ocid)
    except oci.exceptions.ServiceError as e:
        log.warning("Could not resolve tenancy name: %s", e)
        tenancy_name_global = tenancy_ocid

    # ── Enumerate Identity Domains ────────────────────────────────────────
    log.info("Discovering Identity Domains in compartment %s …", tenancy_ocid)
    try:
        domains_resp = identity_client.list_domains(compartment_id=tenancy_ocid)
        raw_domains  = list(domains_resp.data or [])
    except oci.exceptions.ServiceError as e:
        log.error("Failed to list domains: %s", e)
        sys.exit(1)

    # Paginate
    while domains_resp.next_page:
        domains_resp = identity_client.list_domains(
            compartment_id=tenancy_ocid, page=domains_resp.next_page
        )
        raw_domains.extend(domains_resp.data or [])

    log.info("Found %d domain(s) total in tenancy", len(raw_domains))

    for d in raw_domains:
        if d.lifecycle_state != "ACTIVE":
            log.info("  – Skipping '%s' (lifecycle_state=%s)", d.display_name, d.lifecycle_state)
            continue

        domain_url = d.url
        if not domain_url:
            log.warning("  – Domain '%s' has no URL — skipping", d.display_name)
            continue

        try:
            domain_client = oci.identity_domains.IdentityDomainsClient(
                config, service_endpoint=domain_url
            )
            entry = DomainEntry(
                ocid         = d.id,
                name         = (d.display_name or d.id).lower(),
                display_name = d.display_name or d.id,
                url          = domain_url,
                type         = getattr(d, "type", "UNKNOWN"),
                lifecycle    = d.lifecycle_state,
                tenancy_name = tenancy_name_global,
                tenancy_ocid = tenancy_ocid,
                client       = domain_client,
            )
            domain_registry[entry.name] = entry
            log.info("  ✓ Registered: '%s' [%s] → %s",
                     entry.display_name, entry.type, domain_url)
        except Exception as e:
            log.error("  ✗ Failed to build client for '%s': %s", d.display_name, e)

    if not domain_registry:
        log.error("No active Identity Domains found — cannot start.")
        sys.exit(1)

    log.info("Domain discovery complete. %d active domain(s) registered.",
             len(domain_registry))


# ─────────────────────────────────────────────
# HELPERS
# ─────────────────────────────────────────────
def _resolve_domain(domain_name: str) -> Optional[DomainEntry]:
    """Case-insensitive lookup. Returns None if not found."""
    return domain_registry.get(domain_name.strip().lower())


def _all_domains() -> list[DomainEntry]:
    return list(domain_registry.values())


def _user_to_dict(user, domain: DomainEntry) -> dict:
    """Flatten an OCI IdentityDomains User → plain dict with domain/tenancy context."""
    groups = []
    if hasattr(user, "groups") and user.groups:
        groups = [{"id": g.value, "display": g.display} for g in user.groups]

    emails = []
    if hasattr(user, "emails") and user.emails:
        emails = [{"value": e.value, "type": e.type, "primary": e.primary}
                  for e in user.emails]

    dept = ""
    ext = getattr(user,
        "urn_ietf_params_scim_schemas_extension_enterprise_2_0_user", None)
    if ext:
        dept = getattr(ext, "department", "") or ""

    return {
        "id":            user.id,
        "user_name":     user.user_name,
        "display_name":  getattr(user, "display_name", ""),
        "active":        getattr(user, "active", None),
        "emails":        emails,
        "groups":        groups,
        "department":    dept,
        "domain_name":   domain.display_name,
        "domain_ocid":   domain.ocid,
        "domain_type":   domain.type,
        "tenancy_name":  domain.tenancy_name,
        "tenancy_ocid":  domain.tenancy_ocid,
        "meta": {
            "created":       str(user.meta.created)       if user.meta and user.meta.created       else None,
            "last_modified": str(user.meta.last_modified) if user.meta and user.meta.last_modified else None,
        },
    }


def _group_to_dict(group, domain: DomainEntry) -> dict:
    members = []
    if hasattr(group, "members") and group.members:
        members = [{"id": m.value, "display": m.display} for m in group.members]
    return {
        "id":            group.id,
        "display_name":  group.display_name,
        "member_count":  len(members),
        "members":       members,
        "domain_name":   domain.display_name,
        "domain_ocid":   domain.ocid,
        "tenancy_name":  domain.tenancy_name,
    }


def _list_users_in_domain(
    domain: DomainEntry,
    filter_str: str = "",
    count: int = 50,
) -> list[dict]:
    """Fetch one page of users from a domain, return list of dicts."""
    kwargs: dict = {
        "attribute_sets": ["all"],
        "start_index":    1,
        "count":          min(count, 1000),
    }
    if filter_str:
        kwargs["filter"] = filter_str
    resp = domain.client.list_users(**kwargs)
    return [_user_to_dict(u, domain) for u in (resp.data.resources or [])]


# ─────────────────────────────────────────────
# MCP SERVER
# ─────────────────────────────────────────────
mcp = FastMCP(
    name="oci-iam-domain-manager",
    instructions=(
        "Manage OCI Identity Domain users and groups across ALL domains in a tenancy. "
        "Domains are auto-discovered at startup via the OCI Identity service. "
        "Every response includes domain_name and tenancy_name for traceability."
    ),
)


# ── list_domains ─────────────────────────────────────────────────────────────

@mcp.tool()
def list_domains() -> dict:
    """
    List all Identity Domains discovered in this tenancy at startup.

    Returns:
        dict with 'tenancy_name', 'tenancy_ocid', 'domain_count', and 'domains' list.
    """
    return {
        "tenancy_name":  tenancy_name_global,
        "tenancy_ocid":  tenancy_ocid_global,
        "domain_count":  len(domain_registry),
        "domains": [
            {
                "name":       d.display_name,
                "ocid":       d.ocid,
                "type":       d.type,
                "lifecycle":  d.lifecycle,
                "url":        d.url,
            }
            for d in domain_registry.values()
        ],
    }


# ── list_users ───────────────────────────────────────────────────────────────

@mcp.tool()
def list_users(
    filter_str: str = "",
    domain_name: str = "",
    count: int = 50,
) -> dict:
    """
    List users across ALL domains in the tenancy, or restrict to one domain.

    Args:
        filter_str:  SCIM filter applied to every domain queried,
                     e.g. 'active eq true' or 'userName sw "anders"'.
        domain_name: If given, query only this domain (case-insensitive).
                     If empty, all domains are queried and results merged.
        count:       Max users per domain (default 50, max 1000).

    Returns:
        dict with 'total_results', 'domains_queried', 'tenancy_name', and 'users'.
        Every user includes 'domain_name' and 'tenancy_name'.
    """
    if domain_name:
        d = _resolve_domain(domain_name)
        if not d:
            return {"error": f"Domain '{domain_name}' not found. "
                             f"Known: {list(domain_registry.keys())}"}
        targets = [d]
    else:
        targets = _all_domains()

    all_users: list[dict] = []
    errors: list[str] = []

    for d in targets:
        try:
            users = _list_users_in_domain(d, filter_str=filter_str, count=count)
            all_users.extend(users)
            log.debug("list_users: %d from '%s'", len(users), d.display_name)
        except oci.exceptions.ServiceError as e:
            errors.append(f"{d.display_name}: {e}")
            log.warning("list_users error in '%s': %s", d.display_name, e)

    result: dict = {
        "total_results":   len(all_users),
        "domains_queried": [d.display_name for d in targets],
        "tenancy_name":    tenancy_name_global,
        "users":           all_users,
    }
    if errors:
        result["errors"] = errors
    return result


# ── get_user ─────────────────────────────────────────────────────────────────

@mcp.tool()
def get_user(
    user_id: str = "",
    user_name: str = "",
    domain_name: str = "",
) -> dict:
    """
    Retrieve a single user by OCID or username.

    Args:
        user_id:     OCI User OCID (preferred when known).
        user_name:   Username to look up (used when user_id is empty).
        domain_name: Domain to search. If empty, all domains are searched
                     and the first match is returned.

    Returns:
        User dict (including 'domain_name' and 'tenancy_name') or error.
    """
    if not user_id and not user_name:
        return {"error": "Provide either user_id or user_name."}

    if domain_name:
        d = _resolve_domain(domain_name)
        if not d:
            return {"error": f"Domain '{domain_name}' not found."}
        targets = [d]
    else:
        targets = _all_domains()

    for d in targets:
        try:
            if user_id:
                resp = d.client.get_user(user_id=user_id, attribute_sets=["all"])
                return _user_to_dict(resp.data, d)
            else:
                resp = d.client.list_users(
                    filter=f'userName eq "{user_name}"',
                    attribute_sets=["all"],
                    count=1,
                )
                resources = resp.data.resources or []
                if resources:
                    return _user_to_dict(resources[0], d)
        except oci.exceptions.ServiceError as e:
            if e.status == 404:
                continue        # try next domain
            return {"error": str(e), "status": e.status, "code": e.code}

    searched = [d.display_name for d in targets]
    return {"error": f"User not found in any searched domain: {searched}"}


# ── create_user ──────────────────────────────────────────────────────────────

@mcp.tool()
def create_user(
    domain_name: str,
    user_name: str,
    family_name: str,
    given_name: str,
    email: str,
    department: str = "",
    groups: list[str] | None = None,
) -> dict:
    """
    Create a new user in a specific Identity Domain.

    Args:
        domain_name:  Target domain display name (required, case-insensitive).
        user_name:    Unique username (e.g. 'anders.bakke').
        family_name:  Last name.
        given_name:   First name.
        email:        Primary email address.
        department:   Department name (optional).
        groups:       List of group display names to assign (optional).

    Returns:
        Created user dict (with 'domain_name' and 'tenancy_name') or error.
    """
    d = _resolve_domain(domain_name)
    if not d:
        return {"error": f"Domain '{domain_name}' not found. "
                         f"Known: {list(domain_registry.keys())}"}
    try:
        group_refs = []
        if groups:
            for gname in groups:
                gresp = d.client.list_groups(
                    filter=f'displayName eq "{gname}"', count=1
                )
                gresources = gresp.data.resources or []
                if gresources:
                    group_refs.append(oci.identity_domains.models.UserGroups(
                        value=gresources[0].id,
                        display=gresources[0].display_name,
                    ))
                else:
                    log.warning("Group '%s' not found in domain '%s' — skipping",
                                gname, d.display_name)

        enterprise_ext = (
            oci.identity_domains.models.ExtensionEnterpriseUser(department=department)
            if department else None
        )

        user_body = oci.identity_domains.models.User(
            schemas=["urn:ietf:params:scim:schemas:core:2.0:User"],
            user_name=user_name,
            name=oci.identity_domains.models.UserName(
                family_name=family_name,
                given_name=given_name,
                formatted=f"{given_name} {family_name}",
            ),
            display_name=f"{given_name} {family_name}",
            emails=[oci.identity_domains.models.UserEmails(
                value=email, type="work", primary=True,
            )],
            groups=group_refs or None,
            urn_ietf_params_scim_schemas_extension_enterprise_2_0_user=enterprise_ext,
        )

        resp = d.client.create_user(user=user_body, attribute_sets=["all"])
        log.info("Created user '%s' in domain '%s'", user_name, d.display_name)
        return {"status": "created", "user": _user_to_dict(resp.data, d)}

    except oci.exceptions.ServiceError as e:
        return {"error": str(e), "status": e.status, "code": e.code}


# ── deactivate_user ──────────────────────────────────────────────────────────

@mcp.tool()
def deactivate_user(domain_name: str, user_id: str) -> dict:
    """
    Deactivate (disable) a user in a specific domain.

    Args:
        domain_name: Target domain display name (required).
        user_id:     OCI User OCID.
    """
    d = _resolve_domain(domain_name)
    if not d:
        return {"error": f"Domain '{domain_name}' not found."}
    try:
        patch_body = oci.identity_domains.models.PatchOp(
            schemas=["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            operations=[oci.identity_domains.models.Operations(
                op=oci.identity_domains.models.Operations.OP_REPLACE,
                path="active", value=False,
            )],
        )
        resp = d.client.patch_user(user_id=user_id, patch_op=patch_body)
        log.info("Deactivated user %s in domain '%s'", user_id, d.display_name)
        return {"status": "deactivated", "user": _user_to_dict(resp.data, d)}
    except oci.exceptions.ServiceError as e:
        return {"error": str(e), "status": e.status, "code": e.code}


# ── activate_user ────────────────────────────────────────────────────────────

@mcp.tool()
def activate_user(domain_name: str, user_id: str) -> dict:
    """
    Re-activate a previously deactivated user in a specific domain.

    Args:
        domain_name: Target domain display name (required).
        user_id:     OCI User OCID.
    """
    d = _resolve_domain(domain_name)
    if not d:
        return {"error": f"Domain '{domain_name}' not found."}
    try:
        patch_body = oci.identity_domains.models.PatchOp(
            schemas=["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            operations=[oci.identity_domains.models.Operations(
                op=oci.identity_domains.models.Operations.OP_REPLACE,
                path="active", value=True,
            )],
        )
        resp = d.client.patch_user(user_id=user_id, patch_op=patch_body)
        log.info("Activated user %s in domain '%s'", user_id, d.display_name)
        return {"status": "activated", "user": _user_to_dict(resp.data, d)}
    except oci.exceptions.ServiceError as e:
        return {"error": str(e), "status": e.status, "code": e.code}


# ── delete_user ──────────────────────────────────────────────────────────────

@mcp.tool()
def delete_user(domain_name: str, user_id: str, force: bool = False) -> dict:
    """
    Permanently delete a user from a specific domain.

    Args:
        domain_name: Target domain display name (required).
        user_id:     OCI User OCID.
        force:       Must be True to confirm deletion (safety gate).
    """
    if not force:
        return {"error": "Set force=True to confirm permanent deletion. This cannot be undone."}
    d = _resolve_domain(domain_name)
    if not d:
        return {"error": f"Domain '{domain_name}' not found."}
    try:
        d.client.delete_user(user_id=user_id)
        log.info("Deleted user %s from domain '%s'", user_id, d.display_name)
        return {
            "status":       "deleted",
            "user_id":      user_id,
            "domain_name":  d.display_name,
            "tenancy_name": d.tenancy_name,
        }
    except oci.exceptions.ServiceError as e:
        return {"error": str(e), "status": e.status, "code": e.code}


# ── update_user ──────────────────────────────────────────────────────────────

@mcp.tool()
def update_user(
    domain_name: str,
    user_id: str,
    family_name: str = "",
    given_name: str = "",
    email: str = "",
    department: str = "",
) -> dict:
    """
    Update a user's attributes in a specific domain.

    Args:
        domain_name: Target domain display name (required).
        user_id:     OCI User OCID.
        family_name: New last name (empty = keep current).
        given_name:  New first name (empty = keep current).
        email:       New primary email (empty = keep current).
        department:  New department (empty = keep current).
    """
    d = _resolve_domain(domain_name)
    if not d:
        return {"error": f"Domain '{domain_name}' not found."}
    try:
        operations = []
        if family_name or given_name:
            current = d.client.get_user(user_id=user_id, attribute_sets=["all"]).data
            new_fn  = family_name or (current.name.family_name if current.name else "")
            new_gn  = given_name  or (current.name.given_name  if current.name else "")
            operations.append(oci.identity_domains.models.Operations(
                op=oci.identity_domains.models.Operations.OP_REPLACE,
                path="name",
                value={"familyName": new_fn, "givenName": new_gn,
                       "formatted": f"{new_gn} {new_fn}"},
            ))
        if email:
            operations.append(oci.identity_domains.models.Operations(
                op=oci.identity_domains.models.Operations.OP_REPLACE,
                path='emails[type eq "work"].value',
                value=email,
            ))
        if department:
            operations.append(oci.identity_domains.models.Operations(
                op=oci.identity_domains.models.Operations.OP_REPLACE,
                path="urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department",
                value=department,
            ))
        if not operations:
            return {"error": "No update fields provided."}

        patch_body = oci.identity_domains.models.PatchOp(
            schemas=["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            operations=operations,
        )
        resp = d.client.patch_user(user_id=user_id, patch_op=patch_body)
        log.info("Updated user %s in domain '%s'", user_id, d.display_name)
        return {"status": "updated", "user": _user_to_dict(resp.data, d)}
    except oci.exceptions.ServiceError as e:
        return {"error": str(e), "status": e.status, "code": e.code}


# ── list_groups ──────────────────────────────────────────────────────────────

@mcp.tool()
def list_groups(
    filter_str: str = "",
    domain_name: str = "",
    count: int = 100,
) -> dict:
    """
    List groups across ALL domains, or restrict to one domain.

    Args:
        filter_str:  SCIM filter, e.g. 'displayName sw "Admin"'.
        domain_name: If given, query only this domain.
        count:       Max results per domain (default 100).
    """
    if domain_name:
        d = _resolve_domain(domain_name)
        if not d:
            return {"error": f"Domain '{domain_name}' not found."}
        targets = [d]
    else:
        targets = _all_domains()

    all_groups: list[dict] = []
    errors: list[str] = []

    for d in targets:
        try:
            kwargs: dict = {"attribute_sets": ["all"], "count": min(count, 1000)}
            if filter_str:
                kwargs["filter"] = filter_str
            resp = d.client.list_groups(**kwargs)
            for g in (resp.data.resources or []):
                all_groups.append(_group_to_dict(g, d))
        except oci.exceptions.ServiceError as e:
            errors.append(f"{d.display_name}: {e}")

    result: dict = {
        "total_results":   len(all_groups),
        "domains_queried": [d.display_name for d in targets],
        "groups":          all_groups,
    }
    if errors:
        result["errors"] = errors
    return result


# ── assign_group ─────────────────────────────────────────────────────────────

@mcp.tool()
def assign_group(domain_name: str, user_id: str, group_id: str) -> dict:
    """
    Add a user to a group within a specific domain.

    Args:
        domain_name: Target domain display name (required).
        user_id:     OCI User OCID.
        group_id:    OCI Group OCID.
    """
    d = _resolve_domain(domain_name)
    if not d:
        return {"error": f"Domain '{domain_name}' not found."}
    try:
        patch_body = oci.identity_domains.models.PatchOp(
            schemas=["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            operations=[oci.identity_domains.models.Operations(
                op=oci.identity_domains.models.Operations.OP_ADD,
                path="members",
                value=[{"value": user_id}],
            )],
        )
        d.client.patch_group(group_id=group_id, patch_op=patch_body)
        log.info("Assigned user %s to group %s in domain '%s'",
                 user_id, group_id, d.display_name)
        return {
            "status":       "assigned",
            "user_id":      user_id,
            "group_id":     group_id,
            "domain_name":  d.display_name,
            "tenancy_name": d.tenancy_name,
        }
    except oci.exceptions.ServiceError as e:
        return {"error": str(e), "status": e.status, "code": e.code}


# ── remove_group ─────────────────────────────────────────────────────────────

@mcp.tool()
def remove_group(domain_name: str, user_id: str, group_id: str) -> dict:
    """
    Remove a user from a group within a specific domain.

    Args:
        domain_name: Target domain display name (required).
        user_id:     OCI User OCID.
        group_id:    OCI Group OCID.
    """
    d = _resolve_domain(domain_name)
    if not d:
        return {"error": f"Domain '{domain_name}' not found."}
    try:
        patch_body = oci.identity_domains.models.PatchOp(
            schemas=["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            operations=[oci.identity_domains.models.Operations(
                op=oci.identity_domains.models.Operations.OP_REMOVE,
                path=f'members[value eq "{user_id}"]',
            )],
        )
        d.client.patch_group(group_id=group_id, patch_op=patch_body)
        log.info("Removed user %s from group %s in domain '%s'",
                 user_id, group_id, d.display_name)
        return {
            "status":       "removed",
            "user_id":      user_id,
            "group_id":     group_id,
            "domain_name":  d.display_name,
            "tenancy_name": d.tenancy_name,
        }
    except oci.exceptions.ServiceError as e:
        return {"error": str(e), "status": e.status, "code": e.code}


# ── get_user_groups ──────────────────────────────────────────────────────────

@mcp.tool()
def get_user_groups(domain_name: str, user_id: str) -> dict:
    """
    List all groups a user belongs to within a specific domain.

    Args:
        domain_name: Target domain display name (required).
        user_id:     OCI User OCID.
    """
    d = _resolve_domain(domain_name)
    if not d:
        return {"error": f"Domain '{domain_name}' not found."}
    try:
        resp = d.client.get_user(user_id=user_id, attribute_sets=["groups"])
        user = resp.data
        groups = []
        if hasattr(user, "groups") and user.groups:
            groups = [{"id": g.value, "display": g.display} for g in user.groups]
        return {
            "user_id":      user_id,
            "user_name":    user.user_name,
            "groups":       groups,
            "domain_name":  d.display_name,
            "tenancy_name": d.tenancy_name,
        }
    except oci.exceptions.ServiceError as e:
        return {"error": str(e), "status": e.status, "code": e.code}


# ─────────────────────────────────────────────
# ENTRY POINT
# ─────────────────────────────────────────────
if __name__ == "__main__":
    args = parse_args()
    logging.getLogger().setLevel(args.log_level)

    log.info("Starting OCI IAM Domain Manager MCP Server (multi-domain edition)")
    log.info("OCI config: %s  profile: %s", args.oci_config, args.oci_profile)

    discover_domains(args.oci_config, args.oci_profile, args.compartment_id)

    # host and port live on mcp.settings in the official MCP SDK (mcp[cli]).
    # Setting them here before run() works across all SDK versions.
    mcp.settings.host = args.host
    mcp.settings.port = args.port

    log.info("Listening on http://%s:%d/sse", args.host, args.port)
    mcp.run(transport="sse")
