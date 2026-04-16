#!/usr/bin/env python3
"""
MCP Server 1 — OCI IAM Domain Manager
======================================
Exposes OCI Identity Domain user management as MCP tools over HTTP (SSE).

Start:
    python mcp_iam_domain.py \
        --oci-config ~/.oci/config \
        --oci-profile DEFAULT \
        --host 0.0.0.0 \
        --port 8001

Tools exposed:
    list_users          — list users in the IAM domain (with optional filter)
    get_user            — get a single user by ID or username
    create_user         — create a new user
    deactivate_user     — deactivate (disable) a user account
    activate_user       — re-activate a previously deactivated user
    delete_user         — permanently delete a user
    list_groups         — list all groups in the domain
    assign_group        — add a user to a group
    remove_group        — remove a user from a group
    get_user_groups     — list groups a user belongs to
    update_user         — update user attributes (name, email, department)
"""

import argparse
import json
import logging
import sys
from typing import Any

import oci
from mcp.server.fastmcp import FastMCP
from mcp import types

# ─────────────────────────────────────────────
# ARGUMENT PARSING
# ─────────────────────────────────────────────
def parse_args():
    parser = argparse.ArgumentParser(description="OCI IAM Domain Manager MCP Server")
    parser.add_argument("--oci-config",   default="~/.oci/config",
                        help="Path to OCI config file (default: ~/.oci/config)")
    parser.add_argument("--oci-profile",  default="DEFAULT",
                        help="OCI config profile name (default: DEFAULT)")
    parser.add_argument("--host",         default="0.0.0.0",
                        help="Host to bind (default: 0.0.0.0)")
    parser.add_argument("--port",         type=int, default=8001,
                        help="Port to listen on (default: 8001)")
    parser.add_argument("--log-level",    default="INFO",
                        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
                        help="Logging level")
    return parser.parse_args()


# ─────────────────────────────────────────────
# GLOBALS (populated after arg parse)
# ─────────────────────────────────────────────
identity_client: oci.identity_domains.IdentityDomainsClient = None
domain_url: str = ""

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [MCP-IAM-DOMAIN] %(levelname)s — %(message)s"
)
log = logging.getLogger(__name__)


# ─────────────────────────────────────────────
# OCI CLIENT FACTORY
# ─────────────────────────────────────────────
def build_client(config_path: str, profile: str) -> tuple[oci.identity_domains.IdentityDomainsClient, str]:
    """
    Build an OCI IdentityDomains client.
    The domain_url must be the endpoint for your Identity Domain, e.g.:
        https://idcs-<hash>.identity.oraclecloud.com
    It is read from the [profile] section under key 'domain_url'.
    """
    config = oci.config.from_file(file_location=config_path, profile_name=profile)
    oci.config.validate_config(config)

    # The Identity Domains API requires the domain endpoint, not the generic IAM endpoint.
    # Expect the config profile to contain: domain_url = https://idcs-xxx.identity.oraclecloud.com
    d_url = config.get("domain_url", "")
    if not d_url:
        raise ValueError(
            f"Config profile [{profile}] in {config_path} must contain a 'domain_url' key "
            "pointing to your Identity Domain endpoint, e.g.:\n"
            "  domain_url = https://idcs-<hash>.identity.oraclecloud.com"
        )

    client = oci.identity_domains.IdentityDomainsClient(config, service_endpoint=d_url)
    log.info("OCI IdentityDomainsClient initialised. Domain: %s", d_url)
    return client, d_url


# ─────────────────────────────────────────────
# HELPERS
# ─────────────────────────────────────────────
def _user_to_dict(user) -> dict:
    """Flatten an OCI IdentityDomains User object to a plain dict."""
    groups = []
    if hasattr(user, "groups") and user.groups:
        groups = [{"id": g.value, "display": g.display} for g in user.groups]

    emails = []
    if hasattr(user, "emails") and user.emails:
        emails = [{"value": e.value, "type": e.type, "primary": e.primary} for e in user.emails]

    dept = ""
    if hasattr(user, "urn_ietf_params_scim_schemas_extension_enterprise_2_0_user") and \
       user.urn_ietf_params_scim_schemas_extension_enterprise_2_0_user:
        dept = getattr(
            user.urn_ietf_params_scim_schemas_extension_enterprise_2_0_user,
            "department", ""
        ) or ""

    return {
        "id":           user.id,
        "user_name":    user.user_name,
        "display_name": getattr(user, "display_name", ""),
        "active":       getattr(user, "active", None),
        "emails":       emails,
        "groups":       groups,
        "department":   dept,
        "meta":         {
            "created":      str(user.meta.created)      if user.meta and user.meta.created      else None,
            "last_modified": str(user.meta.last_modified) if user.meta and user.meta.last_modified else None,
        },
    }


def _group_to_dict(group) -> dict:
    members = []
    if hasattr(group, "members") and group.members:
        members = [{"id": m.value, "display": m.display} for m in group.members]
    return {
        "id":           group.id,
        "display_name": group.display_name,
        "member_count": len(members),
        "members":      members,
    }


# ─────────────────────────────────────────────
# MCP SERVER
# ─────────────────────────────────────────────
mcp = FastMCP(
    name="oci-iam-domain-manager",
    description="Manage OCI Identity Domain users and groups via SCIM/REST API",
)


@mcp.tool()
def list_users(
    filter_str: str = "",
    start_index: int = 1,
    count: int = 50,
) -> dict:
    """
    List users in the OCI Identity Domain.

    Args:
        filter_str:  SCIM filter string, e.g. 'userName sw "anders"' or 'active eq true'
        start_index: 1-based pagination start (default 1)
        count:       max results per page (default 50, max 1000)

    Returns:
        dict with 'total_results', 'start_index', 'items_per_page', 'users' list
    """
    kwargs = {
        "attribute_sets": ["all"],
        "start_index":    start_index,
        "count":          min(count, 1000),
    }
    if filter_str:
        kwargs["filter"] = filter_str

    try:
        resp = identity_client.list_users(**kwargs)
        users = [_user_to_dict(u) for u in (resp.data.resources or [])]
        return {
            "total_results": resp.data.total_results,
            "start_index":   resp.data.start_index,
            "items_per_page": resp.data.items_per_page,
            "users":         users,
        }
    except oci.exceptions.ServiceError as e:
        return {"error": str(e), "status": e.status, "code": e.code}


@mcp.tool()
def get_user(user_id: str = "", user_name: str = "") -> dict:
    """
    Retrieve a single user by their OCI OCID or by username.

    Args:
        user_id:   OCI User OCID (preferred if known)
        user_name: Username to look up (used if user_id is empty)

    Returns:
        User dict or error
    """
    try:
        if user_id:
            resp = identity_client.get_user(user_id=user_id, attribute_sets=["all"])
            return _user_to_dict(resp.data)
        elif user_name:
            resp = identity_client.list_users(
                filter=f'userName eq "{user_name}"',
                attribute_sets=["all"],
                count=1,
            )
            resources = resp.data.resources or []
            if not resources:
                return {"error": f"No user found with userName '{user_name}'"}
            return _user_to_dict(resources[0])
        else:
            return {"error": "Provide either user_id or user_name"}
    except oci.exceptions.ServiceError as e:
        return {"error": str(e), "status": e.status, "code": e.code}


@mcp.tool()
def create_user(
    user_name: str,
    family_name: str,
    given_name: str,
    email: str,
    department: str = "",
    groups: list[str] | None = None,
) -> dict:
    """
    Create a new user in the OCI Identity Domain.

    Args:
        user_name:    Unique username (e.g. 'anders.bakke')
        family_name:  Last name
        given_name:   First name
        email:        Primary email address
        department:   Department name (optional)
        groups:       List of group display names to assign (optional)

    Returns:
        Created user dict or error
    """
    try:
        # Resolve group OCIDs from display names
        group_refs = []
        if groups:
            for gname in groups:
                gresp = identity_client.list_groups(
                    filter=f'displayName eq "{gname}"', count=1
                )
                gresources = gresp.data.resources or []
                if gresources:
                    group_refs.append(
                        oci.identity_domains.models.UserGroups(
                            value=gresources[0].id,
                            display=gresources[0].display_name,
                        )
                    )
                else:
                    log.warning("Group not found: %s — skipping", gname)

        enterprise_ext = None
        if department:
            enterprise_ext = oci.identity_domains.models.ExtensionEnterpriseUser(
                department=department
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
            emails=[
                oci.identity_domains.models.UserEmails(
                    value=email,
                    type="work",
                    primary=True,
                )
            ],
            groups=group_refs if group_refs else None,
            urn_ietf_params_scim_schemas_extension_enterprise_2_0_user=enterprise_ext,
        )

        resp = identity_client.create_user(user=user_body, attribute_sets=["all"])
        log.info("Created user: %s", user_name)
        return {"status": "created", "user": _user_to_dict(resp.data)}

    except oci.exceptions.ServiceError as e:
        return {"error": str(e), "status": e.status, "code": e.code}


@mcp.tool()
def deactivate_user(user_id: str) -> dict:
    """
    Deactivate (disable) a user in the OCI Identity Domain.

    Args:
        user_id: OCI User OCID

    Returns:
        Updated user dict or error
    """
    try:
        patch_body = oci.identity_domains.models.PatchOp(
            schemas=["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            operations=[
                oci.identity_domains.models.Operations(
                    op=oci.identity_domains.models.Operations.OP_REPLACE,
                    path="active",
                    value=False,
                )
            ],
        )
        resp = identity_client.patch_user(user_id=user_id, patch_op=patch_body)
        log.info("Deactivated user: %s", user_id)
        return {"status": "deactivated", "user": _user_to_dict(resp.data)}
    except oci.exceptions.ServiceError as e:
        return {"error": str(e), "status": e.status, "code": e.code}


@mcp.tool()
def activate_user(user_id: str) -> dict:
    """
    Re-activate a previously deactivated user.

    Args:
        user_id: OCI User OCID

    Returns:
        Updated user dict or error
    """
    try:
        patch_body = oci.identity_domains.models.PatchOp(
            schemas=["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            operations=[
                oci.identity_domains.models.Operations(
                    op=oci.identity_domains.models.Operations.OP_REPLACE,
                    path="active",
                    value=True,
                )
            ],
        )
        resp = identity_client.patch_user(user_id=user_id, patch_op=patch_body)
        log.info("Activated user: %s", user_id)
        return {"status": "activated", "user": _user_to_dict(resp.data)}
    except oci.exceptions.ServiceError as e:
        return {"error": str(e), "status": e.status, "code": e.code}


@mcp.tool()
def delete_user(user_id: str, force: bool = False) -> dict:
    """
    Permanently delete a user from the OCI Identity Domain.

    Args:
        user_id: OCI User OCID
        force:   Must be True to confirm deletion (safety gate)

    Returns:
        Confirmation dict or error
    """
    if not force:
        return {
            "error": "Set force=True to confirm permanent deletion. This cannot be undone."
        }
    try:
        identity_client.delete_user(user_id=user_id)
        log.info("Deleted user: %s", user_id)
        return {"status": "deleted", "user_id": user_id}
    except oci.exceptions.ServiceError as e:
        return {"error": str(e), "status": e.status, "code": e.code}


@mcp.tool()
def update_user(
    user_id: str,
    family_name: str = "",
    given_name: str = "",
    email: str = "",
    department: str = "",
) -> dict:
    """
    Update a user's attributes.

    Args:
        user_id:     OCI User OCID
        family_name: New last name (leave empty to keep current)
        given_name:  New first name (leave empty to keep current)
        email:       New primary email (leave empty to keep current)
        department:  New department (leave empty to keep current)

    Returns:
        Updated user dict or error
    """
    try:
        operations = []
        if family_name or given_name:
            # Fetch current name first
            current = identity_client.get_user(user_id=user_id, attribute_sets=["all"]).data
            new_fn = family_name or (current.name.family_name if current.name else "")
            new_gn = given_name  or (current.name.given_name  if current.name else "")
            operations.append(oci.identity_domains.models.Operations(
                op=oci.identity_domains.models.Operations.OP_REPLACE,
                path="name",
                value={"familyName": new_fn, "givenName": new_gn, "formatted": f"{new_gn} {new_fn}"},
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
                path='urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department',
                value=department,
            ))

        if not operations:
            return {"error": "No update fields provided"}

        patch_body = oci.identity_domains.models.PatchOp(
            schemas=["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            operations=operations,
        )
        resp = identity_client.patch_user(user_id=user_id, patch_op=patch_body)
        log.info("Updated user: %s", user_id)
        return {"status": "updated", "user": _user_to_dict(resp.data)}
    except oci.exceptions.ServiceError as e:
        return {"error": str(e), "status": e.status, "code": e.code}


@mcp.tool()
def list_groups(filter_str: str = "", count: int = 100) -> dict:
    """
    List groups in the OCI Identity Domain.

    Args:
        filter_str: SCIM filter, e.g. 'displayName sw "Admin"'
        count:      Max results (default 100)

    Returns:
        dict with 'total_results' and 'groups' list
    """
    try:
        kwargs = {"attribute_sets": ["all"], "count": min(count, 1000)}
        if filter_str:
            kwargs["filter"] = filter_str
        resp = identity_client.list_groups(**kwargs)
        groups = [_group_to_dict(g) for g in (resp.data.resources or [])]
        return {"total_results": resp.data.total_results, "groups": groups}
    except oci.exceptions.ServiceError as e:
        return {"error": str(e), "status": e.status, "code": e.code}


@mcp.tool()
def assign_group(user_id: str, group_id: str) -> dict:
    """
    Add a user to a group.

    Args:
        user_id:  OCI User OCID
        group_id: OCI Group OCID

    Returns:
        Confirmation or error
    """
    try:
        patch_body = oci.identity_domains.models.PatchOp(
            schemas=["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            operations=[
                oci.identity_domains.models.Operations(
                    op=oci.identity_domains.models.Operations.OP_ADD,
                    path="members",
                    value=[{"value": user_id}],
                )
            ],
        )
        identity_client.patch_group(group_id=group_id, patch_op=patch_body)
        log.info("Assigned user %s to group %s", user_id, group_id)
        return {"status": "assigned", "user_id": user_id, "group_id": group_id}
    except oci.exceptions.ServiceError as e:
        return {"error": str(e), "status": e.status, "code": e.code}


@mcp.tool()
def remove_group(user_id: str, group_id: str) -> dict:
    """
    Remove a user from a group.

    Args:
        user_id:  OCI User OCID
        group_id: OCI Group OCID

    Returns:
        Confirmation or error
    """
    try:
        patch_body = oci.identity_domains.models.PatchOp(
            schemas=["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            operations=[
                oci.identity_domains.models.Operations(
                    op=oci.identity_domains.models.Operations.OP_REMOVE,
                    path=f'members[value eq "{user_id}"]',
                )
            ],
        )
        identity_client.patch_group(group_id=group_id, patch_op=patch_body)
        log.info("Removed user %s from group %s", user_id, group_id)
        return {"status": "removed", "user_id": user_id, "group_id": group_id}
    except oci.exceptions.ServiceError as e:
        return {"error": str(e), "status": e.status, "code": e.code}


@mcp.tool()
def get_user_groups(user_id: str) -> dict:
    """
    List all groups that a user is a member of.

    Args:
        user_id: OCI User OCID

    Returns:
        dict with 'user_id' and 'groups' list
    """
    try:
        resp = identity_client.get_user(user_id=user_id, attribute_sets=["groups"])
        user = resp.data
        groups = []
        if hasattr(user, "groups") and user.groups:
            groups = [{"id": g.value, "display": g.display} for g in user.groups]
        return {"user_id": user_id, "user_name": user.user_name, "groups": groups}
    except oci.exceptions.ServiceError as e:
        return {"error": str(e), "status": e.status, "code": e.code}


# ─────────────────────────────────────────────
# ENTRY POINT
# ─────────────────────────────────────────────
if __name__ == "__main__":
    args = parse_args()
    logging.getLogger().setLevel(args.log_level)

    log.info("Starting OCI IAM Domain Manager MCP Server")
    log.info("OCI config: %s  profile: %s", args.oci_config, args.oci_profile)
    log.info("Listening on http://%s:%d", args.host, args.port)

    try:
        identity_client, domain_url = build_client(args.oci_config, args.oci_profile)
    except Exception as e:
        log.error("Failed to initialise OCI client: %s", e)
        sys.exit(1)

    # Run with SSE transport (HTTP) for agent connectivity
    mcp.run(transport="sse", host=args.host, port=args.port)
