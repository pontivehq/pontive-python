"""The organization a session acts in, and the route that moves it."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlencode

from ._util import string_list

#: The route, under ``base_path``, that moves a session to another organization.
SWITCH_ORGANIZATION_ROUTE = "switch-organization"

#: Why a switch did not happen, on the return path: ``not_a_member`` when the user cannot act there.
ORGANIZATION_ERROR_PARAM = "organization_error"


@dataclass(frozen=True)
class Organization:
    """
    The organization a session acts in, as its access token states it. Roles
    and permissions are the user's effective ones there, which the auth server
    resolves afresh on every refresh. There is no single "role": check for the
    one you need.
    """

    id: str
    roles: tuple[str, ...]
    permissions: tuple[str, ...]


def organization_from_claims(claims: Mapping[str, Any]) -> Organization | None:
    """The organization in a set of access-token claims, or None."""
    org_id = claims.get("org_id")
    if not isinstance(org_id, str) or not org_id:
        return None
    return Organization(
        id=org_id,
        roles=tuple(string_list(claims.get("roles"))),
        permissions=tuple(string_list(claims.get("permissions"))),
    )


def switch_organization_path(base_path: str, organization_id: str, return_to: str = "/") -> str:
    """The path a browser is sent to, on this app, to switch organization and then land on ``return_to``."""
    query = urlencode({"organization_id": organization_id, "returnTo": return_to})
    return f"{base_path.rstrip('/')}/{SWITCH_ORGANIZATION_ROUTE}?{query}"
