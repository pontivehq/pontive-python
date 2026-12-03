"""
The MCP Python SDK's token verifier, over a :class:`~pontive.ResourceServer`::

    from mcp.server.mcpserver import MCPServer  # FastMCP in mcp 1.x
    from pontive import ResourceServer
    from pontive.mcp import TokenVerifier, auth_settings, current_principal

    rs = ResourceServer(issuer="https://acme.auth.us.pontive.app", resource="https://mcp.acme.com/mcp")
    server = MCPServer("acme-files", token_verifier=TokenVerifier(rs), auth=auth_settings(rs, scopes=["files:read"]))

    @server.tool()
    async def read_file(path: str) -> str:
        principal = current_principal()
        await rs.aauthorize_tool(principal, "read_file")  # per-tool scopes, pontive-spec 44 §12
        ...

The SDK serves the protected resource metadata and answers ``401``/``403``
itself; the verifier checks the token as the resource server does.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.provider import AccessToken
from mcp.server.auth.settings import AuthSettings
from pydantic import Field

from .errors import BearerError
from .resource_server import Principal, ResourceServer

__all__ = ["PontiveAccessToken", "TokenVerifier", "auth_settings", "current_principal"]


class PontiveAccessToken(AccessToken):
    """The SDK's ``AccessToken``, carrying the verified :class:`~pontive.Principal`."""

    principal: Any = Field(default=None, exclude=True)


class TokenVerifier:
    """
    The MCP SDK's ``TokenVerifier``: a valid Pontive access token for ``rs``
    becomes an ``AccessToken`` with the principal on it; anything else is
    None, which the SDK answers with a ``401``. Required scopes belong in
    :func:`auth_settings`, so a missing one is the SDK's ``403``.
    """

    def __init__(self, rs: ResourceServer) -> None:
        self.rs = rs

    async def verify_token(self, token: str) -> AccessToken | None:
        try:
            principal = await self.rs.averify_token(token)
        except BearerError:
            return None
        exp = principal.claims.get("exp")
        fields: dict[str, Any] = {
            "token": token,
            "client_id": principal.client_id,
            "scopes": list(principal.scopes),
            # The SDK compares this with the clock with no leeway of its own.
            "expires_at": int(exp + self.rs.leeway_seconds) if isinstance(exp, (int, float)) else None,
            "resource": self.rs.resource,
            "subject": principal.sub,
            "claims": dict(principal.claims),
            "principal": principal,
        }
        known = PontiveAccessToken.model_fields
        return PontiveAccessToken(**{k: v for k, v in fields.items() if k in known})


def auth_settings(rs: ResourceServer, *, scopes: Sequence[str] | None = None) -> AuthSettings:
    """The SDK's ``AuthSettings`` for ``rs``: its first issuer, its resource, and the scopes every call needs."""
    fields: dict[str, Any] = {
        "issuer_url": rs.issuers[0],
        "resource_server_url": rs.resource,
        "required_scopes": list(scopes) if scopes else None,
    }
    if "validate_token_resource" in AuthSettings.model_fields:
        # The verifier checks the token's audience itself.
        fields["validate_token_resource"] = False
    return AuthSettings(**fields)


def current_principal() -> Principal | None:
    """The principal the verifier attached, inside a tool or resource handler."""
    token = get_access_token()
    principal = getattr(token, "principal", None)
    return principal if isinstance(principal, Principal) else None
