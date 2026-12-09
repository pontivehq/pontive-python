"""
The MCP Python SDK's token verifier, over a :class:`~pontive.ResourceServer`::

    from mcp.server.mcpserver import Context, MCPServer  # FastMCP in mcp 1.x
    from pontive import ResourceServer
    from pontive.mcp import TokenVerifier, auth_settings, require_tool

    rs = ResourceServer(
        issuer="https://acme.auth.us.pontive.app",
        resource="https://mcp.acme.com/mcp",
        metadata_fetch=MetadataFetch(api_id="api_…", credential=secret_key, management_url="https://api.us.pontive.com"),
        secret_key=secret_key,  # for approval gates; default PONTIVE_SECRET_KEY
    )
    server = MCPServer("acme-files", token_verifier=TokenVerifier(rs), auth=auth_settings(rs, scopes=["files:read"]))

    @server.tool()
    async def write_file(path: str, content: str, ctx: Context) -> str:
        # Per-tool scopes (pontive-spec 44 §12), and the approval gate (51 §10.2).
        principal = await require_tool(rs, ctx, "write_file", {"path": path, "content": content})
        ...

The SDK serves the protected resource metadata and answers ``401``/``403``
itself; the verifier checks the token as the resource server does.

**Approval gates.** A tool whose scope is in the token's ``approval_scopes``
needs a person's approval. :func:`require_tool` makes the action check; while
approval is required it asks a client that declared URL-mode elicitation to
open the approval page (``elicitation/create``, ``mode: "url"``), then checks
once more. Otherwise the tool's result is an error naming the approval URL,
and the caller retries the tool once approved.
"""

from __future__ import annotations

import importlib
from collections.abc import Mapping, Sequence
from typing import Any

from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.provider import AccessToken
from mcp.server.auth.settings import AuthSettings
from pydantic import Field

from .errors import ApprovalRequiredError, ApprovalUnavailableError, BearerError
from .resource_server import Principal, ResourceServer

__all__ = ["PontiveAccessToken", "TokenVerifier", "auth_settings", "current_principal", "require_tool"]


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


def _tool_error(message: str) -> Exception:
    """The MCP SDK's ``ToolError``, which the SDK answers as an ``isError`` tool result carrying ``message``."""
    for module in ("mcp.server.mcpserver.exceptions", "mcp.server.fastmcp.exceptions"):
        try:
            cls = importlib.import_module(module).ToolError
        except (ImportError, AttributeError):
            continue
        if isinstance(cls, type) and issubclass(cls, Exception):
            return cls(message)
    return RuntimeError(message)


def _url_elicitation(ctx: Any) -> Any:
    """The session, when the client declared URL-mode elicitation and the SDK can send it; else None."""
    session = getattr(ctx, "session", None)
    if session is None or not callable(getattr(session, "elicit_url", None)):
        return None
    capabilities = getattr(session, "client_capabilities", None)
    if capabilities is None:
        capabilities = getattr(getattr(session, "client_params", None), "capabilities", None)
    elicitation = getattr(capabilities, "elicitation", None)
    return session if getattr(elicitation, "url", None) is not None else None


async def _elicit(ctx: Any, err: ApprovalRequiredError) -> bool:
    """Asks the client to open the approval page; True once it accepted."""
    session = _url_elicitation(ctx)
    if session is None or not err.approval_url or not err.request_id or err.reason != "approval_required":
        return False
    try:
        result = await session.elicit_url(
            message="This call needs a person's approval. Open the page to approve or deny it.",
            url=err.approval_url,
            elicitation_id=err.request_id,
            related_request_id=getattr(ctx, "request_id", None),
        )
    except Exception:
        # No back channel, or the client failed: fall back to the tool error.
        return False
    return getattr(result, "action", None) == "accept"


def _approval_text(err: ApprovalRequiredError) -> str:
    if isinstance(err, ApprovalUnavailableError):
        return f"This call needs a person's approval, which this server cannot ask for: {err}"
    if err.reason in ("approval_denied", "approval_expired"):
        verb = "denied" if err.reason == "approval_denied" else "expired before anyone decided"
        return f"The approval for this call was {verb}. Calling the tool again asks again."
    if err.reason != "approval_required":
        wait = f" Try again in {err.retry_after} seconds." if err.retry_after is not None else ""
        return f"This call needs a person's approval, which cannot be asked for now ({err.reason}).{wait}"
    text = "This call needs a person's approval. Call the tool again once it is approved."
    return f"{text}\nApprove it at: {err.approval_url}" if err.approval_url else text


async def require_tool(
    rs: ResourceServer, ctx: Any, name: str, arguments: Mapping[str, Any] | None = None
) -> Principal:
    """
    Inside a tool handler: the verified principal, once it may call ``name``
    with ``arguments``. Raises the MCP SDK's ``ToolError`` otherwise, which
    the client sees as the tool's error result.

    - Per-tool scopes (pontive-spec 44 §12), as :meth:`ResourceServer.aauthorize_tool`.
    - The approval gate (51 §10.2): a gated tool makes an action check with the
      digest of ``arguments``. While approval is required and the client
      declared URL-mode elicitation, it sends ``elicitation/create`` with the
      approval URL, waits for the answer, and checks once more. Otherwise the
      error names the approval URL.

    ``ctx`` is the tool's MCP ``Context``. Pass the arguments the tool acts on:
    they are what a one-call approval is bound to.
    """
    principal = current_principal()
    if principal is None:
        raise _tool_error("No verified caller: the server needs pontive.mcp.TokenVerifier.")
    try:
        await rs.aauthorize_tool(principal, name, arguments)
        return principal
    except BearerError as err:
        raise _tool_error(err.description) from None
    except ApprovalRequiredError as err:
        first = err
    if await _elicit(ctx, first):
        try:
            await rs.aauthorize_tool(principal, name, arguments, approval_request_id=first.request_id)
            return principal
        except BearerError as err:
            raise _tool_error(err.description) from None
        except ApprovalRequiredError as again:
            first = again
    raise _tool_error(_approval_text(first)) from None
