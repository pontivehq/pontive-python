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

**Paid tools** (pontive-spec 56 §6.2). A per-tool map, beside the tool-scope
map, decides each paid tool's call before it runs, in one request: may the
caller do it, and is it paid for::

    from pontive import ResourceRef
    from pontive.management import AsyncPontive
    from pontive.mcp import ToolDecision, ToolDecisions, report_usage

    client = AsyncPontive()  # a key with the decision role
    paid = ToolDecisions(client.transactions, {
        "pay_invoice": ToolDecision(
            permission="invoice_pay",
            resource=lambda args: ResourceRef("invoice", args["invoice_id"]),
            feature="ai_credits", quantity=12,
        ),
        "summarize": ToolDecision(  # priced after it runs: held, then settled
            permission="doc_read",
            resource=lambda args: ResourceRef("doc", args["doc_id"]),
            lines=[{"feature": "llm_output_tokens", "quantity": 4000, "estimated": True}],
        ),
    })

    @server.tool()
    @paid
    async def summarize(doc_id: str, ctx: Context) -> str:
        answer = await model(doc_id)
        report_usage([{"feature": "llm_output_tokens", "quantity": answer.output_tokens}])
        return answer.text

A held tool that returns without :func:`report_usage` is settled at its
held lines, the worst case, as soon as it returns, not left to expire at
them while they block the balance; one that raises, or returns an error
result, releases its hold.

The call a decision pays for is the tool's name and its arguments as sent,
whose digest it sends as ``call_digest``. The transaction id is the map's,
else the call's ``idempotency_key`` argument when it is a string, else
``{h}:{id}``, ``h`` the first 32 lowercase hex characters of the SHA-256 of
the ``Mcp-Session-Id`` and ``id`` the request id, stable across the
transport's retries of one call (pontive-spec 56 §6.2, 58 §12 finding 3;
:func:`~pontive.management.session_transaction_id`). The session id is hashed
whatever its length, since MCP bounds none and a transaction id holds at most
128 characters. A stateless server has no session id, so there a call with
neither is a tool error asking for an ``idempotency_key``: declare one, a
string, in a paid tool's input schema. A key billing will not replay, another
call's or one replayed too late or too often, is a tool error saying the call
was not run and needs a new key. An approval asks the client to open the
approval page, as :func:`require_tool` does; a refusal is the tool's error,
naming the reason and never the explanation.

**Approval gates.** A tool whose scope is in the token's ``approval_scopes``
needs a person's approval. :func:`require_tool` makes the action check; while
approval is required it asks a client that declared URL-mode elicitation to
open the approval page (``elicitation/create``, ``mode: "url"``), then checks
once more. Otherwise the tool's result is an error naming the approval URL,
and the caller retries the tool once approved.

**Provider tokens** (pontive-spec 62 §9). A tool that needs the user's
Google or Slack token gets it from :class:`~pontive.ProviderTokens`, with the
token its call came with. When the user must act first (connect the account,
connect it again, grant a scope, or have the release approved), the token
endpoint answers ``interaction_required`` with a link, raised as
:class:`~pontive.InteractionRequiredError`. :func:`elicit_interaction` asks a
client that declared URL-mode elicitation to open the link, then runs the
tool once more; otherwise the tool's result is an error naming the link
(:func:`interaction_tool_error`)::

    tokens = ProviderTokens(issuer=ISSUER, client_id="sa_…", client_secret=SECRET)  # the API's backend

    @server.tool()
    @elicit_interaction
    async def next_meeting(ctx: Context) -> str:
        principal = await require_tool(rs, ctx, "next_meeting")
        google = await tokens.aget(subject_token=principal.token, app_id="app_…", connection="google")
        ...

The MCP client never sees the provider token: it stays on this server.
"""

from __future__ import annotations

import contextvars
import functools
import importlib
import inspect
import logging
import math
import typing
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, TypeAlias, TypeVar

from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.provider import AccessToken
from mcp.server.auth.settings import AuthSettings
from pydantic import Field

from .approval import ApprovalContext, details_digest
from .authorization import ResourceRef
from .errors import (
    ApprovalRequiredError,
    ApprovalUnavailableError,
    AuthorizationRefusedError,
    BearerError,
    CallerError,
    EntitlementRefusedError,
    InteractionRequiredError,
    TransactionIdRequiredError,
)
from .management import (
    IDEMPOTENCY_KEY_ARGUMENT,
    APIError,
    AsyncDecisionHold,
    AsyncTransactions,
    AuthorizationUnavailableError,
    CustomerUnresolvedError,
    DecisionCall,
    DecisionHoldLine,
    EntitlementUnavailableError,
    IdempotencyKeyExhaustedError,
    IdempotencyKeyReusedError,
    RateLimitError,
    SettleLine,
    tool_transaction_id,
)
from .management._usage import PropertyValue, Quantity
from .resource_server import Principal, ResourceServer

__all__ = [
    "PontiveAccessToken",
    "TokenVerifier",
    "ToolDecision",
    "ToolDecisions",
    "auth_settings",
    "current_principal",
    "elicit_interaction",
    "interaction_tool_error",
    "report_usage",
    "require_tool",
]

_logger = logging.getLogger("pontive")

F = TypeVar("F", bound=Callable[..., Any])
T = TypeVar("T")
#: A value, or a function of the tool's arguments that gives it.
Arg: TypeAlias = "T | Callable[[Mapping[str, Any]], T]"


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
    try:
        session = getattr(ctx, "session", None)
    except ValueError:  # the MCP SDK's Context outside a request
        return None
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
    """A tool error's words for an approval, never the error's own text: why it is unavailable is for the log."""
    if isinstance(err, ApprovalUnavailableError):
        _logger.warning("[pontive] a gated tool call was refused approval_unavailable: %s", err)
        return (
            "This call needs a person's approval, which this server cannot ask for right now (approval_unavailable)."
            " It was not made."
        )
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
    gate = _gate_key(principal, name, arguments)
    passed = _PASSED.get()
    if gate is not None and passed is not None and gate in passed:
        # The same call, run again by elicit_interaction: let through once already, never asked twice.
        return principal
    try:
        await rs.aauthorize_tool(principal, name, arguments)
    except BearerError as err:
        raise _tool_error(err.description) from None
    except ApprovalRequiredError as err:
        first = err
    else:
        return _let_through(principal, gate, passed)
    if await _elicit(ctx, first):
        try:
            await rs.aauthorize_tool(principal, name, arguments, approval_request_id=first.request_id)
            return _let_through(principal, gate, passed)
        except BearerError as err:
            raise _tool_error(err.description) from None
        except ApprovalRequiredError as again:
            first = again
    raise _tool_error(_approval_text(first)) from None


# --- provider tokens (pontive-spec 62 §9) -------------------------------------------------

#: The gates require_tool let a call through, within one elicit_interaction call, so its rerun is not gated again.
_PASSED: contextvars.ContextVar[set[tuple[str, str, str]] | None] = contextvars.ContextVar(
    "pontive_passed_gates", default=None
)


def _gate_key(principal: Principal, name: str, arguments: Mapping[str, Any] | None) -> tuple[str, str, str] | None:
    digest = _digest(arguments or {})
    return (principal.sub or "", name, digest) if digest is not None else None


def _let_through(
    principal: Principal, gate: tuple[str, str, str] | None, passed: set[tuple[str, str, str]] | None
) -> Principal:
    if gate is not None and passed is not None:
        passed.add(gate)
    return principal


def interaction_tool_error(err: InteractionRequiredError) -> Exception:
    """
    The MCP SDK's ``ToolError`` for a provider token the user must act on
    (pontive-spec 62 §9), to raise from a tool that handles
    :class:`~pontive.InteractionRequiredError` itself: which account, what the
    user must do and the link, for the model to tell the user. Never the
    token endpoint's own words.
    """
    return _tool_error(err.tool_error_text())


async def _elicit_interaction(ctx: Any, err: InteractionRequiredError) -> bool:
    """Asks the client to open the interaction's link; True once it accepted."""
    session = _url_elicitation(ctx)
    if session is None or not err.interaction_uri:
        return False
    try:
        result = await session.elicit_url(
            message=err.elicitation_message(),
            url=err.interaction_uri,
            elicitation_id=err.approval_request_id or str(uuid.uuid4()),
            related_request_id=getattr(ctx, "request_id", None),
        )
    except Exception:
        # No back channel, or the client failed: fall back to the tool error.
        return False
    return getattr(result, "action", None) == "accept"


def elicit_interaction(fn: F) -> F:
    """
    A decorator for a tool that gets a user's provider token
    (:class:`~pontive.ProviderTokens`, pontive-spec 62 §9), under
    ``@server.tool()``. When the tool raises
    :class:`~pontive.InteractionRequiredError` (connect the account, connect
    it again, grant a scope, or approve the release) and the client declared
    URL-mode elicitation, the client is sent ``elicitation/create`` with the
    link (``mode: "url"``); once it accepts, the tool runs again, once.
    Otherwise, or when the rerun still needs the user, the tool's result is
    an error naming the link (:func:`interaction_tool_error`). The tool takes
    the MCP ``Context``::

        tokens = ProviderTokens(issuer=ISSUER, client_id="sa_…", client_secret=SECRET)

        @server.tool()
        @paid          # a ToolDecisions map, when the tool is paid: decided once, outside the rerun
        @elicit_interaction
        async def next_meeting(ctx: Context) -> str:
            principal = await require_tool(rs, ctx, "next_meeting")
            google = await tokens.aget(
                subject_token=principal.token, app_id="app_…", connection="google", scopes=[CALENDAR]
            )
            ...

    :func:`require_tool` inside the tool lets the rerun through without
    asking again, so a one-call approval is spent once.
    """
    ctx_name = _context_parameter(fn)
    if ctx_name is None:
        raise ValueError(f"pontive: the tool {fn.__name__!r} takes the MCP Context, to ask the client for input")
    signature = inspect.signature(fn)

    async def run(args: tuple[Any, ...], kwargs: dict[str, Any]) -> Any:
        result = fn(*args, **kwargs)
        return await result if inspect.isawaitable(result) else result

    @functools.wraps(fn)
    async def tool(*args: Any, **kwargs: Any) -> Any:
        ctx = signature.bind(*args, **kwargs).arguments.get(ctx_name)
        reset = _PASSED.set(set())
        try:
            try:
                return await run(args, kwargs)
            except InteractionRequiredError as err:
                first = err
            if await _elicit_interaction(ctx, first):
                try:
                    return await run(args, kwargs)
                except InteractionRequiredError as again:
                    first = again
            raise interaction_tool_error(first) from None
        finally:
            _PASSED.reset(reset)

    return typing.cast("F", tool)


# --- paid tools (pontive-spec 56 §6.2) ---------------------------------------------------


@dataclass(frozen=True)
class ToolDecision:
    """
    How one paid tool is decided: the permission on a resource, and what the
    call pays. ``feature`` (and ``quantity``, default 1) consumes before the
    tool runs; ``lines`` holds the worst case instead, and the tool's
    :func:`report_usage` settles it after, or the held lines are settled when
    it reports none. Any field but ``permission`` and
    ``feature`` may be a function of the tool's arguments.

    A function that raises leaves the tool not run, and its error says
    ``it could not be decided as sent``, or with a
    :class:`~pontive.CallerError`, its message: raise one to tell the caller
    what to change. The error is logged, and no tool result carries its text.
    """

    permission: str
    resource: Arg[ResourceRef | Mapping[str, str]]
    feature: str | None = None
    quantity: Arg[Quantity] | None = None
    lines: Arg[Sequence[DecisionHoldLine]] | None = None
    event_type: str | None = None
    properties: Arg[Mapping[str, PropertyValue]] | None = None
    #: What an approver sees, where an approval rule gates the tool; the arguments are the approved details.
    summary: Arg[str] | None = None
    #: Tested against the token before anything is asked (56 D7).
    scopes: Sequence[str] | None = None
    #: Who pays; default the token's organization's Customer.
    customer_id: Arg[str] | None = None
    hold_ttl: int | None = None
    estimate_margin: Quantity | None = None
    #: The call's transaction id, which wins over the ``idempotency_key`` argument and the session; None or
    #: ``""`` gives none.
    transaction_id: Callable[[Mapping[str, Any]], str | None] | None = None

    def __post_init__(self) -> None:
        if (self.feature is None) == (self.lines is None):
            raise ValueError("pontive: a paid tool takes a feature to consume, or lines to hold, not both")


class _Reported:
    __slots__ = ("lines",)

    def __init__(self) -> None:
        self.lines: list[SettleLine] | None = None


_REPORTED: contextvars.ContextVar[_Reported | None] = contextvars.ContextVar("pontive_reported_usage", default=None)


def report_usage(lines: Sequence[SettleLine]) -> None:
    """
    Inside a held tool of :class:`ToolDecisions`: the call's actual usage,
    which settles its hold once the tool returns. A tool that returns without
    reporting settles the hold at its held lines, the worst case, with a
    warning; one that raises, or returns an error result, releases it.
    """
    reported = _REPORTED.get()
    if reported is None:
        raise RuntimeError("pontive: report_usage is called inside a tool that ToolDecisions holds for")
    reported.lines = list(lines)


def _arg(value: Any, arguments: Mapping[str, Any]) -> Any:
    return value(arguments) if callable(value) else value


def _context_parameter(fn: Callable[..., Any]) -> str | None:
    """The tool's MCP ``Context`` parameter, which the MCP SDK fills by its type."""
    try:
        hints = typing.get_type_hints(fn)
    except Exception:
        hints = {}
    for name, hint in hints.items():
        for cls in (hint, typing.get_origin(hint), *typing.get_args(hint)):
            if isinstance(cls, type) and cls.__name__ == "Context" and cls.__module__.startswith("mcp."):
                return name
    return None


def _is_error(result: object) -> bool:
    """A tool's error result: ``CallToolResult.is_error`` in mcp 2, ``isError`` in mcp 1."""
    return getattr(result, "is_error", None) is True or getattr(result, "isError", None) is True


def _session_id(ctx: Any) -> str | None:
    """The MCP session id, from the request's ``Mcp-Session-Id`` header; None on stdio and stateless HTTP."""
    headers: Any = None
    try:
        headers = getattr(ctx, "headers", None)
        if headers is None:
            headers = getattr(getattr(ctx.request_context, "request", None), "headers", None)
    except (AttributeError, ValueError):
        return None
    value = headers.get("mcp-session-id") if headers is not None else None
    return value if isinstance(value, str) and value else None


def _request_context(ctx: Any) -> Any:
    try:
        return getattr(ctx, "request_context", None)
    except ValueError:  # the MCP SDK's Context outside a request
        return None


def _request_id(ctx: Any) -> str | int | None:
    """The JSON-RPC request id, as sent where the MCP SDK keeps it; None when there is none."""
    request_id = getattr(_request_context(ctx), "request_id", None)
    if isinstance(request_id, (str, int)) and not isinstance(request_id, bool):
        return request_id
    try:
        request_id = getattr(ctx, "request_id", None)
    except ValueError:
        return None
    return request_id if isinstance(request_id, (str, int)) and not isinstance(request_id, bool) else None


def _sent_arguments(ctx: Any, name: str, bound: Mapping[str, Any]) -> Mapping[str, Any]:
    """
    The tool call's arguments as the client sent them, which its ``call_digest``
    and approval are bound to: the MCP SDK's raw params in mcp 2, before
    validation fills in defaults or converts a value. Where the SDK keeps none,
    as mcp 1, the arguments the tool was called with.
    """
    rc = _request_context(ctx)
    params = getattr(rc, "params", None)
    if getattr(rc, "method", None) != "tools/call" or not isinstance(params, Mapping) or params.get("name") != name:
        return bound
    arguments = params.get("arguments")
    if arguments is None:
        return {}
    return arguments if isinstance(arguments, Mapping) else bound


def _digest(details: Mapping[str, Any]) -> str | None:
    """
    The digest a one-call approval binds the tool's arguments by; None for
    arguments it cannot be made of, whose ``call_digest`` refuses the call
    first, saying why.
    """
    try:
        return details_digest(details)
    except (TypeError, ValueError):
        return None


def _transaction_id(entry: ToolDecision, ctx: Any, bound: Mapping[str, Any], sent: Mapping[str, Any]) -> str:
    """The order :func:`~pontive.management.tool_transaction_id` gives: the map's, the argument, the session."""
    mapped = entry.transaction_id(bound) if entry.transaction_id is not None else None
    return tool_transaction_id(mapped, sent, _session_id(ctx), _request_id(ctx))


_AUTHORIZATION_WHY = {
    "subject": "the user does not hold the permission",
    "actor": "the agent does not hold the permission",
    "both": "neither the user nor the agent holds the permission",
    None: "the caller does not hold the permission",
}


def _authorization_why(err: AuthorizationRefusedError) -> str:
    if err.reason == "not_permitted":
        return _AUTHORIZATION_WHY.get(err.refused_side, _AUTHORIZATION_WHY[None])
    if err.reason == "delegation_inactive":
        return "the user's delegation to the agent is no longer active"
    if err.reason == "outside_organization":
        return "the resource is outside the token's organization"
    return f"refused ({err.reason})"


def _entitlement_why(err: EntitlementRefusedError, feature: str | None) -> str:
    """The reason in words, with the limit's use: "limit reached for this agent (496 of 500 ai_credits)"."""
    feature = err.feature or feature or "the feature"
    limit = err.limit or {}
    used = limit.get("used")
    used = "?" if used is None else used
    if err.reason == "actor_limit_reached":
        target = limit.get("target")
        target = target if isinstance(target, Mapping) else {}
        actor_type = target.get("actor_type")
        if isinstance(actor_type, str) and actor_type:
            who = actor_type.replace("_", " ")
        else:
            who = "third-party client" if target.get("type") == "third_party_clients" else "actor"
        measure = limit.get("measure")
        measure = measure if isinstance(measure, Mapping) else {}
        unit = measure.get("feature") or measure.get("pricing_unit") or feature
        return f"limit reached for this {who} ({used} of {limit.get('allowance')} {unit})"
    if err.reason == "allowance_exhausted":
        if err.limit is None:
            return f"allowance used up for {feature}"
        return f"allowance used up ({used} of {limit.get('allowance')} {feature})"
    known = {
        "balance_exhausted": f"the balance for {feature} is used up",
        "budget_reached": f"the budget for {feature} is reached",
        "not_entitled": f"the plan does not include {feature}",
        "access_restricted": f"access to {feature} is restricted",
    }
    return known.get(err.reason, f"refused ({err.reason})")


def _refusal_why(err: BaseException, feature: str | None) -> str | None:
    """The reason in words of each error a paid tool's refusal names; None for any other."""
    if isinstance(err, TransactionIdRequiredError):
        return f"it has no transaction id ({err.code}); call again with an {IDEMPOTENCY_KEY_ARGUMENT} argument"
    if isinstance(err, CallerError):
        return f"it could not be decided: {err.message}" if err.message else _UNDECIDED_AS_SENT
    if isinstance(err, IdempotencyKeyReusedError):
        return (
            "its idempotency key was already used for a different call (idempotency_key_reused); call again with a"
            " new key"
        )
    if isinstance(err, IdempotencyKeyExhaustedError):
        return "its idempotency key can no longer be replayed (idempotency_key_exhausted); call again with a new key"
    if isinstance(err, AuthorizationRefusedError):
        return _authorization_why(err)
    if isinstance(err, BearerError):
        return err.description
    if isinstance(err, EntitlementRefusedError):
        return _entitlement_why(err, feature)
    if isinstance(err, RateLimitError) and err.code in ("consume_busy", "hold_limit_reached"):
        wait = f"; try again in {math.ceil(err.retry_after)} seconds" if err.retry_after is not None else ""
        return f"it could not be decided now ({err.code}){wait}"
    if isinstance(err, (AuthorizationUnavailableError, EntitlementUnavailableError)):
        return f"it could not be decided now ({err.code}); try again shortly"
    if isinstance(err, CustomerUnresolvedError) or (isinstance(err, APIError) and err.code == "customer_unresolved"):
        return "no billing account pays for this caller (customer_unresolved)"
    if isinstance(err, APIError) and err.code == "invalid_token":
        return "Pontive did not accept the token (invalid_token)"
    return None


#: A tool error's reason for a call the map's functions could not make a decision of, and for a
#: :class:`~pontive.CallerError` with no message.
_UNDECIDED_AS_SENT = "it could not be decided as sent"
#: A tool error's reason for any other error: its text is for the log.
_UNDECIDED = "it could not be decided"


def _not_run(tool: str, why: str) -> str:
    return f'The tool "{tool}" was not run: {why}.'


def _refusal_text(tool: str, err: BaseException, feature: str | None) -> str:
    """
    The tool error of a paid tool that was not run, ``The tool "pay_invoice"
    was not run: …``, naming the reason and never the explanation, nor any
    error's own text. A transaction id billing will not replay says the call
    needs a new key, and a call with none asks for an ``idempotency_key``. A
    :class:`~pontive.CallerError` says its message, and any other error
    ``it could not be decided``.
    """
    why = _refusal_why(err, feature)
    return _not_run(tool, _UNDECIDED if why is None else why)


def _undecided(tool: str, err: BaseException) -> Exception:
    """
    The tool error of a call the map's functions could not make a decision
    of: the :class:`~pontive.CallerError`'s message, or ``it could not be
    decided as sent`` whatever else they raised. ``err`` is logged, and its
    text never answered.
    """
    _logger.warning("[pontive] the call to the paid tool %r could not be decided as sent", tool, exc_info=err)
    if isinstance(err, CallerError) and err.message:
        return _tool_error(_not_run(tool, f"it could not be decided: {err.message}"))
    return _tool_error(_not_run(tool, _UNDECIDED_AS_SENT))


class ToolDecisions:
    """
    The per-tool map of paid tools (pontive-spec 56 §6.2), as a decorator for
    a tool function, under ``@server.tool()``. Each call is decided before
    the tool runs: a consume, or a hold the tool's :func:`report_usage`
    settles, at its held lines when it reports none, and a tool error
    releases. The tool takes the MCP ``Context``.

    The decision pays for the tool's name and its arguments as sent, whose
    digest it sends as ``call_digest``, and a one-call approval is bound to
    those arguments. Its transaction id is the map's ``transaction_id``, else
    the call's ``idempotency_key`` argument when it is a string, else the MCP
    session id's hash and the request id
    (:func:`~pontive.management.session_transaction_id`); a stateless call
    with none of them is not run, and its tool error asks for an
    ``idempotency_key``. Declare ``idempotency_key: str | None = None`` in a
    paid tool's signature, so its input schema offers the argument. The map's
    functions get the arguments the tool is called with.
    """

    def __init__(self, transactions: AsyncTransactions, tools: Mapping[str, ToolDecision]) -> None:
        if not isinstance(transactions, AsyncTransactions):
            raise TypeError("pontive: ToolDecisions takes an AsyncPontive's transactions (client.transactions)")
        self.transactions = transactions
        self.tools = dict(tools)

    def __call__(self, fn: F) -> F:
        """Decides the tool named as the function."""
        return self.tool(fn.__name__)(fn)

    def tool(self, name: str) -> Callable[[F], F]:
        """Decides the tool ``name``, for a function registered under another name."""
        entry = self.tools.get(name)
        if entry is None:
            raise ValueError(f"pontive: the tool {name!r} is not in the ToolDecisions map")

        def decorate(fn: F) -> F:
            ctx_name = _context_parameter(fn)
            if ctx_name is None:
                raise ValueError(f"pontive: the paid tool {name!r} takes the MCP Context, for its request id")
            signature = inspect.signature(fn)

            @functools.wraps(fn)
            async def tool(*args: Any, **kwargs: Any) -> Any:
                bound = signature.bind(*args, **kwargs)
                ctx = bound.arguments.get(ctx_name)
                arguments = {k: v for k, v in bound.arguments.items() if k != ctx_name}
                hold = await self._decide(name, entry, ctx, arguments)
                reported = _Reported()
                reset = _REPORTED.set(reported)
                try:
                    result = fn(*args, **kwargs)
                    if inspect.isawaitable(result):
                        result = await result
                except BaseException:
                    if hold is not None and not hold.closed:
                        await hold.release()
                    raise
                finally:
                    _REPORTED.reset(reset)
                if hold is not None and not hold.closed:
                    if _is_error(result):
                        await hold.release()
                    elif reported.lines is not None:
                        await hold.settle(reported.lines)
                    else:
                        # Charged now at the worst case, rather than at expiry while the hold blocks the balance.
                        _logger.warning(
                            "[pontive] the tool %r reported no usage; the hold of transaction %s is settled at its"
                            " held lines",
                            name,
                            hold.transaction_id,
                        )
                        await hold.settle(hold._held())
                return result

            return typing.cast("F", tool)

        return decorate

    async def _decide(
        self, name: str, entry: ToolDecision, ctx: Any, arguments: Mapping[str, Any]
    ) -> AsyncDecisionHold | None:
        principal = current_principal()
        if principal is None:
            raise _tool_error("No verified caller: the server needs pontive.mcp.TokenVerifier.")
        sent = _sent_arguments(ctx, name, arguments)
        try:
            transaction_id = _transaction_id(entry, ctx, arguments, sent)
        except TransactionIdRequiredError as err:
            raise _tool_error(_refusal_text(name, err, None)) from None
        except Exception as err:
            raise _undecided(name, err) from None
        try:
            options: dict[str, Any] = {
                "permission": entry.permission,
                "resource": _arg(entry.resource, arguments),
                "transaction_id": transaction_id,
                # What a replay of the transaction id must repeat: the tool and its arguments, as sent.
                "call": DecisionCall(name, sent),
                "event_type": entry.event_type,
                "properties": _arg(entry.properties, arguments),
                "customer_id": _arg(entry.customer_id, arguments),
                "scopes": entry.scopes,
                # A tool call is an action: a one-call approval is bound to its arguments.
                "approval": ApprovalContext(summary=_arg(entry.summary, arguments), details_digest=_digest(sent)),
            }
            lines: Sequence[DecisionHoldLine] | None = _arg(entry.lines, arguments) if entry.lines is not None else None
            quantity: Quantity | None = _arg(entry.quantity, arguments) if lines is None else None
        except Exception as err:
            raise _undecided(name, err) from None
        feature = entry.feature or (lines[0].get("feature") if lines else None)
        elicited = False
        while True:
            try:
                if lines is not None:
                    return await self.transactions.require_and_hold(
                        principal,
                        lines=lines,
                        hold_ttl=entry.hold_ttl,
                        estimate_margin=entry.estimate_margin,
                        **options,
                    )
                await self.transactions.require_and_consume(
                    principal, feature=entry.feature or "", quantity=quantity, **options
                )
                return None
            except ApprovalRequiredError as err:
                if elicited or not await _elicit(ctx, err):
                    raise _tool_error(_approval_text(err)) from None
                elicited = True
            except Exception as err:
                if isinstance(err, CallerError) or _refusal_why(err, feature) is None:
                    # Its text is for the log: the caller is told only what _refusal_text says.
                    _logger.warning("[pontive] the call to the paid tool %r was not decided", name, exc_info=err)
                raise _tool_error(_refusal_text(name, err, feature)) from None
