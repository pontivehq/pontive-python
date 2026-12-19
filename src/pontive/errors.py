"""Every exception the SDK raises on purpose."""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import TYPE_CHECKING, Any, Literal, TypeVar

from .http import AuthResponse

if TYPE_CHECKING:
    from .authorization import ResourceRef

BearerErrorCode = Literal["invalid_token", "insufficient_scope", "insufficient_permission"]


class PontiveError(Exception):
    """The base of every error this package raises on purpose."""


class ConfigurationError(PontiveError, ValueError):
    """The SDK was configured in a way that cannot work: a missing issuer, a short session secret."""


class BearerError(PontiveError):
    """
    Why a request was refused: a ``401`` (no token, or one that failed) or a
    ``403`` (a valid token without a scope, role or permission the route
    needs). :meth:`to_response` is the answer to send.
    """

    def __init__(
        self,
        status: Literal[401, 403],
        code: BearerErrorCode | None,
        www_authenticate: str,
        description: str,
    ) -> None:
        super().__init__(description)
        self.status: Literal[401, 403] = status
        #: Absent when no token was sent (RFC 6750 §3.1).
        self.code: BearerErrorCode | None = code
        #: The ``WWW-Authenticate`` header value.
        self.www_authenticate = www_authenticate
        self.description = description

    def body(self) -> dict[str, str]:
        return {"error": self.code or "unauthorized", "error_description": self.description}

    def headers(self) -> dict[str, str]:
        return {"www-authenticate": self.www_authenticate, "cache-control": "no-store"}

    def to_response(self) -> AuthResponse:
        return AuthResponse(
            self.status,
            [("content-type", "application/json"), *self.headers().items()],
            json.dumps(self.body()).encode(),
        )


class InsufficientScopeError(BearerError):
    """
    ``403`` ``insufficient_scope``: the token was not granted a scope the
    call needs, tested before anything is asked (pontive-spec 56 D7).
    """

    def __init__(self, required: Sequence[str], missing: Sequence[str]) -> None:
        #: The scopes the token lacks.
        self.scopes: list[str] = list(missing)
        wanted = " ".join(required)
        super().__init__(
            403,
            "insufficient_scope",
            f'Bearer error="insufficient_scope", scope="{wanted}"',
            f"the token lacks the scope {' '.join(self.scopes)}",
        )


_TRANSACTION_ID_REQUIRED_MESSAGE = "The call needs a transaction id, the same on every retry of it."


class TransactionIdRequiredError(PontiveError, ValueError):
    """
    A paid call without its ``transaction_id``: one per call, fixed for it
    and resent unchanged on a retry, so a retry never records twice. The SDK
    never makes one up, and nothing was asked. :meth:`to_response` is the ``400``.
    """

    code = "transaction_id_required"

    def __init__(self, message: str | None = None) -> None:
        super().__init__(
            message or "pontive: a paid call needs its transaction_id, fixed for the call and resent on a retry"
        )

    def to_response(self) -> AuthResponse:
        """The ``400``, in the same words whatever the error says: its text is for the server's log."""
        return AuthResponse(
            400,
            [("content-type", "application/json"), ("cache-control", "no-store")],
            json.dumps({"error": {"code": self.code, "message": _TRANSACTION_ID_REQUIRED_MESSAGE}}).encode(),
        )


#: invalid_request's message for a call that cannot be decided as sent, when no :class:`CallerError` says more.
_INVALID_REQUEST_MESSAGE = "The call could not be decided as sent."


class CallerError(PontiveError, ValueError):
    """
    A call that cannot be decided as sent, for a reason its caller can fix
    (pontive-spec 56 §6.1, §6.2): :attr:`message` says what to change, in
    words written for the caller, and the cause, when there is one, what was
    found, for the log. Nothing was asked.

    The SDK raises one only where the caller's own values are at fault: a
    transaction id that is not 1 to 128 printable ASCII characters, an
    ``idempotency_key`` argument out of those bounds or a transaction id a
    long JSON-RPC request id makes from the session, and arguments RFC 8785
    cannot canonicalize. Any other ``ValueError`` or ``TypeError``, such as a
    decision without its permission, is the server's to fix. A function of
    ``pontive.fastapi.require_and_consume`` or ``require_and_hold``, or of a
    ``pontive.mcp.ToolDecision``, raises one to tell its caller what to
    change::

        raise CallerError("call again with an invoice_id argument")

    Every answer says :attr:`message` and nothing else: :meth:`to_response`
    and :func:`~pontive.management.decision_response` ``400 invalid_request``
    with it as the message, and an MCP paid tool's error
    ``The tool "pay_invoice" was not run: it could not be decided: {message}.``
    No answer carries the cause's text, nor any other error's, which may
    quote what the caller sent or name the server's code.
    """

    code = "invalid_request"

    def __init__(self, message: str = "", cause: BaseException | None = None) -> None:
        #: What the caller is told: a clause, lowercase and with no final period, naming what to change.
        #: Write it yourself, never from an error's text or a value the caller sent. Empty, the answer is
        #: invalid_request's own words, "The call could not be decided as sent.".
        self.message = message
        text = "pontive: invalid request" + (f": {message}" if message else "")
        super().__init__(f"{text}: {cause}" if cause is not None else text)
        if cause is not None:
            self.__cause__ = cause

    def to_response(self) -> AuthResponse:
        """``400`` ``{"error": {"code": "invalid_request", "message": …}}``: :attr:`message`, never the cause."""
        return AuthResponse(
            400,
            [("content-type", "application/json"), ("cache-control", "no-store")],
            json.dumps({"error": {"code": self.code, "message": self.message or _INVALID_REQUEST_MESSAGE}}).encode(),
        )


class JSONRPCBodyError(PontiveError, ValueError):
    """
    An MCP request body :meth:`~pontive.ResourceServer.authorize_tool_calls`
    will not pass to the MCP server. :meth:`to_response` is the ``400`` with
    the JSON-RPC error ``code``:

    - ``-32700``, parse error: the body is not JSON, or is JSON that is neither
      an object nor an array, so no MCP server runs it;
    - ``-32600``, invalid request, with ``ambiguous`` true: a body JSON readers
      read differently. A message, or a ``tools/call``'s params, naming one of
      the members the gate reads twice (``id``, ``method``, ``params``;
      ``name``, ``arguments``, ``requestState``) or in another case, as
      ``"Method"``, which a reader matching names in any case takes for it; a
      member named twice anywhere in a call's arguments; data after the
      message or batch; or bytes that are not UTF-8. No MCP client sends one,
      and a gate reading it one way while the server reads it another would
      check one call and let another run, so it is refused, not passed on.
    """

    PARSE_ERROR = -32700
    INVALID_REQUEST = -32600

    def __init__(self, code: int, reason: str) -> None:
        self.code = code
        self.ambiguous = code == self.INVALID_REQUEST
        what = "can be read more than one way" if self.ambiguous else "is not a JSON-RPC message or batch"
        super().__init__(f"pontive: the MCP request body {what}: {reason}")

    def to_response(self) -> AuthResponse:
        message = (
            "Invalid Request: the body can be read more than one way"
            if self.ambiguous
            else "Parse error: the body is not a JSON-RPC message or batch"
        )
        return AuthResponse(
            400,
            [("content-type", "application/json"), ("cache-control", "no-store")],
            json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": self.code, "message": message}}).encode(),
        )


class TokenEndpointError(PontiveError):
    """An error from the token endpoint, carrying its OAuth error code."""

    def __init__(self, status: int, code: str, description: str) -> None:
        super().__init__(f"token endpoint {status} {code}: {description}")
        self.status = status
        self.code = code
        self.description = description


class PushedAuthorizationError(PontiveError):
    """A refusal from the pushed authorization request endpoint (RFC 9126 §2.3), carrying its OAuth code."""

    def __init__(self, status: int, code: str, description: str) -> None:
        super().__init__(f"pushed authorization request {status} {code}: {description}")
        self.status = status
        self.code = code
        self.description = description


class PushedAuthorizationUnsupportedError(PontiveError):
    """The issuer's discovery names no ``pushed_authorization_request_endpoint``."""

    def __init__(self, issuer: str) -> None:
        super().__init__(f"the issuer {issuer} offers no pushed_authorization_request_endpoint in its discovery")


class AuthorizationError(PontiveError):
    """
    A refused authorization request. ``code`` tells "authenticate again"
    (``invalid_token``) from a configuration problem (``403``: the credential
    lacks ``sys:authz:check``) and from a bad request
    (``delegated_permission_required``). A denied check is not an error: it is
    ``False``.
    """

    def __init__(self, status: int, code: str | None, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.code = code


class ListingTooLargeError(PontiveError):
    """A listing that reaches more resources than ``filter_accessible`` will page through."""

    def __init__(self, resource_type: str, max_listed: int) -> None:
        super().__init__(
            f"filter_accessible: the principal reaches more than {max_listed} {resource_type} resources; "
            "filter fewer candidates, or pass threshold=math.inf to check them by batch"
        )
        self.resource_type = resource_type
        self.max_listed = max_listed


#: The reasons a check answers ``decision: false`` for approval (pontive-spec 51 §7.1, §13, §14).
APPROVAL_REASONS = frozenset(
    {
        "approval_required",
        "approval_denied",
        "approval_expired",
        "approval_queue_full",
        "approval_rate_limited",
        "approval_limit_reached",
    }
)


@dataclass(frozen=True)
class ApprovalRequest:
    """
    The approval request a check's answer names (pontive-spec 51 §7.1): its
    ``id`` (``apr_…``), ``status``, the hosted page's ``url`` where a person
    approves it, when it stops waiting, and how long to wait before retrying.
    """

    id: str
    #: ``pending``, ``approved``, ``used``, ``denied``, ``expired`` or ``canceled``.
    status: str
    #: The hosted ``/approve`` page.
    url: str | None = None
    #: When a pending request expires.
    expires_at: datetime | None = None
    #: Seconds to wait before retrying.
    retry_after: int | None = None
    #: Every field the answer carried.
    raw: Mapping[str, Any] = field(default_factory=dict, repr=False, compare=False)


class ApprovalRequiredError(PontiveError):
    """
    The action needs a person's approval first (pontive-spec 51 §7): the
    check would allow it, and an approval rule holds it until someone
    approves. ``reason`` is the check's: ``approval_required`` while waiting,
    ``approval_denied`` or ``approval_expired`` once the request ended (a
    retry asks again), or a limit (``approval_queue_full``,
    ``approval_rate_limited``, ``approval_limit_reached``).

    :attr:`request` is the approval request when the answer named one: send
    its :attr:`approval_url` to the caller and retry after
    :attr:`retry_after`. :meth:`to_response` is the ``403`` an HTTP API
    answers (§7.2).
    """

    def __init__(
        self,
        reason: str = "approval_required",
        request: ApprovalRequest | None = None,
        *,
        retry_after: int | None = None,
        permission: str | None = None,
        resource: ResourceRef | None = None,
        message: str | None = None,
    ) -> None:
        self.reason = reason
        self.request = request
        #: The decision that answered it, when ``require_and_consume`` or ``require_and_hold`` asked
        #: (pontive-spec 56 §6.1), without its explanation.
        self.decision: Mapping[str, Any] | None = None
        #: Seconds to wait before retrying: the request's, else the answer's.
        self.retry_after = retry_after if retry_after is not None else (request.retry_after if request else None)
        #: The permission (or scope) checked.
        self.permission = permission
        #: The resource checked, when there was one.
        self.resource = resource
        super().__init__(message or self._message())

    def _message(self) -> str:
        what = f" for {self.permission}" if self.permission else ""
        where = f": approve at {self.approval_url}" if self.approval_url else ""
        return f"{self.reason.replace('_', ' ')}{what}{where}"

    @property
    def code(self) -> str:
        return self.reason

    @property
    def request_id(self) -> str | None:
        return self.request.id if self.request else None

    @property
    def approval_url(self) -> str | None:
        return self.request.url if self.request else None

    @property
    def expires_at(self) -> datetime | None:
        return self.request.expires_at if self.request else None

    def body(self) -> dict[str, Any]:
        """The ``403`` body: ``{"error": {"code", "approval_request_id", "approval_url", "retry_after"}}``."""
        err: dict[str, Any] = {"code": self.reason}
        if self.request_id:
            err["approval_request_id"] = self.request_id
        if self.approval_url:
            err["approval_url"] = self.approval_url
        if self.retry_after is not None:
            err["retry_after"] = self.retry_after
        return {"error": err}

    def headers(self) -> dict[str, str]:
        headers = {"cache-control": "no-store"}
        if self.retry_after is not None:
            headers["retry-after"] = str(self.retry_after)
        return headers

    def to_response(self) -> AuthResponse:
        return AuthResponse(
            403,
            [("content-type", "application/json"), *self.headers().items()],
            json.dumps(self.body()).encode(),
        )


class ApprovalUnavailableError(ApprovalRequiredError):
    """
    A gated action this server cannot ask Pontive about: it has no secret key
    (or authorization client) to make the action check with, or no API id for
    a tool gate. Refused, never allowed: failing open would make the rule
    optional (pontive-spec 51 §10.2).
    """

    def __init__(self, message: str, *, permission: str | None = None) -> None:
        super().__init__("approval_unavailable", permission=permission, message=message)


class ApprovalDeniedError(ApprovalRequiredError):
    """
    The approval is final and refused: the approver denied the request
    (``approval_denied``), or it expired undecided or unused
    (``approval_expired``). A retry makes a new request. A check raises it for
    those two reasons, and :class:`~pontive.ProviderTokens` for a provider
    token's ``access_denied`` naming them (pontive-spec 62 §8.2). An
    :class:`ApprovalRequiredError`, so one ``except`` still catches every
    approval outcome.
    """

    def __init__(
        self,
        reason: str = "approval_denied",
        request: ApprovalRequest | None = None,
        *,
        retry_after: int | None = None,
        permission: str | None = None,
        resource: ResourceRef | None = None,
        message: str | None = None,
    ) -> None:
        super().__init__(
            reason, request, retry_after=retry_after, permission=permission, resource=resource, message=message
        )


#: The approval reasons that end a request for good: :class:`ApprovalDeniedError`'s.
APPROVAL_DENIED_REASONS = frozenset({"approval_denied", "approval_expired"})


def approval_error(
    reason: str,
    request: ApprovalRequest | None = None,
    *,
    retry_after: int | None = None,
    permission: str | None = None,
    resource: ResourceRef | None = None,
) -> ApprovalRequiredError:
    """The approval error for ``reason``: an :class:`ApprovalDeniedError` for a denial or an expiry."""
    cls = ApprovalDeniedError if reason in APPROVAL_DENIED_REASONS else ApprovalRequiredError
    return cls(reason, request, retry_after=retry_after, permission=permission, resource=resource)


# --- provider tokens (pontive-spec 62) ----------------------------------------------

#: Why the user must act before a provider token is released (pontive-spec 62 §7.1).
INTERACTION_REASONS = frozenset(
    {"account_not_connected", "reconnect_required", "insufficient_granted_scopes", "approval_required"}
)

#: Reasons the user fixes on the hosted ``/connect`` page, and what doing so is called.
_CONNECT_REASONS = {
    "account_not_connected": "connect it",
    "reconnect_required": "reconnect it",
    "insufficient_granted_scopes": "grant them",
}


class InteractionRequiredError(PontiveError):
    """
    A provider token the user must act on before it is released
    (``interaction_required``, pontive-spec 62 §7.1): send them to
    :attr:`interaction_uri` and call again; the retry needs nothing from this
    error. :attr:`reason` says why:

    - ``account_not_connected``: they have no account on the connection;
    - ``reconnect_required``: the provider refused to refresh the token;
    - ``insufficient_granted_scopes``: they have not granted
      :attr:`missing_scopes`;
    - ``approval_required``: a person must approve the release, at the
      ``/approve`` page of :attr:`approval_request_id`.

    The first three link to the hosted ``/connect`` page; with no link, the
    connection cannot be connected from one, and the user signs in to the app
    with that provider instead. The message is the SDK's own, never the
    token endpoint's ``error_description``.
    """

    def __init__(
        self,
        reason: str,
        *,
        app_id: str,
        connection: str,
        interaction_uri: str | None = None,
        missing_scopes: Sequence[str] = (),
        approval_request_id: str | None = None,
        status: int = 400,
    ) -> None:
        self.reason = reason
        self.interaction_uri = interaction_uri
        self.missing_scopes: tuple[str, ...] = tuple(missing_scopes)
        self.approval_request_id = approval_request_id
        #: The app and the connection the token was asked for.
        self.app_id = app_id
        self.connection = connection
        #: The token endpoint's HTTP status.
        self.status = status
        where = f": the user acts at {interaction_uri}" if interaction_uri else ""
        super().__init__(f"interaction required ({reason}) before the {connection} token is released{where}")

    @property
    def code(self) -> str:
        """The OAuth error code, ``interaction_required``."""
        return "interaction_required"

    def tool_error_text(self) -> str:
        """
        What an MCP tool answers when it cannot elicit the link: which account,
        what the user must do and where, for the model to tell the user.
        """
        conn, uri = self.connection, self.interaction_uri
        reason = self.reason
        if reason in _CONNECT_REASONS:
            if reason == "account_not_connected":
                first = f"The user has not connected their {conn} account."
            elif reason == "reconnect_required":
                first = f"The user's {conn} account must be connected again."
            else:
                missing = f" ({', '.join(self.missing_scopes)})" if self.missing_scopes else ""
                first = f"The user has not granted every {conn} scope this call needs{missing}."
            if uri:
                return f"{first} Ask them to open {uri} to {_CONNECT_REASONS[reason]}, then call the tool again."
            return f"{first} Ask them to sign in to the app with {conn}, then call the tool again."
        if reason == "approval_required":
            first = f"Releasing the user's {conn} token needs a person's approval."
            if uri:
                return f"{first} Open {uri} to review it, then call the tool again."
            return f"{first} Call the tool again once it is approved."
        first = f"The user must act before this call can use their {conn} account ({reason})."
        if uri:
            return f"{first} Ask them to open {uri}, then call the tool again."
        return f"{first} Call the tool again once they have."

    def elicitation_message(self) -> str:
        """The message of the URL-mode elicitation that sends the user to :attr:`interaction_uri`."""
        conn = self.connection
        if self.reason == "account_not_connected":
            return f"This call needs your {conn} account. Open the page to connect it."
        if self.reason == "reconnect_required":
            return f"This call needs your {conn} account connected again. Open the page to reconnect it."
        if self.reason == "insufficient_granted_scopes":
            return f"This call needs more access to your {conn} account. Open the page to grant it."
        if self.reason == "approval_required":
            return (
                f"This call needs a person's approval before your {conn} account is used. Open the page to review it."
            )
        return f"This call needs you to act before it can use your {conn} account. Open the page to continue."


# --- decisions (pontive-spec 56 §6.1) ---------------------------------------------


def _coarse(decision: Mapping[str, Any]) -> dict[str, Any]:
    """A decision as an error carries it: the coarse answer, never its explanation (pontive-spec 56 §7.4)."""
    return {k: v for k, v in decision.items() if k != "explanation"}


class AuthorizationRefusedError(BearerError):
    """
    A paid call's decision refused by authorization (``refused_by:
    authorization``): the principal does not hold the permission on the
    resource (``not_permitted``, with :attr:`refused_side` for a delegated
    token), its delegation is no longer live (``delegation_inactive``), or the
    resource is outside the token's organization (``outside_organization``).
    A :class:`BearerError` ``403`` ``insufficient_permission``, so the
    framework adapters answer it as they answer any refused token.
    """

    def __init__(self, decision: Mapping[str, Any]) -> None:
        #: The decision, without its explanation.
        self.decision: dict[str, Any] = _coarse(decision)
        reason = decision.get("reason")
        #: ``not_permitted``, ``delegation_inactive`` or ``outside_organization``.
        self.reason: str = reason if isinstance(reason, str) and reason else "not_permitted"
        authorization = decision.get("authorization")
        side = authorization.get("refused_side") if isinstance(authorization, Mapping) else None
        #: For ``not_permitted`` on a delegated token, the side that refused: ``subject``, ``actor`` or ``both``.
        self.refused_side: str | None = side if isinstance(side, str) else None
        super().__init__(403, "insufficient_permission", "Bearer", f"Pontive refused the call: {self.reason}")


class EntitlementRefusedError(PontiveError):
    """
    A paid call's decision refused by billing (``refused_by: entitlement``):
    :attr:`reason` is ``not_entitled``, ``allowance_exhausted``,
    ``balance_exhausted``, ``access_restricted``, ``budget_reached`` or
    ``actor_limit_reached``, and :attr:`limit` the limit that refused, the
    actor limit on ``actor_limit_reached``. Nothing was recorded or held.
    :meth:`to_response` is the ``402`` an HTTP API answers.
    """

    def __init__(self, decision: Mapping[str, Any]) -> None:
        #: The decision, without its explanation.
        self.decision: dict[str, Any] = _coarse(decision)
        entitlement = decision.get("entitlement")
        entitlement = entitlement if isinstance(entitlement, Mapping) else {}
        reason = decision.get("reason") or entitlement.get("reason")
        #: Why billing refused.
        self.reason: str = reason if isinstance(reason, str) and reason else "not_entitled"
        limit = entitlement.get("limit")
        #: The limit that refused, as billing read it; None when the feature has none.
        self.limit: Mapping[str, Any] | None = limit if isinstance(limit, Mapping) else None
        feature = entitlement.get("feature")
        #: In ``hold`` mode, the feature of the line that refused.
        self.feature: str | None = feature if isinstance(feature, str) and feature else None
        super().__init__(f"pontive: the call is not paid for: {self.reason}")

    @property
    def code(self) -> str:
        return self.reason

    def body(self) -> dict[str, Any]:
        """The ``402`` body: ``{"error": {"code": <reason>, "limit": …}}``."""
        err: dict[str, Any] = {"code": self.reason}
        if self.limit is not None:
            err["limit"] = dict(self.limit)
        return {"error": err}

    def headers(self) -> dict[str, str]:
        return {"cache-control": "no-store"}

    def to_response(self) -> AuthResponse:
        return AuthResponse(
            402,
            [("content-type", "application/json"), *self.headers().items()],
            json.dumps(self.body()).encode(),
        )


#: Why a metered LLM call is refused besides billing's own reasons (pontive-spec 57 §7.3, §7.4).
_METER_STATUS = {"entitlement_unavailable": 503, "hold_limit_reached": 429}

_E = TypeVar("_E", bound=BaseException)


def _in_chain(err: BaseException | None, kind: type[_E]) -> _E | None:
    """An error of ``kind`` in ``err`` or its cause and context, as a wrapper leaves it."""
    seen: set[int] = set()
    todo = [err]
    while todo:
        e = todo.pop(0)
        if e is None or id(e) in seen or len(seen) >= 16:
            continue
        if isinstance(e, kind):
            return e
        seen.add(id(e))
        todo += [e.__cause__, e.__context__]
    return None


class MeteredCallRefusedError(EntitlementRefusedError):
    """
    A metered LLM call refused before the provider was called
    (``pontive.ai``, pontive-spec 57 §7.3, §7.4). Nothing reached the
    provider and nothing is held. :attr:`reason` is:

    - billing's: ``not_entitled``, ``allowance_exhausted``,
      ``balance_exhausted``, ``access_restricted``, ``budget_reached`` or
      ``actor_limit_reached``, with :attr:`limit` the limit that refused and
      :attr:`feature` the line's feature;
    - ``entitlement_unavailable``: billing did not answer, and the features'
      last ``on_unavailable`` did not allow the call;
    - ``hold_limit_reached``: the Customer holds as many open holds as billing allows.

    :attr:`decision` is billing's answer to the hold, when it gave one, and
    :attr:`warnings` its warnings. :meth:`to_response` is the ``402`` an HTTP
    API answers for billing's reasons, a ``503`` or ``429`` for the others.

    It is raised through the provider's SDK as an instance of that SDK's own
    error too, which the ``anthropic`` and ``openai`` SDKs pass on as it is,
    without retrying it. A library that wraps their errors leaves it in the
    cause or context, where :meth:`from_error` finds it::

        try:
            message = anthropic.messages.create(model=model, max_tokens=1024, messages=messages)
        except Exception as err:
            refused = MeteredCallRefusedError.from_error(err)
            if refused is None:
                raise
            return out_of_credits(refused.reason, refused.limit)
    """

    def __init__(
        self,
        reason: str,
        decision: Mapping[str, Any] | None = None,
        *,
        retry_after: float | None = None,
        transaction_id: str | None = None,
    ) -> None:
        #: The call's transaction id.
        self.transaction_id = transaction_id
        #: Billing's answer to the hold, or ``{}`` when there was none.
        self.decision: dict[str, Any] = _coarse(decision or {})
        #: Why the call was refused.
        self.reason: str = reason
        limit = self.decision.get("limit")
        #: The limit that refused, as billing read it; None when there was none.
        self.limit: Mapping[str, Any] | None = limit if isinstance(limit, Mapping) else None
        feature = self.decision.get("feature")
        #: The feature of the hold's line that refused.
        self.feature: str | None = feature if isinstance(feature, str) and feature else None
        warnings = self.decision.get("warnings")
        #: Billing's warnings on the hold, such as attribution it dropped.
        self.warnings: list[Any] = list(warnings) if isinstance(warnings, list) else []
        #: Seconds to wait before trying again, on ``hold_limit_reached``.
        self.retry_after = retry_after
        PontiveError.__init__(self, f"pontive: the LLM call is not paid for: {reason}")

    def headers(self) -> dict[str, str]:
        out = {"cache-control": "no-store"}
        if self.retry_after is not None:
            out["retry-after"] = str(max(int(-(-self.retry_after // 1)), 0))
        return out

    @classmethod
    def from_error(cls, err: BaseException | None) -> MeteredCallRefusedError | None:
        """The refusal in ``err``, or in its cause or context; None when there is none."""
        return _in_chain(err, cls)

    def to_response(self) -> AuthResponse:
        return AuthResponse(
            _METER_STATUS.get(self.reason, 402),
            [("content-type", "application/json"), *self.headers().items()],
            json.dumps(self.body()).encode(),
        )


class UnmeteredCallError(PontiveError):
    """
    A ``strict`` metered client's request on a metered path that it could not
    meter, so did not send (``pontive.ai``, pontive-spec 57 §7.3): made
    outside any binding, or with a body that is not a JSON object or names no
    model. Without ``strict`` such a request is sent unmetered, with a
    warning the first time. Raised through the provider's SDK as
    :class:`MeteredCallRefusedError` is.
    """

    code = "unmetered_call"

    def __init__(self, why: str, url: str) -> None:
        #: Why the request could not be metered.
        self.why = why
        #: The request's URL.
        self.url = url
        super().__init__(f"pontive: strict: the LLM call to {url} was not sent: {why}")

    @classmethod
    def from_error(cls, err: BaseException | None) -> UnmeteredCallError | None:
        """The error in ``err``, or in its cause or context; None when there is none."""
        return _in_chain(err, cls)
