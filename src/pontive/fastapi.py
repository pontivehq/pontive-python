"""
FastAPI (and Starlette) adapter.

Sessions, for a web app::

    from typing import Annotated

    from fastapi import Depends, FastAPI
    from pontive import ServerAuth, Session
    from pontive.fastapi import PontiveMiddleware, get_session, require_session

    auth = ServerAuth(base_url="https://app.acme.com")  # the rest from PONTIVE_*
    app = FastAPI()
    app.add_middleware(PontiveMiddleware, auth=auth)

    @app.get("/")
    async def home(session: Annotated[Session | None, Depends(get_session)]): ...

    @app.get("/account")  # signed in only: a page load is sent to sign in, anything else gets a 401
    async def account(session: Annotated[Session, Depends(require_session)]): ...

An API that accepts Pontive access tokens::

    from pontive import Principal, ResourceServer
    from pontive.fastapi import add_resource_server, require_bearer

    rs = ResourceServer(issuer="https://acme.auth.us.pontive.app", resource="https://api.acme.com")
    add_resource_server(app, rs)  # the metadata routes, and RFC 6750 error bodies

    @app.get("/files")
    async def files(principal: Annotated[Principal, Depends(require_bearer(rs, scopes=["files:read"]))]): ...

A paid route, decided before it runs (pontive-spec 56 §6.1)::

    from pontive.fastapi import require_and_consume, require_and_hold
    from pontive.management import AsyncPontive

    client = AsyncPontive()  # a key with the decision role

    @app.post("/invoices/{id}/pay", dependencies=[Depends(require_and_consume(
        rs, client.transactions,
        permission="invoice_pay",
        resource=lambda request: ResourceRef("invoice", request.path_params["id"]),
        feature="ai_credits", quantity=12,
    ))])
    async def pay(id: str): ...

    @app.post("/summaries")
    async def summarize(request: Request, hold=Depends(require_and_hold(rs, client.transactions, ...))):
        answer = await model(...)
        request.state.usage = [{"feature": "llm_output_tokens", "quantity": answer.output_tokens}]

The transaction id is the ``Idempotency-Key`` header unless you map it. The
call a decision pays for is the route's, :func:`route_call`: its method and
path template, ``POST /invoices/{id}/pay``, with its path parameters and
query, or the ``call_arguments`` you give; a replay of the transaction id for
another call is ``422`` ``idempotency_key_reused``. A held route settles
``request.state.usage`` once it has answered, whatever it answered; with no
usage, a route that raises or answers ``400`` or more releases the hold, and
any other answer settles the held lines, the worst case. A refusal answers
``403``, ``402``, ``422``, ``429`` or ``503`` with
:func:`add_resource_server`'s handlers, which also record the status a route
answered.
"""

from __future__ import annotations

import inspect
import logging
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping, Sequence
from typing import TYPE_CHECKING, Any, TypeVar

from fastapi import FastAPI, HTTPException, Request
from starlette.datastructures import URL
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.responses import JSONResponse, Response
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from .approval import ApprovalContext
from .authorization import ResourceRef
from .errors import ApprovalRequiredError, AuthorizationRefusedError, BearerError, CallerError, EntitlementRefusedError
from .http import AuthRequest, AuthResponse
from .management import (
    AsyncDecisionHold,
    AsyncTransactions,
    AuthorizationUnavailableError,
    DecisionCall,
    DecisionHoldLine,
    EntitlementUnavailableError,
    IdempotencyKeyExhaustedError,
    IdempotencyKeyReusedError,
    RateLimitError,
    decision_response,
)
from .management._transactions import _details_digest, undecided_response
from .resource_server import Principal, ResourceServer
from .server_auth import ServerAuth, Session, is_page_navigation

if TYPE_CHECKING:
    from .management._generated.types import Decision
    from .management._usage import PropertyValue, Quantity

__all__ = [
    "BearerHTTPException",
    "DecisionHTTPException",
    "PontiveMiddleware",
    "add_resource_server",
    "get_session",
    "require_and_consume",
    "require_and_hold",
    "require_bearer",
    "require_session",
    "route_arguments",
    "route_call",
    "to_response",
]

T = TypeVar("T")

_logger = logging.getLogger("pontive")

SESSION_KEY = "pontive_session"
#: In the request's ASGI state: the status the route answered, None until it starts answering.
_STATUS_KEY = "pontive.status"
AUTH_KEY = "pontive_auth"


def to_response(response: AuthResponse) -> Response:
    """A Starlette response for one the SDK's core produced."""
    out = Response(content=response.body, status_code=response.status)
    for name, value in response.headers:
        out.headers.append(name, value)
    return out


def _auth_request(scope: Scope) -> AuthRequest:
    headers = [(k.decode("latin-1"), v.decode("latin-1")) for k, v in scope.get("headers", [])]
    return AuthRequest(scope.get("method", "GET"), str(URL(scope=scope)), headers)


async def _read_body(receive: Receive) -> bytes:
    """The request's whole body, from its ``http.request`` messages."""
    chunks: list[bytes] = []
    while True:
        message = await receive()
        if message["type"] != "http.request":
            break
        chunks.append(message.get("body", b""))
        if not message.get("more_body", False):
            break
    return b"".join(chunks)


def _replay(body: bytes, receive: Receive) -> Receive:
    """``receive`` with a body already read handed out again first, for an app the SDK passes the request on to."""
    sent = False

    async def replay() -> Message:
        nonlocal sent
        if sent:
            return await receive()
        sent = True
        return {"type": "http.request", "body": body, "more_body": False}

    return replay


async def _send(response: AuthResponse, send: Send) -> None:
    await send(
        {
            "type": "http.response.start",
            "status": response.status,
            "headers": [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in response.headers],
        }
    )
    await send({"type": "http.response.body", "body": response.body})


class PontiveMiddleware:
    """
    Pure ASGI middleware for :class:`~pontive.ServerAuth`. It serves the
    sign-in routes under ``base_path`` (the sign-in widget's frontend API
    among them), refreshes the session before every
    other request (so a page rendered now reads the new token), forwards the
    refreshed ``Cookie`` header downstream, appends the ``Set-Cookie``
    headers to the response, and in browser mode sends a lapsed page
    navigation through the auth server's handshake. The session is on
    ``request.state.pontive_session``; read it with :func:`get_session`.
    """

    def __init__(self, app: ASGIApp, /, auth: ServerAuth | None = None, **options: Any) -> None:
        self.app = app
        self.auth = auth if auth is not None else ServerAuth(**options)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        request = _auth_request(scope)
        # Only a request the SDK forwards to the auth server's frontend API: every other body is the app's.
        if self.auth.forwards_body(request):
            request.body = await _read_body(receive)
            receive = _replay(request.body, receive)
        handled = await self.auth.ahandle(request)
        if handled is not None:
            await _send(handled, send)
            return

        outcome = await self.auth.arefresh(request)
        if outcome.handshake and is_page_navigation(request):
            await _send(AuthResponse.redirect(outcome.handshake), send)
            return

        scope = dict(scope)
        state = dict(scope.get("state") or {})
        state[SESSION_KEY] = outcome.session
        state[AUTH_KEY] = self.auth
        scope["state"] = state
        if outcome.set_cookies:
            headers = [(k, v) for k, v in scope.get("headers", []) if k.lower() != b"cookie"]
            if outcome.cookie_header:
                headers.append((b"cookie", outcome.cookie_header.encode("latin-1")))
            scope["headers"] = headers

        set_cookies = [(b"set-cookie", c.encode("latin-1")) for c in outcome.set_cookies]

        async def send_with_cookies(message: Message) -> None:
            if message["type"] == "http.response.start" and set_cookies:
                message = {**message, "headers": [*message.get("headers", []), *set_cookies]}
            await send(message)

        await self.app(scope, receive, send_with_cookies)


def get_session(request: Request) -> Session | None:
    """A dependency: the request's session, or None. Needs :class:`PontiveMiddleware`."""
    state = request.scope.get("state") or {}
    if SESSION_KEY not in state:
        raise RuntimeError("pontive: get_session needs PontiveMiddleware (app.add_middleware(PontiveMiddleware, ...))")
    session: Session | None = state[SESSION_KEY]
    return session


def require_session(request: Request) -> Session:
    """
    A dependency: the request's session. Signed out, a page load is sent to
    sign in and back to the page; anything else (a fetch, a form post) gets a
    ``401``.
    """
    session = get_session(request)
    if session is not None:
        return session
    auth: ServerAuth | None = (request.scope.get("state") or {}).get(AUTH_KEY)
    if auth is not None and is_page_navigation(_auth_request(request.scope)):
        page = request.url.path + (f"?{request.url.query}" if request.url.query else "")
        raise HTTPException(status_code=302, headers={"location": auth.login_path(page), "cache-control": "no-store"})
    raise HTTPException(status_code=401, detail="sign-in required", headers={"cache-control": "no-store"})


class BearerHTTPException(HTTPException):
    """
    A :class:`~pontive.BearerError` as FastAPI's exception: the right status
    and ``WWW-Authenticate`` even without :func:`add_resource_server`, whose
    handler also gives it the RFC 6750 body (``error``, ``error_description``).

    An :class:`~pontive.ApprovalRequiredError` too: ``403`` with
    ``{"error": {"code": "approval_required", "approval_request_id",
    "approval_url", "retry_after"}}`` (pontive-spec 51 §7.2).
    """

    def __init__(self, error: BearerError | ApprovalRequiredError) -> None:
        status = error.status if isinstance(error, BearerError) else 403
        super().__init__(status_code=status, detail=error.body(), headers=error.headers())
        self.error = error


def require_bearer(
    rs: ResourceServer,
    *,
    scopes: Sequence[str] = (),
    roles: Sequence[str] = (),
    permissions: Sequence[str] = (),
) -> Callable[[Request], Awaitable[Principal]]:
    """
    A dependency that verifies the bearer token and returns the
    :class:`~pontive.Principal` (also on ``request.state.principal``). Every
    scope, role and permission listed must be held. A permission the token
    holds only with approval (``approval_permissions``) makes the action check,
    and answers ``403`` ``approval_required`` with the approval URL until a
    person approves.
    """

    async def dependency(request: Request) -> Principal:
        try:
            principal = await rs.averify(request.headers, scopes=scopes, roles=roles, permissions=permissions)
        except (BearerError, ApprovalRequiredError) as err:
            raise BearerHTTPException(err) from None
        request.state.principal = principal
        return principal

    return dependency


class DecisionHTTPException(HTTPException):
    """
    A paid route's refusal as FastAPI's exception (pontive-spec 56 §6.1):
    ``403`` by authorization or for an approval, ``402`` by billing, ``422``
    for a transaction id billing will not replay, ``429`` for
    ``consume_busy`` after its retries, ``503`` when Pontive did not answer,
    and ``400`` ``invalid_request`` for a call that cannot be decided as
    sent. :func:`add_resource_server`'s handler sends :attr:`response` as it
    is.
    """

    def __init__(self, error: Exception, response: AuthResponse) -> None:
        headers = {k: v for k, v in response.headers if k.lower() != "content-type"}
        super().__init__(status_code=response.status, detail=response.json(), headers=headers)
        self.error = error
        self.response = response


def _arg(value: T | Callable[[Request], T], request: Request) -> T:
    return value(request) if callable(value) else value


def _idempotency_key(request: Request) -> str | None:
    return request.headers.get("idempotency-key")


def _route_path(scope: Scope) -> str:
    """The path the router matched a route against: the request's, below the prefix of the mounts it is in."""
    path: str = scope["path"]
    root: str = scope.get("root_path", "")
    if root and path.startswith(root) and (len(path) == len(root) or path[len(root)] == "/"):
        return path[len(root) :]
    return path


def _route_template(request: Request) -> tuple[str, Any]:
    """The matched route's path template from the server's root, each parameter written ``{name}``, and the route."""
    route = request.scope.get("route")
    template = getattr(route, "path_format", None)
    if not isinstance(template, str) or not template.startswith("/"):
        raise RuntimeError(
            "pontive: the request matched no route, so the call has no path template: call route_call from a route"
        )
    # The prefix of the mounts the route is in: the root path they added, past the server's own.
    root: str = request.scope.get("root_path", "")
    app_root: str = request.scope.get("app_root_path", root)
    prefix = root[len(app_root) :] if root.startswith(app_root) else ""
    return prefix + template, route


def route_arguments(request: Request) -> dict[str, Any]:
    """
    A route's details as a call digests them by default (pontive-spec 56
    §5.1): ``{"path": {name: value}, "query": {name: [values]}}``, each path
    parameter of the route's template as the request sent it, percent-decoded
    and unconverted, and the query decoded as
    ``application/x-www-form-urlencoded``, ``+`` a space and a blank value
    kept as ``""``, each name's values in the order they came. Both members
    are always there, ``{}`` when empty.
    """
    _, route = _route_template(request)
    convertors: Mapping[str, Any] = getattr(route, "param_convertors", None) or {}
    regex = getattr(route, "path_regex", None)
    match = regex.match(_route_path(request.scope)) if regex is not None else None
    raw = match.groupdict() if match is not None else {}
    path: dict[str, str] = {}
    for name, convertor in convertors.items():
        value = raw.get(name)
        if not isinstance(value, str):
            given = request.path_params.get(name)
            value = given if isinstance(given, str) else convertor.to_string(given)
        path[name] = value
    query: dict[str, list[str]] = {}
    for name, value in request.query_params.multi_items():
        query.setdefault(name, []).append(value)
    return {"path": path, "query": query}


def route_call(request: Request, arguments: Any = None) -> DecisionCall:
    """
    The call an HTTP request makes, by its route (pontive-spec 56 §5.1, 58
    §12 finding 1): its method in uppercase, a space, and the matched route's
    path template from the server's root, a mount's prefix included, with each
    parameter written ``{name}``: ``{id}`` and ``{id:path}`` alike, as OpenAPI
    and Pontive Tollgate's map write it. ``arguments`` default to
    :func:`route_arguments`, None included; pass your own to bind a replay to
    more of the call, such as its body. :func:`require_and_consume` and
    :func:`require_and_hold` send it, and so may a route that calls
    ``client.transactions`` itself::

        await client.transactions.require_and_consume(principal, ..., call=route_call(request))
    """
    template, _ = _route_template(request)
    return DecisionCall(
        f"{request.method.upper()} {template}", route_arguments(request) if arguments is None else arguments
    )


async def _decision_options(
    request: Request,
    rs: ResourceServer,
    *,
    permission: str,
    resource: Any,
    transaction_id: Callable[[Request], str | None],
    event_type: str | None,
    properties: Any,
    customer_id: Any,
    scopes: Sequence[str],
    summary: Any,
    details: Callable[[Request], Any] | None,
    call_arguments: Callable[[Request], Any] | None,
) -> tuple[Principal, dict[str, Any]]:
    principal = getattr(request.state, "principal", None)
    if not isinstance(principal, Principal):
        try:
            principal = await rs.averify(request.headers)
        except (BearerError, ApprovalRequiredError) as err:
            raise BearerHTTPException(err) from None
        request.state.principal = principal
    try:
        options: dict[str, Any] = {
            "permission": permission,
            "resource": _arg(resource, request),
            # None when the call has none: the SDK refuses it, 400 transaction_id_required.
            "transaction_id": transaction_id(request),
            "event_type": event_type,
            "properties": _arg(properties, request),
            "customer_id": _arg(customer_id, request),
            "scopes": scopes,
        }
        arguments = None
        if call_arguments is not None:
            given_arguments = call_arguments(request)
            arguments = await given_arguments if inspect.isawaitable(given_arguments) else given_arguments
        approval = None
        if summary is not None or details is not None:
            digest = None
            if details is not None:
                given = details(request)
                digest = _details_digest(await given if inspect.isawaitable(given) else given)
            approval = ApprovalContext(summary=_arg(summary, request), details_digest=digest)
    except Exception as err:
        raise _undecided(err) from None
    # A request no route matched has no template: the server's to fix, not the caller's.
    options["call"] = route_call(request, arguments)
    if approval is not None:
        options["approval"] = approval
    return principal, options


def _undecided(err: Exception) -> DecisionHTTPException:
    """
    A call the route's functions could not make a decision of: ``400``
    ``invalid_request`` with the :class:`~pontive.CallerError`'s message, or
    in the same words whatever else they raised. The error is logged, and its
    text never answered.
    """
    return DecisionHTTPException(err, undecided_response(err))


def _refused(err: Exception) -> Exception:
    answered = decision_response(err)
    return err if answered is None else DecisionHTTPException(err, answered)


def require_and_consume(
    rs: ResourceServer,
    transactions: AsyncTransactions,
    *,
    permission: str,
    resource: ResourceRef | Mapping[str, str] | Callable[[Request], ResourceRef | Mapping[str, str]],
    feature: str,
    quantity: Quantity | Callable[[Request], Quantity] | None = None,
    transaction_id: Callable[[Request], str | None] = _idempotency_key,
    event_type: str | None = None,
    properties: Mapping[str, PropertyValue] | Callable[[Request], Mapping[str, PropertyValue]] | None = None,
    customer_id: str | Callable[[Request], str | None] | None = None,
    scopes: Sequence[str] = (),
    summary: str | Callable[[Request], str] | None = None,
    details: Callable[[Request], Any] | None = None,
    call_arguments: Callable[[Request], Any] | None = None,
) -> Callable[[Request], Awaitable[Decision]]:
    """
    A dependency that holds a route to one paid decision, as
    :func:`require_bearer` holds it to a permission: it verifies the token
    (or takes ``request.state.principal``), and consumes ``quantity`` of
    ``feature`` with :meth:`~pontive.management.AsyncTransactions.require_and_consume`
    before the route runs. It returns the decision, also on ``request.state.decision``.

    Any option but ``permission`` and ``feature`` may be a function of the
    request. ``summary`` is what an approver sees, and ``details`` (it may be
    async, as ``Request.json``) the call's details, whose digest binds a
    one-call approval to the call. The decision pays for :func:`route_call`,
    the route's method and path template with its path parameters and query,
    or with ``call_arguments`` (it may be async) in their place: a replay of
    the transaction id must repeat them. A refusal is a
    :class:`DecisionHTTPException`, ``422`` for a transaction id billing will
    not replay. A function that raises is ``400`` ``invalid_request``: with
    its message when it raises a :class:`~pontive.CallerError`, so raise one
    to tell the caller what to change, and otherwise "The call could not be
    decided as sent.". The error is logged, and no answer carries its text.
    """

    async def dependency(request: Request) -> Decision:
        principal, options = await _decision_options(
            request,
            rs,
            permission=permission,
            resource=resource,
            transaction_id=transaction_id,
            event_type=event_type,
            properties=properties,
            customer_id=customer_id,
            scopes=scopes,
            summary=summary,
            details=details,
            call_arguments=call_arguments,
        )
        try:
            amount = _arg(quantity, request)
        except Exception as err:
            raise _undecided(err) from None
        try:
            decision = await transactions.require_and_consume(principal, feature=feature, quantity=amount, **options)
        except Exception as err:
            raise _refused(err) from None
        request.state.decision = decision
        return decision

    return dependency


def require_and_hold(
    rs: ResourceServer,
    transactions: AsyncTransactions,
    *,
    permission: str,
    resource: ResourceRef | Mapping[str, str] | Callable[[Request], ResourceRef | Mapping[str, str]],
    lines: Sequence[DecisionHoldLine] | Callable[[Request], Sequence[DecisionHoldLine]],
    transaction_id: Callable[[Request], str | None] = _idempotency_key,
    hold_ttl: int | None = None,
    estimate_margin: Quantity | None = None,
    customer_id: str | Callable[[Request], str | None] | None = None,
    scopes: Sequence[str] = (),
    summary: str | Callable[[Request], str] | None = None,
    details: Callable[[Request], Any] | None = None,
    call_arguments: Callable[[Request], Any] | None = None,
) -> Callable[[Request], AsyncIterator[AsyncDecisionHold]]:
    """
    :func:`require_and_consume` for a route priced after it runs: billing
    holds the worst case of ``lines`` before the route runs, and the route
    reports its actual usage on ``request.state.usage``, as settle lines.
    Once the route has answered, a hold it did not settle or release itself
    is closed as pontkit's Express adapter and pontive-go's ``HoldMiddleware``
    close it:

    - the usage reported is settled, whatever the route answered;
    - with none, a route that raised, or answered ``400`` or more, releases
      the hold, recording nothing;
    - with none, any other answer settles the held lines, the worst case,
      with a warning, rather than leaving them to expire while they block
      the balance;
    - a response never started leaves the hold to expire at its held amounts,
      as a call that may still have acted.

    The status is what :func:`add_resource_server` records, a returned
    ``Response``'s included; without it, a route that returns is taken as
    answering ``2xx``. The dependency's value is the
    :class:`~pontive.management.AsyncDecisionHold`, to settle or release yourself.
    """

    async def dependency(request: Request) -> AsyncIterator[AsyncDecisionHold]:
        principal, options = await _decision_options(
            request,
            rs,
            permission=permission,
            resource=resource,
            transaction_id=transaction_id,
            event_type=None,
            properties=None,
            customer_id=customer_id,
            scopes=scopes,
            summary=summary,
            details=details,
            call_arguments=call_arguments,
        )
        try:
            held = _arg(lines, request)
        except Exception as err:
            raise _undecided(err) from None
        try:
            hold = await transactions.require_and_hold(
                principal,
                lines=held,
                hold_ttl=hold_ttl,
                estimate_margin=estimate_margin,
                **options,
            )
        except Exception as err:
            raise _refused(err) from None
        request.state.decision = hold.decision
        try:
            yield hold
        except BaseException as err:
            await _finish_hold(hold, request, err)
            raise
        await _finish_hold(hold, request, None)

    return dependency


def _answered(request: Request, raised: BaseException | None) -> int | None:
    """
    The status a held route answered: an ``HTTPException``'s, ``500`` for any
    other exception, else what :class:`_ResponseStatus` recorded, None when
    no response was started; ``200`` when nothing recorded it.
    """
    if raised is not None:
        return raised.status_code if isinstance(raised, StarletteHTTPException) else 500
    state = request.scope.get("state")
    if isinstance(state, dict) and _STATUS_KEY in state:
        status = state[_STATUS_KEY]
        return status if isinstance(status, int) else None
    return 200


async def _finish_hold(hold: AsyncDecisionHold, request: Request, raised: BaseException | None) -> None:
    """Closes a hold its route left open, by what it reported and answered: see :func:`require_and_hold`."""
    if hold.closed:
        return
    usage = getattr(request.state, "usage", None)
    if usage:
        await hold.settle(usage)
        return
    status = _answered(request, raised)
    if status is None:
        hold._left_open(False)  # a response never started: expiry charges the held amounts
    elif status >= 400:
        await hold.release()
    else:
        _logger.warning(
            "[pontive] the route reported no usage; the hold of transaction %s is settled at its held lines",
            hold.transaction_id,
        )
        await hold.settle(hold._held())


class _ResponseStatus:
    """
    Pure ASGI middleware that records the status each response starts with in
    the request's state, for :func:`require_and_hold`, whose dependency ends
    once the response is sent.
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        state: dict[str, Any] = scope.setdefault("state", {})
        state[_STATUS_KEY] = None

        async def recording(message: Message) -> None:
            if message["type"] == "http.response.start":
                state[_STATUS_KEY] = message["status"]
            await send(message)

        await self.app(scope, receive, recording)


async def _bearer_error_handler(request: Request, exc: Exception) -> Response:
    assert isinstance(exc, BearerHTTPException)
    return JSONResponse(exc.error.body(), status_code=exc.status_code, headers=exc.error.headers())


async def _decision_error_handler(request: Request, exc: Exception) -> Response:
    answered = exc.response if isinstance(exc, DecisionHTTPException) else decision_response(exc)
    if answered is None:
        raise exc
    return to_response(answered)


#: A route's own call to ``client.transactions`` raises these; the handlers answer them as the dependencies do.
_DECISION_ERRORS: tuple[type[Exception], ...] = (
    DecisionHTTPException,
    CallerError,
    AuthorizationRefusedError,
    ApprovalRequiredError,
    EntitlementRefusedError,
    IdempotencyKeyReusedError,
    IdempotencyKeyExhaustedError,
    RateLimitError,
    AuthorizationUnavailableError,
    EntitlementUnavailableError,
)


def add_resource_server(app: FastAPI, rs: ResourceServer) -> None:
    """
    Serves ``rs``'s protected resource metadata (both paths, with CORS
    preflight) and, when on, the authorization server metadata proxy; and
    answers a refused bearer token with the RFC 6750 body, and a paid call's
    refusal as pontive-spec 56 §6.1 says, raised by :func:`require_and_consume`,
    :func:`require_and_hold` or a route's own call to ``client.transactions``.
    It also records the status each route answers, which tells
    :func:`require_and_hold` whether a call that reported no usage failed.
    Call it before the app starts.
    """
    app.add_middleware(_ResponseStatus)
    app.add_exception_handler(BearerHTTPException, _bearer_error_handler)
    for cls in _DECISION_ERRORS:
        app.add_exception_handler(cls, _decision_error_handler)

    async def well_known(request: Request) -> Response:
        answered = await rs.ahandle_well_known(request.method, request.url.path, request.headers)
        return to_response(answered) if answered else Response(status_code=404)

    for path in rs.well_known_paths:
        app.add_api_route(path, well_known, methods=["GET", "HEAD", "OPTIONS"], include_in_schema=False)
