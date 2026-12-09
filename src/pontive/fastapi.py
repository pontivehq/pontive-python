"""
FastAPI (and Starlette) adapter.

Sessions, for a web app::

    from fastapi import Depends, FastAPI
    from pontive import ServerAuth, Session
    from pontive.fastapi import PontiveMiddleware, get_session

    auth = ServerAuth(base_url="https://app.acme.com")  # the rest from PONTIVE_*
    app = FastAPI()
    app.add_middleware(PontiveMiddleware, auth=auth)

    @app.get("/")
    async def home(session: Session | None = Depends(get_session)): ...

An API that accepts Pontive access tokens::

    from pontive import Principal, ResourceServer
    from pontive.fastapi import add_resource_server, require_bearer

    rs = ResourceServer(issuer="https://acme.auth.us.pontive.app", resource="https://api.acme.com")
    add_resource_server(app, rs)  # the metadata routes, and RFC 6750 error bodies

    @app.get("/files")
    async def files(principal: Principal = Depends(require_bearer(rs, scopes=["files:read"]))): ...
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Sequence
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from starlette.datastructures import URL
from starlette.responses import JSONResponse, Response
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from .errors import ApprovalRequiredError, BearerError
from .http import AuthRequest, AuthResponse
from .resource_server import Principal, ResourceServer
from .server_auth import ServerAuth, Session, is_page_navigation

__all__ = [
    "BearerHTTPException",
    "PontiveMiddleware",
    "add_resource_server",
    "get_session",
    "require_bearer",
    "require_session",
    "to_response",
]

SESSION_KEY = "pontive_session"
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
    sign-in routes under ``base_path``, refreshes the session before every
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
    """A dependency: the request's session, or a ``401``. Redirect pages to ``auth.login_path()`` yourself."""
    session = get_session(request)
    if session is None:
        raise HTTPException(status_code=401, detail="sign-in required", headers={"cache-control": "no-store"})
    return session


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


async def _bearer_error_handler(request: Request, exc: Exception) -> Response:
    assert isinstance(exc, BearerHTTPException)
    return JSONResponse(exc.error.body(), status_code=exc.status_code, headers=exc.error.headers())


def add_resource_server(app: FastAPI, rs: ResourceServer) -> None:
    """
    Serves ``rs``'s protected resource metadata (both paths, with CORS
    preflight) and, when on, the authorization server metadata proxy; and
    answers a refused bearer token with the RFC 6750 body.
    """
    app.add_exception_handler(BearerHTTPException, _bearer_error_handler)

    async def well_known(request: Request) -> Response:
        answered = await rs.ahandle_well_known(request.method, request.url.path, request.headers)
        return to_response(answered) if answered else Response(status_code=404)

    for path in rs.well_known_paths:
        app.add_api_route(path, well_known, methods=["GET", "HEAD", "OPTIONS"], include_in_schema=False)
