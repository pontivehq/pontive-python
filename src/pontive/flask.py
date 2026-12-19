"""
Flask adapter.

Sessions, for a web app::

    from flask import Flask
    from pontive import ServerAuth
    from pontive.flask import Pontive, current_session, login_required

    app = Flask(__name__)
    pontive = Pontive(app, ServerAuth(base_url="https://app.acme.com"))  # the rest from PONTIVE_*

    @app.get("/")
    @login_required
    def home():
        return f"Hello {current_session().user.email}"

An API that accepts Pontive access tokens::

    from pontive import ResourceServer
    from pontive.flask import current_principal, register_well_known, require_bearer

    rs = ResourceServer(issuer="https://acme.auth.us.pontive.app", resource="https://api.acme.com")
    register_well_known(app, rs)

    @app.get("/files")
    @require_bearer(rs, scopes=["files:read"])
    def files():
        return {"sub": current_principal().sub}
"""

from __future__ import annotations

import functools
import inspect
from collections.abc import Callable, Sequence
from typing import Any, TypeVar, cast

from flask import Flask, Response, abort, current_app, g, request
from flask import redirect as flask_redirect
from werkzeug.wrappers import Response as BaseResponse

from .errors import ApprovalRequiredError, BearerError
from .http import AuthRequest, AuthResponse
from .resource_server import Principal, ResourceServer
from .server_auth import ServerAuth, Session, is_page_navigation

__all__ = [
    "Pontive",
    "current_principal",
    "current_session",
    "login_required",
    "register_well_known",
    "require_bearer",
    "to_response",
]

F = TypeVar("F", bound=Callable[..., Any])

_SESSION = "pontive_session"
_SET_COOKIES = "_pontive_set_cookies"


def to_response(response: AuthResponse) -> Response:
    """A Flask response for one the SDK's core produced, each ``Set-Cookie`` as it was written."""
    out = Response(response.body, status=response.status)
    if response.header("content-type") is None:
        # Flask's default would describe a body it did not write (a forwarded 204, a redirect).
        del out.headers["Content-Type"]
    for name, value in response.headers:
        if name.lower() == "content-type":
            out.headers["Content-Type"] = value
        else:
            out.headers.add(name, value)
    return out


def _auth_request() -> AuthRequest:
    return AuthRequest(request.method, request.url, list(request.headers.items()))


class Pontive:
    """
    The Flask extension for :class:`~pontive.ServerAuth`: the sign-in routes
    under ``base_path`` (the sign-in widget's frontend API among them), a
    refresh before every other request, the refreshed
    ``Set-Cookie`` headers on its response, and in browser mode a lapsed page
    navigation sent through the handshake. The session is
    :func:`current_session` (``g.pontive_session``).
    """

    def __init__(self, app: Flask | None = None, auth: ServerAuth | None = None, **options: Any) -> None:
        self.auth = auth if auth is not None else ServerAuth(**options)
        if app is not None:
            self.init_app(app)

    def init_app(self, app: Flask) -> None:
        app.extensions["pontive"] = self
        app.add_url_rule(
            f"{self.auth.base_path}/<path:route>",
            endpoint="pontive_auth",
            view_func=self._route,
            methods=["GET", "POST"],
        )
        app.before_request(self._before)
        app.after_request(self._after)

    def _route(self, route: str) -> Response:
        req = _auth_request()
        # Only a request the SDK forwards to the auth server's frontend API: every other body is the app's.
        if self.auth.forwards_body(req):
            req.body = request.get_data()
        handled = self.auth.handle(req)
        if handled is None:
            abort(404)
        return to_response(handled)

    def _before(self) -> Response | None:
        req = _auth_request()
        outcome = self.auth.refresh(req)
        if outcome.handshake and is_page_navigation(req):
            return to_response(AuthResponse.redirect(outcome.handshake))
        setattr(g, _SESSION, outcome.session)
        setattr(g, _SET_COOKIES, outcome.set_cookies)
        return None

    def _after(self, response: Response) -> Response:
        for cookie in g.pop(_SET_COOKIES, []):
            response.headers.add("Set-Cookie", cookie)
        return response


def _extension() -> Pontive:
    ext = current_app.extensions.get("pontive")
    if not isinstance(ext, Pontive):
        raise RuntimeError("pontive: the Pontive extension is not installed on this app")
    return ext


def current_session() -> Session | None:
    """The request's session, or None."""
    if _SESSION in g:
        return cast("Session | None", g.get(_SESSION))
    return _extension().auth.get_session(request.headers.get("cookie"))


def _here() -> str:
    query = request.query_string.decode("latin-1")
    return request.path + (f"?{query}" if query else "")


def _signed_out() -> BaseResponse:
    """A page load is sent to sign in and back here; anything else gets a ``401``."""
    if is_page_navigation(_auth_request()):
        return flask_redirect(_extension().auth.login_path(_here()))
    response = Response('{"error":"unauthenticated","message":"Sign in to continue."}', 401)
    response.headers["content-type"] = "application/json"
    response.headers["cache-control"] = "no-store"
    return response


def login_required(view: F) -> F:
    """
    Lets a signed-in request through. Signed out, a page load is sent to sign
    in and back here afterwards; anything else (a fetch, a form post) gets a
    ``401``.
    """

    if inspect.iscoroutinefunction(view):

        @functools.wraps(view)
        async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
            if current_session() is None:
                return _signed_out()
            return await view(*args, **kwargs)

        return cast("F", async_wrapper)

    @functools.wraps(view)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        if current_session() is None:
            return _signed_out()
        return view(*args, **kwargs)

    return cast("F", wrapper)


def current_principal() -> Principal:
    """The principal :func:`require_bearer` verified for this request."""
    principal = g.get("principal")
    if not isinstance(principal, Principal):
        raise RuntimeError("pontive: current_principal needs require_bearer on the view")
    return principal


def require_bearer(
    rs: ResourceServer,
    *,
    scopes: Sequence[str] = (),
    roles: Sequence[str] = (),
    permissions: Sequence[str] = (),
) -> Callable[[F], F]:
    """
    Requires a valid bearer token holding every scope, role and permission
    listed. Sets ``g.principal`` (:func:`current_principal`); otherwise answers
    the ``401``/``403`` itself, with its ``WWW-Authenticate`` challenge.
    """

    def decorate(view: F) -> F:
        if inspect.iscoroutinefunction(view):

            @functools.wraps(view)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                try:
                    g.principal = await rs.averify(
                        request.headers.get("Authorization"), scopes=scopes, roles=roles, permissions=permissions
                    )
                except (BearerError, ApprovalRequiredError) as err:
                    return to_response(err.to_response())
                return await view(*args, **kwargs)

            return cast("F", async_wrapper)

        @functools.wraps(view)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            try:
                g.principal = rs.verify(
                    request.headers.get("Authorization"), scopes=scopes, roles=roles, permissions=permissions
                )
            except (BearerError, ApprovalRequiredError) as err:
                return to_response(err.to_response())
            return view(*args, **kwargs)

        return cast("F", wrapper)

    return decorate


def register_well_known(app: Flask, rs: ResourceServer) -> None:
    """Serves ``rs``'s protected resource metadata (with CORS preflight) and the AS-metadata proxy when on."""

    def well_known() -> Response:
        answered = rs.handle_well_known(request.method, request.path, list(request.headers.items()))
        if answered is None:
            abort(404)
        return to_response(answered)

    for i, path in enumerate(rs.well_known_paths):
        app.add_url_rule(
            path,
            endpoint=f"pontive_well_known_{i}",
            view_func=well_known,
            methods=["GET", "HEAD", "OPTIONS"],
            provide_automatic_options=False,
        )
