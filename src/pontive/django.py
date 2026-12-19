"""
Django adapter.

Sessions, for a web app::

    # settings.py
    MIDDLEWARE = [
        ...,
        "django.contrib.auth.middleware.AuthenticationMiddleware",
        "pontive.django.PontiveMiddleware",  # after it: request.user is the Pontive user
        "django.contrib.auth.middleware.LoginRequiredMiddleware",  # Django 5.1+: every view signed in
    ]
    LOGIN_URL = "/api/auth/login"
    PONTIVE = {"base_url": "https://app.acme.com"}  # ServerAuth's options; the rest from PONTIVE_*

    # views.py
    from django.contrib.auth.decorators import login_not_required

    @login_not_required
    def home(request):
        if request.user.is_authenticated:
            return HttpResponse(f"Hello {request.user.email}")

Without Django's auth, ``pontive.django.login_required`` guards a view, and
``get_session(request)`` reads the session.

An API that accepts Pontive access tokens::

    from pontive import ResourceServer
    from pontive.django import require_bearer, well_known_urls

    rs = ResourceServer(issuer="https://acme.auth.us.pontive.app", resource="https://api.acme.com")
    urlpatterns = [*well_known_urls(rs), path("files", files)]

    @require_bearer(rs, scopes=["files:read"])
    def files(request):
        return JsonResponse({"sub": request.principal.sub})

A resource filter (``client.authz.filter``) as a ``Q`` and boolean
annotations, for the queryset's database (Postgres, MySQL or SQLite)::

    from pontive.django import to_django

    access = to_django(
        f,
        model=Doc,
        columns={"id": "id", "organization": "org_id", "ancestors": "ancestor_ids"},
        actions={"doc:update": "can_update"},
    )
    docs = Doc.objects.filter(access.where).annotate(**access.select)
"""

from __future__ import annotations

import functools
import threading
from collections.abc import Awaitable, Callable, Container, Sequence
from http.cookies import Morsel
from typing import Any, Literal, TypeVar, cast

from asgiref.sync import iscoroutinefunction, markcoroutinefunction
from django.conf import settings
from django.http import HttpRequest, HttpResponse, HttpResponseBase, HttpResponseRedirect
from django.urls import URLPattern, path
from django.views.decorators.csrf import csrf_exempt

from ._django_filter import DjangoFilter, to_django
from .cookies import parse_cookies
from .errors import ApprovalRequiredError, BearerError
from .http import AuthRequest, AuthResponse
from .resource_server import Principal, ResourceServer
from .server_auth import RefreshOutcome, ServerAuth, Session, is_page_navigation

__all__ = [
    "DjangoFilter",
    "PontiveMiddleware",
    "PontiveUser",
    "get_auth",
    "get_session",
    "login_required",
    "require_bearer",
    "to_django",
    "to_response",
    "well_known_urls",
]

F = TypeVar("F", bound=Callable[..., Any])

_lock = threading.Lock()
_auth: ServerAuth | None = None


def get_auth() -> ServerAuth:
    """
    The app's :class:`~pontive.ServerAuth`, from ``settings.PONTIVE``: a
    ``ServerAuth``, or a dict of its options. Absent, everything comes from
    the ``PONTIVE_*`` environment variables.
    """
    global _auth
    with _lock:
        if _auth is None:
            configured = getattr(settings, "PONTIVE", None)
            _auth = configured if isinstance(configured, ServerAuth) else ServerAuth(**dict(configured or {}))
        return _auth


def _reset_auth() -> None:
    """Forgets the cached ServerAuth. For tests that change settings."""
    global _auth
    with _lock:
        _auth = None


def to_response(response: AuthResponse) -> HttpResponse:
    """A Django response for one the SDK's core produced, each ``Set-Cookie`` as it was written."""
    out = HttpResponse(response.body, status=response.status)
    if response.header("content-type") is None:
        # Django's default would describe a body it did not write (a forwarded 204, a redirect).
        del out["Content-Type"]
    for name, value in response.headers:
        if name.lower() == "set-cookie":
            cookie = _SetCookie(value)
            out.cookies[cookie.key] = cookie
        else:
            out[name] = value
    return out


class _SetCookie(Morsel[str]):
    """
    A ``Set-Cookie`` value Django sends exactly as written. Django keeps a
    response's cookies in its jar and writes each one out again from its
    parts, which would lose what the auth server set on the cookies the
    sign-in widget's frontend API answers with (their expiry, which of them
    script may read). Its parts are still read in, for code that inspects
    ``response.cookies``; changing it through Django drops the written form.
    """

    def __init__(self, header: str) -> None:
        super().__init__()
        first, *attributes = header.split(";")
        name, _, value = first.partition("=")
        # Set directly: Morsel.set would refuse a name it does not like the look of.
        self._key, self._value, self._coded_value = name.strip(), value.strip(), value.strip()
        for attribute in attributes:
            key, _, val = attribute.strip().partition("=")
            key = key.lower()
            if key in ("secure", "httponly"):
                self[key] = True
            elif key in ("expires", "path", "domain", "max-age", "samesite"):
                self[key] = val
        self._header: str | None = header.strip()

    def set(self, key: str, val: str, coded_val: str) -> None:
        self._header = None
        super().set(key, val, coded_val)

    def OutputString(self, attrs: Container[str] | None = None) -> str:
        header = getattr(self, "_header", None)
        return header if header is not None else super().OutputString(attrs)

    def output(self, attrs: Container[str] | None = None, header: str = "Set-Cookie:") -> str:
        return f"{header} {self.OutputString(attrs)}"


def _apply_set_cookie(response: HttpResponseBase, header: str) -> None:
    """Puts one of the SDK's ``Set-Cookie`` values on a Django response, through its cookie jar."""
    first, *attributes = [p.strip() for p in header.split(";")]
    name, _, value = first.partition("=")
    max_age: int | None = None
    secure = False
    samesite: Literal["Lax", "Strict", "None"] | None = None
    for attribute in attributes:
        key, _, val = attribute.partition("=")
        key = key.lower()
        if key == "max-age":
            max_age = int(val)
        elif key == "secure":
            secure = True
        elif key == "samesite" and val in ("Lax", "Strict", "None"):
            samesite = cast('Literal["Lax", "Strict", "None"]', val)
    response.set_cookie(name, value, max_age=max_age, path="/", secure=secure, httponly=True, samesite=samesite)


def _auth_request(request: HttpRequest, auth: ServerAuth | None = None) -> AuthRequest:
    req = AuthRequest(request.method or "GET", request.build_absolute_uri(), dict(request.headers))
    # Only a request the SDK forwards to the auth server's frontend API: every other body is the app's.
    if auth is not None and auth.forwards_body(req):
        req.body = request.body
    return req


class PontiveUser:
    """
    The signed-in Pontive user as Django's ``request.user``, so Django's own
    ``LoginRequiredMiddleware``, ``login_required`` and templates' ``user``
    see them. Not a model: no database row, and no Django permissions; the
    session (``.session``) carries the access token and the claims.
    """

    is_authenticated = True
    is_anonymous = False
    is_active = True
    is_staff = False
    is_superuser = False

    def __init__(self, session: Session) -> None:
        self.session = session
        self.id = self.pk = session.user.id
        self.email = session.user.email or ""
        self.name = session.user.name or ""
        self.username = session.user.username or session.user.email or session.user.id

    def get_username(self) -> str:
        return self.username

    def __str__(self) -> str:
        return self.username

    def has_perm(self, perm: str, obj: object = None) -> bool:
        return False

    def has_perms(self, perm_list: Sequence[str], obj: object = None) -> bool:
        return False

    def has_module_perms(self, app_label: str) -> bool:
        return False


def get_session(request: HttpRequest) -> Session | None:
    """The request's session, or None (``request.pontive_session`` under the middleware)."""
    if hasattr(request, "pontive_session"):
        return cast("Session | None", request.pontive_session)
    return get_auth().get_session(request.headers.get("cookie"))


class PontiveMiddleware:
    """
    Sessions for :class:`~pontive.ServerAuth`, sync or async: the sign-in
    routes under ``base_path`` (the sign-in widget's frontend API among
    them), a refresh before every other request with the
    refreshed cookie forwarded to the view (``request.COOKIES``) and set on
    the response, and in browser mode a lapsed page navigation sent through
    the handshake. The session is ``request.pontive_session``, and while
    there is one ``request.user`` is a :class:`PontiveUser` (unless Django's
    own auth signed someone in): mount it after ``AuthenticationMiddleware``.
    """

    sync_capable = True
    async_capable = True

    def __init__(self, get_response: Callable[[HttpRequest], HttpResponseBase | Awaitable[HttpResponseBase]]) -> None:
        self.get_response = get_response
        self.auth = get_auth()
        self._async = iscoroutinefunction(get_response)
        if self._async:
            markcoroutinefunction(self)

    def __call__(self, request: HttpRequest) -> HttpResponseBase | Awaitable[HttpResponseBase]:
        if self._async:
            return self.__acall__(request)
        req = _auth_request(request, self.auth)
        handled = self.auth.handle(req)
        if handled is not None:
            return to_response(handled)
        early = self._apply(request, req, self.auth.refresh(req))
        if early is not None:
            return early
        response = cast("HttpResponseBase", self.get_response(request))
        return self._finish(request, response)

    async def __acall__(self, request: HttpRequest) -> HttpResponseBase:
        req = _auth_request(request, self.auth)
        handled = await self.auth.ahandle(req)
        if handled is not None:
            return to_response(handled)
        early = self._apply(request, req, await self.auth.arefresh(req))
        if early is not None:
            return early
        response = await cast("Awaitable[HttpResponseBase]", self.get_response(request))
        return self._finish(request, response)

    def _apply(self, request: HttpRequest, req: AuthRequest, outcome: RefreshOutcome) -> HttpResponseBase | None:
        if outcome.handshake and is_page_navigation(req):
            return to_response(AuthResponse.redirect(outcome.handshake))
        request.pontive_session = outcome.session  # type: ignore[attr-defined]
        request._pontive_set_cookies = outcome.set_cookies  # type: ignore[attr-defined]
        if outcome.session is not None:
            _set_user(request, outcome.session)
        if outcome.set_cookies:
            # The view reads the refreshed session, not the one the browser sent.
            request.META["HTTP_COOKIE"] = outcome.cookie_header
            request.COOKIES = parse_cookies(outcome.cookie_header)
        return None

    @staticmethod
    def _finish(request: HttpRequest, response: HttpResponseBase) -> HttpResponseBase:
        for cookie in getattr(request, "_pontive_set_cookies", []):
            _apply_set_cookie(response, cookie)
        return response


def _set_user(request: HttpRequest, session: Session) -> None:
    """``request.user`` (and Django 5's ``request.auser``) the Pontive user, unless Django's auth signed someone in."""
    current = getattr(request, "user", None)
    if current is not None and current.is_authenticated:
        return
    user = PontiveUser(session)
    request.user = user  # type: ignore[assignment]

    async def auser() -> PontiveUser:
        return user

    request.auser = auser  # type: ignore[assignment]


def _signed_out(request: HttpRequest) -> HttpResponseBase:
    """A page load is sent to sign in and back here; anything else gets a ``401``."""
    if is_page_navigation(_auth_request(request)):
        return HttpResponseRedirect(get_auth().login_path(request.get_full_path()))
    response = HttpResponse(
        '{"error":"unauthenticated","message":"Sign in to continue."}', status=401, content_type="application/json"
    )
    response["cache-control"] = "no-store"
    return response


def login_required(view: F) -> F:
    """
    Lets a signed-in request through, for sync and async views. Signed out, a
    page load is sent to sign in and back here afterwards; anything else (a
    fetch, a form post) gets a ``401``.
    """

    if iscoroutinefunction(view):

        async def async_wrapper(request: HttpRequest, *args: Any, **kwargs: Any) -> Any:
            if get_session(request) is None:
                return _signed_out(request)
            return await view(request, *args, **kwargs)

        return cast("F", functools.wraps(view)(async_wrapper))

    def wrapper(request: HttpRequest, *args: Any, **kwargs: Any) -> Any:
        if get_session(request) is None:
            return _signed_out(request)
        return view(request, *args, **kwargs)

    return cast("F", functools.wraps(view)(wrapper))


def require_bearer(
    rs: ResourceServer,
    *,
    scopes: Sequence[str] = (),
    roles: Sequence[str] = (),
    permissions: Sequence[str] = (),
) -> Callable[[F], F]:
    """
    Requires a valid bearer token holding every scope, role and permission
    listed, for sync and async views. Sets ``request.principal``; otherwise
    answers the ``401``/``403`` itself, with its ``WWW-Authenticate`` challenge.
    The view is CSRF-exempt: a bearer token is not an ambient credential.
    """

    def decorate(view: F) -> F:
        if iscoroutinefunction(view):

            async def async_wrapper(request: HttpRequest, *args: Any, **kwargs: Any) -> Any:
                try:
                    principal: Principal = await rs.averify(
                        request.headers, scopes=scopes, roles=roles, permissions=permissions
                    )
                except (BearerError, ApprovalRequiredError) as err:
                    return to_response(err.to_response())
                request.principal = principal  # type: ignore[attr-defined]
                return await view(request, *args, **kwargs)

            return cast("F", csrf_exempt(functools.wraps(view)(async_wrapper)))

        def wrapper(request: HttpRequest, *args: Any, **kwargs: Any) -> Any:
            try:
                principal = rs.verify(request.headers, scopes=scopes, roles=roles, permissions=permissions)
            except (BearerError, ApprovalRequiredError) as err:
                return to_response(err.to_response())
            request.principal = principal  # type: ignore[attr-defined]
            return view(request, *args, **kwargs)

        return cast("F", csrf_exempt(functools.wraps(view)(wrapper)))

    return decorate


def well_known_urls(rs: ResourceServer) -> list[URLPattern]:
    """URL patterns serving ``rs``'s protected resource metadata, and the AS-metadata proxy when on."""

    @csrf_exempt
    def well_known(request: HttpRequest) -> HttpResponse:
        answered = rs.handle_well_known(request.method or "GET", request.path, request.headers)
        return to_response(answered) if answered else HttpResponse(status=404)

    return [path(p.lstrip("/"), well_known) for p in rs.well_known_paths]
