"""
Server-side sessions for web apps, as ``@pontive/server``'s
``createServerAuth`` keeps them.

Whether ``client_secret`` is set picks the mode, and nothing else does:

- **Server mode** (a confidential app, with a secret): the server holds the
  whole session in a sealed cookie, signs users in through its own routes,
  and refreshes in middleware. Needs ``session_secret``. The sign-in widget on
  the app's own page signs in through the same routes (pontive-spec 52): it
  calls the auth server's frontend API under ``{base_path}/v1/frontend``,
  which the SDK forwards, binding each flow's start to an authorization
  request it pushes, and the flow ends in a code for ``{base_path}/callback``.
- **Browser mode** (no secret: a public app, ``spa`` or ``native``): the
  browser SDK signs users in and is the only thing that refreshes. The server
  reads the access-token cookie the auth server keeps current through the
  auth proxy, and sends a lapsed page navigation through the auth server's
  session handshake.

Config falls back to the ``PONTIVE_*`` environment variables
(pontive-spec 47 §6.1); a value passed always wins.
"""

from __future__ import annotations

import json
import logging
import re
import threading
from collections.abc import Collection, Mapping
from dataclasses import dataclass, field
from typing import Any, Literal
from urllib.parse import urlencode, urljoin, urlsplit

import httpx

from ._env import env_value
from ._frontend_api import FrontendApiForward, forward_frontend_api, frontend_api_path
from ._http import Flow, HttpClients, RefreshCoordinator, arun, run
from ._jwt import DEFAULT_ALGORITHMS, TokenInvalid, check_algorithms, claims_unverified
from ._oidc import ClientAuth, Oidc, PushedRequest, TokenResponse
from ._util import is_number, now, pkce_challenge, random_value, safe_path, sha256_hex, str_claim, trim_slash
from .cookies import (
    CookieAttributes,
    clear_chunked,
    format_cookie_header,
    parse_cookies,
    read_chunked,
    serialize_cookie,
    write_chunked,
)
from .errors import (
    ConfigurationError,
    PushedAuthorizationError,
    PushedAuthorizationUnsupportedError,
    TokenEndpointError,
)
from .http import AuthRequest, AuthResponse
from .organization import (
    ORGANIZATION_ERROR_PARAM,
    SWITCH_ORGANIZATION_ROUTE,
    Organization,
    organization_from_claims,
)
from .organization import switch_organization_path as _switch_path
from .preview_hosts import (
    AUTHORIZATION_RESPONSE_MESSAGE_TYPE,
    builder_preview_preset,
    is_builder_preview_host,
    preview_callback_redirect_uri,
)
from .seal import seal, unseal
from .sign_in_error import SIGN_IN_ERROR_ROUTE, sign_in_error_code, sign_in_error_page

_logger = logging.getLogger("pontive")

#: The access token, written by the auth server wherever it writes the refresh cookie (browser mode).
ACCESS_COOKIE = "__Host-pontive_access"
#: The readable marker: the browser holds a refresh token (browser mode).
SESSION_HINT_COOKIE = "__Secure-pontive_session_state"
#: The ``type`` of the message a sign-in popup sends its opener: ``@pontive/oidc-client``'s ``POPUP_MESSAGE_TYPE``.
POPUP_MESSAGE_TYPE = "pontive:popup-complete"

DEFAULT_SCOPES = "openid email profile pontive:me:read pontive:me:manage"
DEFAULT_ACCESS_TTL_SECONDS = 900
TRANSACTION_MAX_AGE = 600
#: Sign-ins one browser can have pending at once, each completed by its own ``state``:
#: a tab's, another tab's, a start begun for the page a switch goes to. A new one is
#: added in front; past this many, the oldest goes.
PENDING_SIGN_INS = 4
#: The transaction cookie's value stays under what every browser keeps.
TRANSACTION_COOKIE_BYTES = 3800
SEVEN_DAYS = 7 * 24 * 60 * 60

#: A flow's start, under ``base_path``: the one frontend API call the SDK answers itself
#: rather than only forwarding, binding the flow to an authorization request it pushes
#: (pontive-spec 52 §14.2).
_FLOW_START = re.compile(r"v1/frontend/authflows/[^/]+/start")
#: What a start may ask the SDK to put on the authorization request it pushes.
_ASKED_KEYS = ("return_to", "organization_id", "login_hint", "invite_token")


@dataclass(frozen=True)
class SessionUser:
    id: str
    email: str | None = None
    name: str | None = None
    username: str | None = None
    picture: str | None = None
    email_verified: bool = False


@dataclass(frozen=True)
class Api:
    """
    An API of yours the app calls: a registered API (pontive-spec 44), for
    :class:`ServerAuth`'s ``api``. Sign-in names it as the RFC 8707
    ``resource`` and asks for its ``scopes`` beside the others, so the
    session's access token is addressed to it (``aud`` its identifier) and is
    refreshed for it. Send ``session.access_token`` to the API as
    ``Authorization: Bearer``. One API per sign-in.
    """

    #: The API's identifier, exactly as registered, such as ``api://acme``.
    resource: str | None
    #: The API's scopes to ask for, such as ``["read"]``.
    scopes: Collection[str] = ()


@dataclass(frozen=True)
class Session:
    """What :meth:`ServerAuth.get_session` hands the app."""

    user: SessionUser
    #: A valid access token, for calling APIs as this user. Addressed to the API the app signs in
    #: for (``api``), which accepts it as ``Authorization: Bearer``; without one, to the app itself.
    access_token: str = field(repr=False)
    #: When the access token expires, in seconds since the epoch.
    expires_at: float
    #: The issuer's session id (``sid``), when it sent one.
    session_id: str | None = None
    #: The organization the session acts in, or None: every B2C session, and a B2B one with none picked.
    organization: Organization | None = None
    #: Every claim of the access token, the claims template's among them. Check a claim's type before using it.
    claims: Mapping[str, Any] = field(default_factory=dict, repr=False)


@dataclass
class RefreshOutcome:
    """What a refresh produced, for the middleware to apply."""

    #: The session after the refresh, or None when there is none (or it could not be refreshed).
    session: Session | None
    #: ``Set-Cookie`` values for the response. Empty when nothing changed.
    set_cookies: list[str]
    #: The request's ``Cookie`` header as whatever handles this request next should see it.
    cookie_header: str
    #: Browser mode: a path to send a page navigation through to renew a lapsed access token.
    handshake: str | None = None


@dataclass(frozen=True)
class ProviderProps:
    """The browser ``<Provider>``'s inputs the server knows."""

    app_id: str
    #: Where the widgets reach the frontend API on this origin: this SDK's routes,
    #: ``base_path``, which forward it (server mode), or the auth proxy's path (browser mode).
    domain: str
    #: ``"server"`` in server mode, where this server holds the session (pontive-spec 52):
    #: the widgets keep none, and a sign-in ends in a code for the SDK's callback. None in browser mode.
    mode: Literal["server"] | None = None
    #: Server mode: the app's sign-in and sign-up pages (``sign_in_path``, ``sign_up_path``).
    signin_url: str | None = None
    signup_url: str | None = None
    #: Server mode: the auth domain, the issuer.
    issuer: str | None = None
    #: Server mode: the scopes the SDK signs in with.
    scope: str | None = None

    def to_dict(self) -> dict[str, str]:
        """
        The props as the page's ``<pont-provider>`` takes them, by its property
        names (``appId``, ``signinUrl``, …), the unset ones left out. Give a
        template them as JSON, escaped for the page: Jinja's
        ``{{ props | tojson }}``, Django's ``json_script``.
        """
        named = {
            "appId": self.app_id,
            "domain": self.domain,
            "mode": self.mode,
            "signinUrl": self.signin_url,
            "signupUrl": self.signup_url,
            "issuer": self.issuer,
            "scope": self.scope,
        }
        return {key: value for key, value in named.items() if value is not None}


@dataclass
class _Pending:
    stored: dict[str, Any]
    cookies: dict[str, str]


def is_page_navigation(request: AuthRequest) -> bool:
    """
    Whether a request is the browser loading a page, the one kind of request a
    redirect through the handshake can serve. A fetch or a form post would get
    the handshake's redirect chain instead of what it asked for.
    """
    if request.method != "GET":
        return False
    mode = request.headers.get("sec-fetch-mode")
    if mode:
        return bool(mode == "navigate")
    return "text/html" in (request.headers.get("accept") or "")


def _user_from(claims: Mapping[str, Any], *, join_names: bool) -> dict[str, Any]:
    name = str_claim(claims, "name")
    if name is None and join_names:
        joined = " ".join(p for p in (str_claim(claims, "given_name"), str_claim(claims, "family_name")) if p)
        name = joined or None
    if name is None:
        name = str_claim(claims, "email")
    user = {
        "id": str_claim(claims, "sub") or "",
        "email": str_claim(claims, "email"),
        "name": name,
        "username": str_claim(claims, "preferred_username"),
        "picture": str_claim(claims, "picture"),
        "emailVerified": claims.get("email_verified") is True,
    }
    # As JSON.stringify drops undefined: the sealed payload is @pontive/server's.
    return {k: v for k, v in user.items() if v is not None}


def _session_user(user: Any) -> SessionUser:
    u = user if isinstance(user, dict) else {}

    def s(key: str) -> str | None:
        return u.get(key) if isinstance(u.get(key), str) else None

    return SessionUser(
        id=s("id") or "",
        email=s("email"),
        name=s("name"),
        username=s("username"),
        picture=s("picture"),
        email_verified=u.get("emailVerified") is True,
    )


def _json_error(status: int, error: str, description: str) -> AuthResponse:
    """An OAuth-shaped JSON refusal that no cache keeps."""
    return AuthResponse.json_response(
        {"error": error, "error_description": description}, status, {"cache-control": "no-store"}
    )


def _asked_authorization_request(value: Any) -> dict[str, str]:
    """What a start asks the SDK to put on the authorization request it pushes: the four strings, nothing else."""
    if not isinstance(value, dict):
        return {}
    return {key: value[key] for key in _ASKED_KEYS if isinstance(value.get(key), str) and value[key]}


def _request_uri_refused(status: int, body: bytes) -> bool:
    """
    The start refused its ``request_uri`` as spent, expired or another app's:
    the code ``invalid_request_uri``, or a message that leads with it
    (identity-svc's wording, which a gateway may pass on under a generic
    code). Read as the browser SDK reads an error body: an ``{"error": {"code",
    "message"}}`` envelope, flat ``code``/``message``, or OAuth's
    ``error``/``error_description``.
    """
    if status < 400:
        return False
    try:
        data = json.loads(body)
    except (ValueError, RecursionError):
        return False
    if not isinstance(data, dict):
        return False
    envelope = data["error"] if isinstance(data.get("error"), dict) else {}

    def first(*values: Any) -> Any:
        return next((v for v in values if v is not None), None)

    code = first(envelope.get("code"), data.get("code"), data["error"] if isinstance(data.get("error"), str) else None)
    message = first(envelope.get("message"), data.get("message"), data.get("error_description"))
    return code == "invalid_request_uri" or (isinstance(message, str) and message.startswith("invalid_request_uri:"))


def _json_script(data: Any) -> str:
    """JSON for a ``<script type="application/json">`` block: nothing in it can end the script."""
    return json.dumps(data, separators=(",", ":")).replace("<", "\\u003c")


def _html_response(body: str, csp: str, extra: list[tuple[str, str]] | None = None) -> AuthResponse:
    headers = [
        ("content-type", "text/html; charset=utf-8"),
        ("cache-control", "no-store"),
        ("content-security-policy", csp),
        ("x-content-type-options", "nosniff"),
        *(extra or []),
    ]
    return AuthResponse(200, headers, body.encode("utf-8"))


def _popup_response(location: str, origin: str, set_cookies: list[str]) -> AuthResponse:
    """
    The end of a sign-in that ran in a popup: hands ``location`` to the window
    that opened it, by ``postMessage`` to ``origin`` only, and closes. Opened
    without an opener, it goes there itself.
    """
    data = _json_script({"message": {"type": POPUP_MESSAGE_TYPE, "url": location}, "origin": origin})
    body = (
        '<!doctype html><meta charset="utf-8"><title>Signing in</title>'
        f'<script type="application/json" id="pontive-popup">{data}</script>'
        '<script>(function(){var d=JSON.parse(document.getElementById("pontive-popup").textContent);'
        "var go=function(){window.location.replace(d.message.url)};"
        "if(window.opener&&window.opener!==window){try{window.opener.postMessage(d.message,d.origin)}catch(e){}"
        "window.close();setTimeout(go,1000)}else{go()}})()</script>"
    )
    return _html_response(
        body, "default-src 'none'; script-src 'unsafe-inline'", [("set-cookie", c) for c in set_cookies]
    )


def _preview_sign_in_page(popup_url: str, auth_origin: str, callback_url: str) -> AuthResponse:
    """
    The page a sign-in on an app builder's preview starts from when it was not
    opened in a popup: it opens the popup inside the click, takes the
    authorization response only from that popup on the auth domain's origin,
    forwards it to the callback route on this origin, and goes there.
    """
    nonce = random_value()
    data = _json_script(
        {
            "popupUrl": popup_url,
            "authOrigin": auth_origin,
            "callbackUrl": callback_url,
            "type": AUTHORIZATION_RESPONSE_MESSAGE_TYPE,
        }
    )
    body = (
        '<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">'
        "<title>Sign in</title>"
        "<style>body{font-family:system-ui,sans-serif;margin:4rem auto;max-width:28rem;padding:0 1rem}</style>"
        '<p>This preview signs in in a new window.</p><p><button id="go" type="button">Sign in</button></p>'
        '<p id="status"></p>'
        f'<script type="application/json" id="pontive-preview-signin">{data}</script>'
        f'<script nonce="{nonce}">(function(){{var d=JSON.parse(document.getElementById("pontive-preview-signin")'
        ".textContent);"
        'var s=document.getElementById("status");var w=null;'
        'window.addEventListener("message",function(e){if(!w||e.source!==w||e.origin!==d.authOrigin)return;'
        'var m=e.data;if(!m||m.type!==d.type||!m.response||typeof m.response!=="object")return;'
        'var u=new URL(d.callbackUrl);["code","state","iss","error","error_description","error_uri"].forEach('
        "function(k){"
        'var v=m.response[k];if(typeof v==="string")u.searchParams.set(k,v)});try{w.close()}catch(x){}'
        "if(u.origin===location.origin)location.replace(u.toString())});"
        'document.getElementById("go").addEventListener("click",function(){'
        'w=window.open(d.popupUrl,"pontive_signin_popup","popup=yes,width=500,height=680");'
        's.textContent=w?"Finish signing in in the new window.":"The sign-in window was blocked. '
        'Allow popups for this site and try again."})})()</script>'
    )
    csp = (
        f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'unsafe-inline'; "
        "base-uri 'none'; form-action 'none'"
    )
    return _html_response(body, csp, [("referrer-policy", "no-referrer")])


def _proxy_hops(value: int | None, env: Mapping[str, str] | None) -> int:
    """``proxy_hops``, else ``PONTIVE_PROXY_HOPS``, else 1: a whole number, 1 or more."""
    hops: object = value
    if hops is None:
        raw = env_value("proxy_hops", env)
        try:
            number = float(raw) if raw is not None else 1.0
        except ValueError:
            number = float("nan")
        hops = int(number) if number.is_integer() else number
    if not isinstance(hops, int) or isinstance(hops, bool) or hops < 1:
        raise ConfigurationError(
            "pontive: proxy_hops must be a whole number, 1 or more (pass it, or set PONTIVE_PROXY_HOPS)"
        )
    return hops


def _origin_of(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.scheme.lower()}://{parts.netloc.lower()}"


def _with_query(url: str, params: Mapping[str, str]) -> str:
    parts = urlsplit(url)
    existing = parts.query
    query = urlencode(params)
    joined = f"{existing}&{query}" if existing and query else existing or query
    return parts._replace(query=joined).geturl()


class ServerAuth:
    """
    Server-side sessions: routes for signing in and out, a read-only
    :meth:`get_session`, and :meth:`refresh` for middleware that keeps the
    session's access token current without ever spending a refresh token
    twice. The framework adapters (``pontive.fastapi``, ``pontive.flask``,
    ``pontive.django``) wrap it; use it directly from anything else.
    """

    def __init__(
        self,
        *,
        issuer: str | None = None,
        client_id: str | None = None,
        client_secret: str | None = None,
        session_secret: str | None = None,
        base_url: str | None = None,
        auth_path: str = "/__pontive",
        scopes: str = DEFAULT_SCOPES,
        api: Api | None = None,
        base_path: str = "/api/auth",
        redirect_uri: str | None = None,
        sign_in_path: str | None = None,
        sign_up_path: str = "/signup",
        after_sign_in_path: str = "/",
        after_sign_out_path: str = "/",
        prompt: str | None = None,
        cookie_name: str = "pontive_session",
        secure_cookies: bool | None = None,
        iframe_safe: bool | Literal["auto"] = "auto",
        preview_callback: Literal["auto", "always", "never"] = "auto",
        session_max_age_seconds: int = SEVEN_DAYS,
        refresh_skew_seconds: float = 60,
        leeway_seconds: float = 60,
        algorithms: Collection[str] = DEFAULT_ALGORITHMS,
        proxy_hops: int | None = None,
        http_client: httpx.Client | None = None,
        async_http_client: httpx.AsyncClient | None = None,
        logger: logging.Logger | None = None,
        env: Mapping[str, str] | None = None,
    ) -> None:
        issuer = issuer or env_value("issuer", env)
        client_id = client_id or env_value("client_id", env)
        client_secret = client_secret or env_value("client_secret", env)
        session_secret = session_secret or env_value("session_secret", env)

        #: ``server``: a confidential app holding its own session. ``browser``: the browser SDK's session, read.
        self.mode: Literal["server", "browser"] = "server" if client_secret else "browser"
        if not issuer:
            raise ConfigurationError("pontive: issuer is required (pass it, or set PONTIVE_ISSUER)")
        if not client_id:
            raise ConfigurationError("pontive: client_id is required (pass it, or set PONTIVE_CLIENT_ID)")
        if self.mode == "server":
            if not session_secret:
                raise ConfigurationError("pontive: session_secret is required (pass it, or set PONTIVE_SESSION_SECRET)")
            if len(session_secret) < 32:
                raise ConfigurationError("pontive: session_secret must be at least 32 characters")
        if base_url is not None:
            parts = urlsplit(base_url)
            if not parts.scheme or not parts.netloc:
                raise ConfigurationError(f'pontive: base_url "{base_url}" is not an absolute URL')
        hops = _proxy_hops(proxy_hops, env)

        self.issuer = trim_slash(issuer)
        self.client_id = client_id
        self._client_secret = client_secret or None
        self._session_secret = session_secret or ""
        self.base_url = _origin_of(base_url) if base_url else None
        self.auth_path = trim_slash(auth_path)
        #: The API sign-in names as its ``resource`` (``api``), or None.
        self.resource: str | None = None
        if api is not None:
            resource = (api.resource or "").strip()
            if not resource:
                raise ConfigurationError(
                    "pontive: api.resource is required, the API's identifier "
                    "(pass it, or set the variable you read it from)"
                )
            for scope in api.scopes:
                if not scope or any(c.isspace() for c in scope):
                    raise ConfigurationError(f'pontive: api.scopes holds "{scope}", which is not a scope')
            self.resource = resource
        #: The scopes sign-in asks for: ``scopes``, then the API's, each once.
        self.scopes = " ".join(dict.fromkeys([*scopes.split(), *(api.scopes if api else ())]))
        self.base_path = trim_slash(base_path)
        self.redirect_uri = redirect_uri
        # Named, the app's own sign-in page: its failed sign-ins land there with
        # ?error=. Not named (an app that signs in on the hosted page), they land
        # on the SDK's error page, since such an app has no /login. A sign-in on
        # the app's own page (embedded) lands there either way.
        self.sign_in_path = sign_in_path or "/login"
        self._own_sign_in_page = sign_in_path is not None
        #: The app's own sign-up page, rendering the sign-up widget: the provider's ``signup_url``.
        self.sign_up_path = sign_up_path
        self.after_sign_in_path = after_sign_in_path
        #: Where a sign-out lands, registered on the app as a post-logout redirect URI.
        self.after_sign_out_path = after_sign_out_path
        self.prompt = prompt
        self.cookie_name = cookie_name
        self.secure_cookies = secure_cookies
        self.iframe_safe = iframe_safe
        self.preview_callback = preview_callback
        self.session_max_age_seconds = session_max_age_seconds
        self.refresh_skew_seconds = refresh_skew_seconds
        self.leeway_seconds = leeway_seconds
        #: How many proxies stand in front of this server (``proxy_hops``): where the forwarder
        #: reads the user's address in ``X-Forwarded-For`` (pontive-spec 52 §14.4).
        self.proxy_hops = hops
        self._log = logger or _logger
        self._http = HttpClients(http_client, async_http_client)
        self._oidc = Oidc(check_algorithms(algorithms))
        self._client = ClientAuth(self.issuer, client_id, self._client_secret)
        self._tx_cookie = f"{cookie_name}_tx"
        self._frontend_api = FrontendApiForward(
            issuer=self.issuer,
            base_path=self.base_path,
            own_cookie=self._own_cookie,
            client_id=client_id,
            client_secret=self._client_secret or "",
            proxy_hops=hops,
            logger=self._log,
        )
        self._coordinator: RefreshCoordinator[dict[str, Any] | None] = RefreshCoordinator()
        self._profiles_lock = threading.Lock()
        self._profiles: dict[str, tuple[float, dict[str, Any] | None]] = {}

    def __repr__(self) -> str:
        return f"ServerAuth(issuer={self.issuer!r}, client_id={self.client_id!r}, mode={self.mode!r})"

    # --- paths -------------------------------------------------------------------

    def login_path(
        self,
        return_to: str | None = None,
        *,
        organization_id: str | None = None,
        login_hint: str | None = None,
        invite_token: str | None = None,
    ) -> str:
        """
        The path that starts a sign-in (server mode), landing on ``return_to`` afterwards.

        ``organization_id``, ``login_hint`` and ``invite_token`` are passed on to the
        authorization request.
        """
        params = {
            "returnTo": return_to,
            "organization_id": organization_id,
            "login_hint": login_hint,
            "invite_token": invite_token,
        }
        query = urlencode({k: v for k, v in params.items() if v})
        return f"{self.base_path}/login" + (f"?{query}" if query else "")

    def logout_path(self) -> str:
        return f"{self.base_path}/logout"

    def switch_organization_path(self, organization_id: str, return_to: str = "/") -> str:
        """The path that moves the session to another organization, then lands on ``return_to``."""
        return _switch_path(self.base_path, organization_id, return_to)

    def provider_props(self) -> ProviderProps:
        """
        The browser provider's inputs. In server mode the widgets run in server
        mode too (pontive-spec 52): the frontend API through this SDK's own
        routes (``domain`` is ``base_path``), each flow bound to an
        authorization request this server pushes, ending in a code for its
        callback. Nothing to configure: rendering the sign-in widget is
        embedded sign-in.
        """
        if self.mode == "browser":
            return ProviderProps(app_id=self.client_id, domain=self.auth_path)
        return ProviderProps(
            app_id=self.client_id,
            domain=self.base_path,
            mode="server",
            signin_url=self.sign_in_path,
            signup_url=self.sign_up_path,
            issuer=self.issuer,
            scope=self.scopes,
        )

    # --- request helpers -----------------------------------------------------------

    def public_origin(self, request: AuthRequest) -> str:
        """``base_url``, else ``X-Forwarded-Proto``/``X-Forwarded-Host``, else the request's own."""
        if self.base_url:
            return self.base_url
        forwarded = (request.headers.get("x-forwarded-host") or "").split(",")[0].strip()
        host = forwarded or (request.headers.get("host") or "").strip()
        if host:
            proto = (request.headers.get("x-forwarded-proto") or "").split(",")[0].strip()
            proto = proto or urlsplit(request.url).scheme
            candidate = urlsplit(f"{proto}://{host}")
            if candidate.scheme in ("http", "https") and candidate.netloc and "/" not in host and "@" not in host:
                return _origin_of(f"{proto}://{host}")
        return _origin_of(request.url)

    def _secure(self, request: AuthRequest) -> bool:
        if self.secure_cookies is not None:
            return self.secure_cookies
        return self.public_origin(request).startswith("https:")

    def _cross_site(self, request: AuthRequest) -> bool:
        # On an app builder's preview host the page is framed on the builder's site, where Lax is never sent.
        if self.iframe_safe is True:
            return True
        if self.iframe_safe == "auto":
            return is_builder_preview_host(urlsplit(self.public_origin(request)).hostname or "")
        return False

    def _cookie_attrs(self, request: AuthRequest, max_age: int) -> CookieAttributes:
        if self._cross_site(request):
            return CookieAttributes(max_age=max_age, secure=True, same_site="None")
        return CookieAttributes(max_age=max_age, secure=self._secure(request))

    def _uses_preview_callback(self, request: AuthRequest) -> bool:
        if self.preview_callback == "always":
            return True
        return self.preview_callback == "auto" and builder_preview_preset(self.public_origin(request)) is not None

    def _callback_url(self, request: AuthRequest) -> str:
        return f"{self.public_origin(request)}{self.base_path}/callback"

    def _redirect_uri(self, request: AuthRequest) -> str:
        if self._uses_preview_callback(request):
            return preview_callback_redirect_uri(self.issuer, self.public_origin(request))
        return self.redirect_uri or self._callback_url(request)

    def _to_sign_in(self, request: AuthRequest, error: str | None = None) -> str:
        url = urljoin(self.public_origin(request) + "/", self.sign_in_path)
        return _with_query(url, {"error": error}) if error else url

    def _login_url(self, request: AuthRequest, return_to: str | None = None) -> str:
        url = f"{self.public_origin(request)}{self.base_path}/login"
        return _with_query(url, {"returnTo": return_to}) if return_to else url

    def _failed_sign_in(self, request: AuthRequest, error: str, tx: dict[str, Any] | None) -> str:
        """
        Where a failed sign-in lands: the app's sign-in page when it ran there
        (embedded) or the app named one, else the SDK's error page, since an
        app that signs in on the hosted page has no ``/login``.
        """
        if (tx and tx.get("embedded") is True) or self._own_sign_in_page:
            return self._to_sign_in(request, error)
        query = {"error": sign_in_error_code(error)}
        if tx and tx.get("returnTo"):
            query["returnTo"] = str(tx["returnTo"])
        return _with_query(f"{self.public_origin(request)}{self.base_path}/{SIGN_IN_ERROR_ROUTE}", query)

    def _after_sign_out(self, request: AuthRequest) -> str:
        return urljoin(self.public_origin(request) + "/", self.after_sign_out_path)

    # --- the sealed session (server mode) --------------------------------------------

    def _read_stored(self, cookies: dict[str, str]) -> dict[str, Any] | None:
        raw = read_chunked(cookies, self.cookie_name)
        if raw is None:
            return None
        stored = unseal(raw, self._session_secret)
        if stored is None:
            self._log.warning("[pontive] session cookie could not be read (sealed with another secret, or truncated)")
            return None
        if not isinstance(stored.get("accessToken"), str) or not isinstance(stored.get("expiresAt"), (int, float)):
            return None
        return stored

    def _write_stored(self, cookies: dict[str, str], stored: dict[str, Any], request: AuthRequest) -> list[str]:
        payload = {k: v for k, v in stored.items() if k not in ("iat", "exp") and v is not None}
        sealed = seal(payload, self._session_secret, self.session_max_age_seconds)
        return write_chunked(
            cookies, self.cookie_name, sealed, self._cookie_attrs(request, self.session_max_age_seconds)
        )

    @staticmethod
    def _public_session(stored: Mapping[str, Any]) -> Session:
        # The organization and the claims are read from the access token each
        # time rather than stored beside it, so they can never disagree with it.
        claims = claims_unverified(stored["accessToken"])
        sid = stored.get("sessionId")
        return Session(
            user=_session_user(stored.get("user")),
            access_token=stored["accessToken"],
            expires_at=stored["expiresAt"] / 1000,
            session_id=sid if isinstance(sid, str) else None,
            organization=organization_from_claims(claims),
            claims=claims,
        )

    @staticmethod
    def _expires_at_ms(tokens: TokenResponse) -> int:
        return int((now() + (tokens.expires_in or DEFAULT_ACCESS_TTL_SECONDS)) * 1000)

    @classmethod
    def _renewed(cls, stored: dict[str, Any], tokens: TokenResponse) -> dict[str, Any]:
        return {
            **stored,
            "accessToken": tokens.access_token,
            # A response without one means rotation is off: the token in hand is still current.
            "refreshToken": tokens.refresh_token or stored.get("refreshToken"),
            "expiresAt": cls._expires_at_ms(tokens),
        }

    # --- sign-ins pending in this browser (server mode) ---------------------------------

    def _own_cookie(self, name: str) -> bool:
        """The app's own cookies, its session (and its chunks) and sign-in transaction: never forwarded."""
        return name in (self.cookie_name, self._tx_cookie) or name.startswith(f"{self.cookie_name}.")

    def _pending_sign_ins(self, cookies: dict[str, str]) -> list[dict[str, Any]]:
        """The sign-ins pending in this browser, newest first, none older than the transaction's lifetime."""
        raw = cookies.get(self._tx_cookie)
        sealed = unseal(raw, self._session_secret) if raw else None
        pending = sealed.get("pending") if sealed else None
        current = now() * 1000
        return [
            tx
            for tx in (pending if isinstance(pending, list) else [])
            if isinstance(tx, dict)
            and isinstance(tx.get("state"), str)
            and is_number(tx.get("at"))
            and current - tx["at"] < TRANSACTION_MAX_AGE * 1000
        ]

    def _transaction_cookie(self, request: AuthRequest, pending: list[dict[str, Any]]) -> str:
        """
        The transaction cookie holding ``pending``, newest first: as many as
        fit, dropping the oldest, the newest always. None: the cookie is cleared.
        """
        for kept in range(min(len(pending), PENDING_SIGN_INS), 0, -1):
            sealed = seal({"pending": pending[:kept]}, self._session_secret, TRANSACTION_MAX_AGE)
            if kept == 1 or len(sealed) + len(self._tx_cookie) + 1 <= TRANSACTION_COOKIE_BYTES:
                return serialize_cookie(self._tx_cookie, sealed, self._cookie_attrs(request, TRANSACTION_MAX_AGE))
        return serialize_cookie(self._tx_cookie, "", self._cookie_attrs(request, 0))

    def _with_sign_in(self, request: AuthRequest, tx: dict[str, Any]) -> str:
        """The transaction cookie with ``tx`` added in front of the sign-ins this browser already has pending."""
        pending = self._pending_sign_ins(parse_cookies(request.headers.get("cookie")))
        return self._transaction_cookie(
            request, [{**tx, "at": int(now() * 1000)}, *(p for p in pending if p.get("state") != tx["state"])]
        )

    # --- server mode routes ----------------------------------------------------------

    def _sign_in(self, request: AuthRequest) -> Flow[AuthResponse]:
        query = request.query
        preview = self._uses_preview_callback(request)
        popup = query.get("popup") == "1"

        # On a builder preview the response comes back to the window that opened
        # the popup, so a sign-in not started in one starts from a page that opens it.
        if preview and not popup:
            popup_url = _with_query(f"{self.public_origin(request)}{self.base_path}/login", {**query, "popup": "1"})
            return _preview_sign_in_page(popup_url, _origin_of(self.issuer), self._callback_url(request))

        tx: dict[str, Any] = {
            "state": random_value(),
            "verifier": random_value(),
            "nonce": random_value(),
            "returnTo": safe_path(query.get("returnTo") or query.get("next"), self.after_sign_in_path),
            "popup": popup,
            "redirectUri": self._redirect_uri(request),
            "previewCallback": preview,
        }
        location = yield from self._oidc.authorization_url(
            self._client,
            redirect_uri=tx["redirectUri"],
            scopes=self.scopes,
            state=tx["state"],
            nonce=tx["nonce"],
            code_challenge=pkce_challenge(tx["verifier"]),
            prompt=self.prompt,
            # The organization the app wants this sign-in to start in; the user is never asked to pick one.
            organization_id=query.get("organization_id") or None,
            # Pre-fills the sign-in page with the address the user is expected to sign in with.
            login_hint=query.get("login_hint") or None,
            resource=self.resource,
            # The invitation this sign-in accepts: an invitation's link lands on the app's
            # initiate_login_uri with it, and the issuer carries it on to the sign-in page,
            # whose flow accepts it (pontive-spec 06 D4).
            invite_token=query.get("invite_token") or None,
        )
        return AuthResponse.redirect(location, [self._with_sign_in(request, tx)])

    def _from_this_origin(self, request: AuthRequest) -> bool:
        """
        Whether a request comes from a page on this app's own origin: the
        browser's ``Sec-Fetch-Site``, else a matching ``Origin``. Neither, and
        it is refused: a cross-site page must not be able to start a sign-in here.
        """
        site: str | None = request.headers.get("sec-fetch-site")
        if site:
            return site == "same-origin"
        origin: str | None = request.headers.get("origin")
        return origin == self.public_origin(request)

    def _push_for(
        self, request: AuthRequest, asked: Mapping[str, str]
    ) -> Flow[tuple[dict[str, Any], PushedRequest] | AuthResponse]:
        """
        Builds a sign-in's transaction as ``login`` does, marked ``embedded``,
        and pushes its authorization request with the client's credentials.
        The request's ``return_to``, ``organization_id``, ``login_hint`` and
        ``invite_token`` are the start's; the flow takes them from the request,
        so the page cannot widen it. A response when the push failed.
        """
        tx: dict[str, Any] = {
            "state": random_value(),
            "verifier": random_value(),
            "nonce": random_value(),
            "returnTo": safe_path(asked.get("return_to"), self.after_sign_in_path),
            "popup": False,
            "redirectUri": self._redirect_uri(request),
            "previewCallback": False,
            "embedded": True,
        }
        try:
            pushed = yield from self._oidc.push_authorization_request(
                self._client,
                redirect_uri=tx["redirectUri"],
                scopes=self.scopes,
                state=tx["state"],
                nonce=tx["nonce"],
                code_challenge=pkce_challenge(tx["verifier"]),
                prompt=self.prompt,
                organization_id=asked.get("organization_id"),
                login_hint=asked.get("login_hint"),
                resource=self.resource,
                invite_token=asked.get("invite_token"),
                auth_base_url=f"{self.public_origin(request)}{self.base_path}",
            )
        except PushedAuthorizationUnsupportedError as err:
            self._log.warning("[pontive] embedded sign-in needs pushed authorization requests: %s", err)
            return _json_error(501, "par_unsupported", str(err))
        except PushedAuthorizationError as err:
            self._log.warning("[pontive] the issuer refused the pushed authorization request: %s", err)
            return _json_error(502, err.code, err.description or "the issuer refused the authorization request")
        except Exception as err:
            self._log.warning("[pontive] could not push the authorization request: %s", err)
            return _json_error(502, "server_error", "could not reach the issuer")
        return tx, pushed

    def _start_flow(self, request: AuthRequest) -> Flow[AuthResponse]:
        """
        ``POST {base_path}/v1/frontend/authflows/{intent}/start`` (pontive-spec
        52 §14.2): an embedded flow's start, one request from the page. The
        widget sends what the authorization request should carry as
        ``authorization_request``; this pushes the request, sends the start on
        bound to it (``request_uri``) by the forwarder's rules, and answers the
        auth server's response with the sign-in's transaction cookie, which
        the ``callback`` route reads when the flow ends in a code. A request
        refused on the way (``invalid_request_uri``) is pushed again once.
        """
        if not self._from_this_origin(request):
            return _json_error(403, "forbidden", "only a page on this app's origin can start a sign-in here")
        # A builder preview signs in through the hosted preview callback in a popup;
        # an embedded flow's code goes to this app's callback in the page itself,
        # which a preview's host is not registered for.
        if self._uses_preview_callback(request):
            return _json_error(
                501,
                "unsupported_on_preview",
                "embedded sign-in is not available on an app builder's preview; "
                f"sign in through {self.base_path}/login",
            )
        try:
            body = json.loads(request.body or b"")
        except (ValueError, RecursionError):
            body = None
        if not isinstance(body, dict):
            return _json_error(400, "invalid_request", "a flow's start is a JSON object")

        asked = _asked_authorization_request(body.pop("authorization_request", None))
        for attempt in (1, 2):
            pushed = yield from self._push_for(request, asked)
            if isinstance(pushed, AuthResponse):
                return pushed
            tx, pushed_request = pushed
            body["request_uri"] = pushed_request.request_uri
            sent = json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            started = yield from forward_frontend_api(request, self._frontend_api, sent)
            assert started is not None  # the route is under the frontend API
            if attempt == 1 and _request_uri_refused(started.status, started.body):
                continue
            # The flow cookie the auth server set, then, once the flow is started, the transaction.
            if 200 <= started.status < 300:
                started.headers.append(("set-cookie", self._with_sign_in(request, tx)))
            return started
        raise AssertionError("unreachable")  # pragma: no cover

    def _callback(self, request: AuthRequest) -> Flow[AuthResponse]:
        query = request.query
        cookies = parse_cookies(request.headers.get("cookie"))
        # The pending sign-in this callback ends, found by its state, and used
        # once whatever happens next. The others pending in this browser (another
        # tab's, a start begun for another page) stay for their own callbacks. An
        # answer without a state (an issuer's error may leave it out) can only be
        # the browser's one pending sign-in.
        state = query.get("state")
        pending = self._pending_sign_ins(cookies)
        tx: dict[str, Any] | None
        if state:
            tx = next((p for p in pending if p["state"] == state), None)
        else:
            tx = pending[0] if len(pending) == 1 else None
        set_cookies = [self._transaction_cookie(request, [p for p in pending if p is not tx])] if tx else []
        code = query.get("code")

        def finish(location: str) -> AuthResponse:
            # A popup sign-in hands back to its opener, unless it went through the
            # hosted preview callback, which handed back already.
            if tx and tx.get("popup") and not tx.get("previewCallback"):
                return _popup_response(location, self.public_origin(request), set_cookies)
            return AuthResponse.redirect(location, set_cookies)

        issuer_error = query.get("error")
        if issuer_error:
            description = query.get("error_description")
            self._log.warning(
                "[pontive] sign-in failed: the authorization server answered %s%s",
                json.dumps(issuer_error),
                f": {json.dumps(description)}" if description else "",
            )
            return finish(self._failed_sign_in(request, issuer_error, tx))
        if not tx or not code or state != tx.get("state"):
            self._log.warning(
                "[pontive] sign-in failed: the callback matched no sign-in in progress here "
                "(it expired, was used, or began in another browser)"
            )
            return finish(self._failed_sign_in(request, "invalid_state", tx))
        # A response forwarded from the hosted preview callback names its issuer (RFC 9207).
        iss = query.get("iss")
        if tx.get("previewCallback") and iss is not None and iss != self.issuer:
            return finish(self._failed_sign_in(request, "invalid_issuer", tx))

        try:
            redirect_uri = tx.get("redirectUri") or self._redirect_uri(request)
            tokens = yield from self._oidc.token(
                self._client,
                {
                    "grant_type": "authorization_code",
                    "code": code,
                    "code_verifier": str(tx.get("verifier")),
                    # Exactly as the authorization request named it.
                    "redirect_uri": str(redirect_uri),
                },
            )
            if not tokens.id_token:
                raise ValueError("the token response carried no id_token; is the openid scope requested?")
            claims = yield from self._oidc.verify(
                tokens.id_token, issuer=self.issuer, audience=self.client_id, leeway=self.leeway_seconds
            )
            if claims.get("nonce") != tx.get("nonce"):
                raise ValueError("id_token nonce does not match the sign-in request")
            sid = claims.get("sid")
            stored = {
                "user": _user_from(claims, join_names=True),
                "accessToken": tokens.access_token,
                "refreshToken": tokens.refresh_token,
                "expiresAt": self._expires_at_ms(tokens),
                "sessionId": sid if isinstance(sid, str) else None,
                # Signed in on the app's own page: logout revokes rather than ending the issuer's session.
                "embedded": True if tx.get("embedded") is True else None,
            }
            set_cookies.extend(self._write_stored(cookies, stored, request))
        except Exception as err:
            self._log.warning("[pontive] sign-in failed: %s", err)
            return finish(self._failed_sign_in(request, "exchange_failed", tx))

        return finish(urljoin(self.public_origin(request) + "/", str(tx.get("returnTo") or "/")))

    def _sign_out(self, request: AuthRequest) -> Flow[AuthResponse]:
        cookies = parse_cookies(request.headers.get("cookie"))
        # Read before clearing: the session holds the sid the issuer's logout needs.
        stored = self._read_stored(cookies)
        set_cookies = clear_chunked(cookies, self.cookie_name, self._cookie_attrs(request, 0))
        location = self._after_sign_out(request)

        # Signed in embedded: no browser holds the session at the issuer, and one
        # the browser may hold there for another app is not this one. Revoking the
        # refresh token with the client's credentials ends it (pontive-spec 52 §7);
        # the end-session endpoint is not visited.
        if stored and stored.get("embedded") is True:
            yield from self._revoke_embedded(stored)
            return AuthResponse.redirect(location, set_cookies)

        try:
            ended = yield from self._oidc.end_session_url(
                self._client,
                post_logout_redirect_uri=location,
                session_id=stored.get("sessionId") if stored else None,
            )
            location = ended or location
        except Exception as err:
            # An unreachable issuer must not stop the local sign-out.
            self._log.warning("[pontive] could not reach the issuer to end its session: %s", err)
        return AuthResponse.redirect(location, set_cookies)

    def _revoke_embedded(self, stored: Mapping[str, Any]) -> Flow[None]:
        """Revokes an embedded session's refresh token. Logged only: a failure must not stop the local sign-out."""
        refresh_token = stored.get("refreshToken")
        if not isinstance(refresh_token, str) or not refresh_token:
            self._log.warning(
                "[pontive] the embedded session has no refresh token to revoke; its issuer session ends when it expires"
            )
            return
        try:
            status = yield from self._oidc.revoke_token(self._client, refresh_token, "refresh_token")
        except Exception as err:
            self._log.warning("[pontive] could not reach the issuer to revoke the embedded session: %s", err)
            return
        if status is None:
            self._log.warning(
                "[pontive] the issuer offers no revocation_endpoint; the embedded session ends when it expires"
            )
        elif not 200 <= status < 300:
            self._log.warning("[pontive] revoking the embedded session's refresh token answered %s", status)

    def _switch_organization(self, request: AuthRequest) -> Flow[AuthResponse]:
        """
        Moves the session to another organization: a refresh that names it. A
        refusal leaves the session exactly as it was and says why on the return
        path, because a refused switch is not a sign-out.
        """
        query = request.query
        cookies = parse_cookies(request.headers.get("cookie"))
        return_to = safe_path(query.get("returnTo"), self.after_sign_in_path)
        organization_id = query.get("organization_id")

        def back(error: str | None = None) -> str:
            target = urljoin(self.public_origin(request) + "/", return_to)
            return _with_query(target, {ORGANIZATION_ERROR_PARAM: error}) if error else target

        stored = self._read_stored(cookies)
        if not stored or not stored.get("refreshToken"):
            if self._own_sign_in_page:
                return AuthResponse.redirect(self._to_sign_in(request))
            return AuthResponse.redirect(self._login_url(request, return_to))
        if not organization_id:
            return AuthResponse.redirect(back("invalid_request"))
        try:
            # Not through the coordinator: a switch is not interchangeable with a
            # plain refresh another request may be running for the same token.
            tokens = yield from self._oidc.token(
                self._client,
                {
                    "grant_type": "refresh_token",
                    "refresh_token": stored["refreshToken"],
                    "organization_id": organization_id,
                },
            )
        except TokenEndpointError as err:
            if err.code == "invalid_request":
                return AuthResponse.redirect(back("not_a_member"))
            self._log.warning("[pontive] organization switch failed: %s", err)
            return AuthResponse.redirect(back("switch_failed"))
        except Exception as err:
            self._log.warning("[pontive] organization switch failed: %s", err)
            return AuthResponse.redirect(back("switch_failed"))
        return AuthResponse.redirect(back(), self._write_stored(cookies, self._renewed(stored, tokens), request))

    # --- browser mode ----------------------------------------------------------------

    def _profile_for(self, token: str, expires_at: float) -> Flow[dict[str, Any] | None]:
        """
        The user's profile from userinfo, once per access token per process:
        an access token carries who the user is but not their email or name.
        Keyed by a hash so the map never holds a live credential.
        """
        key = sha256_hex(token)
        current = now()
        with self._profiles_lock:
            for k in [k for k, (until, _) in self._profiles.items() if until <= current]:
                del self._profiles[k]
            cached = self._profiles.get(key)
        if cached is not None:
            return cached[1]
        try:
            profile = yield from self._oidc.userinfo(ClientAuth(self.issuer, self.client_id), token)
        except Exception as err:
            # The session is valid without a profile: fall back to the token, and try again next time.
            self._log.warning("[pontive] could not read the user's profile: %s", err)
            return None
        with self._profiles_lock:
            self._profiles[key] = (expires_at, profile)
        return profile

    def _browser_read(self, cookie_header: str | None) -> Flow[Session | None]:
        token = parse_cookies(cookie_header).get(ACCESS_COOKIE)
        if not token:
            return None
        try:
            # Addressed to the app, or to its API when it signs in for one.
            audiences = [self.client_id, self.resource] if self.resource else self.client_id
            claims = yield from self._oidc.verify(
                token, issuer=self.issuer, audience=audiences, leeway=self.leeway_seconds
            )
        except TokenInvalid as err:
            # An expired token is the ordinary case (the handshake renews it); anything else is worth a warning.
            if not err.expired:
                self._log.warning("[pontive] access token cookie refused: %s", err)
            return None
        exp = claims.get("exp")
        expires_at = float(exp) if isinstance(exp, (int, float)) else 0.0
        profile = yield from self._profile_for(token, expires_at)
        # The token's own claims win for sub: the profile describes the user the token names.
        merged = {**(profile or {}), **claims, "sub": claims.get("sub")}
        sid = claims.get("sid")
        return Session(
            user=_session_user(_user_from(merged, join_names=False)),
            access_token=token,
            expires_at=expires_at,
            session_id=sid if isinstance(sid, str) else None,
            organization=organization_from_claims(claims),
            claims=claims,
        )

    def _handshake_path(self, request: AuthRequest, return_to: str, organization_id: str | None = None) -> str:
        params = {"client_id": self.client_id, "return_to": return_to}
        if organization_id:
            params["organization_id"] = organization_id
        return f"{self.auth_path}/oauth2/session?{urlencode(params)}"

    def _browser_handle(self, request: AuthRequest) -> AuthResponse | None:
        # Sign-in and sign-out belong to the browser SDK in this mode. Switching
        # goes through the auth server's handshake with the organization, so the
        # browser stays the only thing that spends the refresh token. The
        # Location is a same-origin path, never built from the server's own address.
        if request.path != f"{self.base_path}/{SWITCH_ORGANIZATION_ROUTE}":
            return None
        query = request.query
        organization_id = query.get("organization_id")
        return_to = safe_path(query.get("returnTo"), "/")
        if not organization_id:
            return AuthResponse.redirect(return_to)
        return AuthResponse.redirect(self._handshake_path(request, return_to, organization_id))

    def _browser_refresh(self, request: AuthRequest) -> Flow[RefreshOutcome]:
        cookie_header = request.headers.get("cookie")
        session = yield from self._browser_read(cookie_header)
        outcome = RefreshOutcome(session=session, set_cookies=[], cookie_header=cookie_header or "")
        if session or SESSION_HINT_COOKIE not in parse_cookies(cookie_header):
            return outcome
        # Signed in, but the access token has lapsed. Never refreshed here.
        parts = urlsplit(request.url)
        here = parts.path + (f"?{parts.query}" if parts.query else "")
        outcome.handshake = self._handshake_path(request, here)
        return outcome

    # --- the core, as flows ------------------------------------------------------------

    def _handle_flow(self, request: AuthRequest) -> Flow[AuthResponse | None]:
        if self.mode == "browser":
            return self._browser_handle(request)
        path = request.path
        if not path.startswith(f"{self.base_path}/"):
            return None
        route = path[len(self.base_path) + 1 :]
        method = request.method
        if route == "login" and method == "GET":
            return (yield from self._sign_in(request))
        if route == "callback" and method == "GET":
            return (yield from self._callback(request))
        if route == "logout" and method in ("GET", "POST"):
            return (yield from self._sign_out(request))
        if route == SWITCH_ORGANIZATION_ROUTE and method in ("GET", "POST"):
            return (yield from self._switch_organization(request))
        if route == SIGN_IN_ERROR_ROUTE and method == "GET":
            asked = request.query
            return_to = safe_path(asked.get("returnTo"), self.after_sign_in_path)
            return sign_in_error_page(asked.get("error"), self._login_url(request, return_to))
        # A flow's start, bound here to an authorization request (pontive-spec 52 §14.2).
        upstream_path = frontend_api_path(path, self.base_path)
        if upstream_path is None:
            return None
        if method == "POST" and _FLOW_START.fullmatch(upstream_path[1:]):
            return (yield from self._start_flow(request))
        # The widgets' frontend API, under this route rather than an auth proxy
        # (pontive-spec 52 §6.1). The session and transaction cookies stay here.
        return (yield from forward_frontend_api(request, self._frontend_api))

    def _read_flow(self, cookie_header: str | None) -> Flow[Session | None]:
        if self.mode == "browser":
            return (yield from self._browser_read(cookie_header))
        stored = self._read_stored(parse_cookies(cookie_header))
        if not stored:
            return None
        if now() * 1000 >= stored["expiresAt"]:
            self._log.warning(
                "[pontive] the session's access token has expired and get_session cannot refresh it. "
                "Run the SDK's middleware on this path so it refreshes before the request is handled."
            )
            return None
        return self._public_session(stored)

    def _refresh_prepare(self, request: AuthRequest) -> RefreshOutcome | _Pending:
        cookies = parse_cookies(request.headers.get("cookie"))
        cookie_header = request.headers.get("cookie") or ""
        stored = self._read_stored(cookies)
        if not stored:
            return RefreshOutcome(None, [], cookie_header)
        live = now() * 1000 < stored["expiresAt"]
        # The SDK's own routes manage the session themselves: refreshing ahead of
        # them only spends a refresh token sign-out is about to discard.
        if request.path.startswith(f"{self.base_path}/"):
            return RefreshOutcome(self._public_session(stored) if live else None, [], cookie_header)
        if now() * 1000 < stored["expiresAt"] - self.refresh_skew_seconds * 1000:
            return RefreshOutcome(self._public_session(stored), [], cookie_header)
        if not stored.get("refreshToken"):
            return self._sign_out_now(request, cookies)
        return _Pending(stored, cookies)

    def _sign_out_now(self, request: AuthRequest, cookies: dict[str, str]) -> RefreshOutcome:
        set_cookies = clear_chunked(cookies, self.cookie_name, self._cookie_attrs(request, 0))
        return RefreshOutcome(None, set_cookies, format_cookie_header(cookies))

    def _refresh_stored(self, stored: dict[str, Any]) -> Flow[dict[str, Any] | None]:
        """
        Spends the refresh token once: the refreshed session, or None when the
        issuer refused it for good. Anything transient raises, so the
        coordinator does not hand a passing failure to later requests.
        """
        try:
            tokens = yield from self._oidc.token(
                self._client, {"grant_type": "refresh_token", "refresh_token": stored["refreshToken"]}
            )
        except TokenEndpointError as err:
            if 400 <= err.status < 500:
                self._log.warning("[pontive] refresh refused; signing out: %s", err)
                return None
            raise
        return self._renewed(stored, tokens)

    def _refresh_finish(
        self, request: AuthRequest, pending: _Pending, refreshed: dict[str, Any] | Exception | None
    ) -> RefreshOutcome:
        if isinstance(refreshed, Exception):
            # Transient: keep the session and let the next request try again.
            self._log.warning("[pontive] refresh failed, will retry: %s", refreshed)
            live = now() * 1000 < pending.stored["expiresAt"]
            return RefreshOutcome(
                self._public_session(pending.stored) if live else None, [], request.headers.get("cookie") or ""
            )
        if refreshed is None:
            return self._sign_out_now(request, pending.cookies)
        set_cookies = self._write_stored(pending.cookies, refreshed, request)
        return RefreshOutcome(self._public_session(refreshed), set_cookies, format_cookie_header(pending.cookies))

    # --- public API ----------------------------------------------------------------------

    def forwards_body(self, request: AuthRequest) -> bool:
        """
        Whether :meth:`handle` needs the request's body: one it forwards to the
        auth server's frontend API (``{base_path}/v1/frontend/…``, server
        mode) with a method that carries one. A framework adapter reads the
        body only then, as ``AuthRequest.body``, and leaves every other
        request's body to the app.
        """
        return (
            self.mode == "server"
            and request.method not in ("GET", "HEAD")
            and frontend_api_path(request.path, self.base_path) is not None
        )

    def handle(self, request: AuthRequest) -> AuthResponse | None:
        """
        Handles the SDK's routes under ``base_path``: ``login``, ``callback``,
        ``logout``, ``error`` and ``switch-organization``, and the auth
        server's frontend API under ``v1/frontend``, which the sign-in widget
        calls (server mode; a POST's body as ``AuthRequest.body``, see
        :meth:`forwards_body`). Only ``switch-organization`` in browser mode.
        None for any other path.
        """
        return run(self._handle_flow(request), self._http)

    async def ahandle(self, request: AuthRequest) -> AuthResponse | None:
        """:meth:`handle`, async."""
        return await arun(self._handle_flow(request), self._http)

    def get_session(self, cookie_header: str | None) -> Session | None:
        """
        The session in a ``Cookie`` header, or None. Read-only and never
        refreshes, so any server code can call it. None for a session whose
        access token has expired: :meth:`refresh`, run in middleware ahead of
        the request, keeps it current.
        """
        return run(self._read_flow(cookie_header), self._http)

    async def aget_session(self, cookie_header: str | None) -> Session | None:
        """:meth:`get_session`, async."""
        return await arun(self._read_flow(cookie_header), self._http)

    def refresh(self, request: AuthRequest) -> RefreshOutcome:
        """
        Refreshes the session when its access token is about to expire. For
        middleware: it runs before anything renders, and its response can
        always carry the new cookie. Concurrent calls for one session share
        one refresh.
        """
        if self.mode == "browser":
            return run(self._browser_refresh(request), self._http)
        prepared = self._refresh_prepare(request)
        if isinstance(prepared, RefreshOutcome):
            return prepared
        stored = prepared.stored
        result: dict[str, Any] | Exception | None
        try:
            result = self._coordinator.run(
                stored["refreshToken"], lambda: run(self._refresh_stored(stored), self._http)
            )
        except Exception as err:
            result = err
        return self._refresh_finish(request, prepared, result)

    async def arefresh(self, request: AuthRequest) -> RefreshOutcome:
        """:meth:`refresh`, async."""
        if self.mode == "browser":
            return await arun(self._browser_refresh(request), self._http)
        prepared = self._refresh_prepare(request)
        if isinstance(prepared, RefreshOutcome):
            return prepared
        stored = prepared.stored

        async def refresh() -> dict[str, Any] | None:
            return await arun(self._refresh_stored(stored), self._http)

        result: dict[str, Any] | Exception | None
        try:
            result = await self._coordinator.arun(stored["refreshToken"], refresh)
        except Exception as err:
            result = err
        return self._refresh_finish(request, prepared, result)
