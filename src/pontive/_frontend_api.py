"""
The auth server's frontend API through the SDK's own route, as
``@pontive/server``'s ``frontend-api.ts`` and ``proxy-headers.ts`` forward it.

A confidential app's widgets call the frontend API (``/v1/frontend/authflows/…``,
the instance's settings and copy) under ``{base_path}/v1/frontend``, so the
app mounts no auth proxy: the route it already serves for sign-in, callback
and sign-out carries it. Same-origin, so the flow cookie the auth server sets
is first-party, and the page needs no CORS (pontive-spec 52 §6.1).

What a proxy may change about the headers passing through it is almost
nothing, and the exceptions are all cases where passing a header on unchanged
would be a lie about the hop it describes.
"""

from __future__ import annotations

import ipaddress
import logging
import re
from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import urlsplit

import httpx

from . import _http
from ._http import Flow
from ._oidc import basic_credentials
from .http import AuthRequest, AuthResponse

#: The auth server's frontend API, which the sign-in and sign-up widgets call.
FRONTEND_API_PREFIX = "/v1/frontend"

#: Where an app's server vouches for its user to the auth server (pontive-spec 52 §14.4):
#: the user's address, and the app's credentials that make the auth server believe it.
CLIENT_IP_HEADER = "x-pontive-client-ip"
FORWARDER_AUTHORIZATION_HEADER = "x-pontive-forwarder-authorization"

#: Headers that describe the connection rather than the message (RFC 9110 §7.6.1): they
#: belong to the hop they arrived on and mean nothing on the next one.
_HOP_BY_HOP = (
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
)

#: Never taken from the browser: a page must not name its own address, or pass on a
#: credential it came by. Whatever arrives under these names is dropped before the
#: forwarder adds its own.
_VOUCHING_HEADERS = (CLIENT_IP_HEADER, "x-pontive-client-user-agent", FORWARDER_AUTHORIZATION_HEADER)

_IPV4 = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}")
_IPV4_WITH_PORT = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}:\d+")
_BRACKETED = re.compile(r"\[([^\]]+)\](?::\d+)?")


@dataclass(frozen=True)
class FrontendApiForward:
    """Where and how :func:`forward_frontend_api` forwards."""

    #: The auth server: the issuer.
    issuer: str
    #: The SDK's route, under which ``/v1/frontend`` is forwarded.
    base_path: str
    #: The app's own cookies (its session and sign-in transaction): never sent upstream.
    own_cookie: Callable[[str], bool]
    #: The app's credentials, and how many proxies stand in front of this server: with
    #: them the forwarder names the user's address and vouches for it (pontive-spec 52 §14.4).
    client_id: str
    client_secret: str
    proxy_hops: int
    logger: logging.Logger


def resolved_path(path: str) -> str:
    """
    ``path`` with its dot segments resolved, as a URL parser resolves them
    (RFC 3986 §5.2.4, and the WHATWG parser's ``%2e`` and backslash), so a
    path that climbs out of a prefix is seen to.
    """
    segments = path.replace("\\", "/").split("/")[1:]
    out: list[str] = []
    for i, segment in enumerate(segments):
        dots = segment.lower().replace("%2e", ".")
        last = i == len(segments) - 1
        if dots in (".", ".."):
            if dots == ".." and out:
                out.pop()
            if last:
                out.append("")
            continue
        out.append(segment)
    return "/" + "/".join(out)


def is_under(path: str, prefix: str) -> bool:
    return path == prefix or path.startswith(f"{prefix}/")


#: An encoded slash or backslash, which a server further on may decode into a separator.
_ENCODED_SEPARATOR = re.compile(r"%(?:2f|5c)", re.IGNORECASE)


def frontend_api_path(path: str, base_path: str) -> str | None:
    """
    The issuer's path for a request to ``{base_path}/v1/frontend/…``, its dot
    segments resolved first, or None for any other path: a path that climbs
    out of the frontend API reaches nothing else on the auth server. A path
    holding an encoded slash or backslash is refused outright, as the Go SDK
    refuses it: no frontend API path has one, and a server that decodes it
    could read a climb out of the prefix this check did not see.
    """
    if _ENCODED_SEPARATOR.search(path):
        return None
    resolved = resolved_path(path)
    if not is_under(resolved, f"{base_path}{FRONTEND_API_PREFIX}"):
        return None
    return resolved[len(base_path) :]


def _without_own_cookies(header: str, own_cookie: Callable[[str], bool]) -> str:
    """
    The ``Cookie`` header without the app's own cookies, every other pair kept
    as the browser sent it (same-named ones included), or "" when none is left.
    """
    kept = []
    for pair in (p.strip() for p in header.split(";")):
        if pair and not own_cookie(pair.split("=", 1)[0].strip()):
            kept.append(pair)
    return "; ".join(kept)


def _forwarded_for(request: AuthRequest) -> str:
    """
    The client IP chain, passed through rather than replaced. A proxy that sets
    it to its immediate peer forwards the address of whatever stands in front
    of it, so rate limiting and audit logs upstream would see one address for
    every user. Where nothing has set it, there is nothing honest to put.
    """
    return request.headers.get("x-forwarded-for") or request.headers.get("x-real-ip") or ""


def upstream_headers(request: AuthRequest) -> httpx.Headers:
    """
    The headers to send upstream, given the ones that arrived. ``cookie`` is
    the point of the exercise: the browser attached it because the endpoints
    are on the app's own origin, and this hop carries it to the server that
    can read it (the caller takes the app's own cookies out).
    """
    headers = httpx.Headers(request.headers)
    for name in (*_HOP_BY_HOP, *_VOUCHING_HEADERS):
        headers.pop(name, None)
    # Set from the upstream URL. The app's own Host would be worse than useless: the
    # auth server resolves which project it answers as from Host.
    headers.pop("host", None)
    # Recomputed from the body that is actually sent.
    headers.pop("content-length", None)
    # Left to the client. Asking for an encoding here and handing the caller a body
    # already decoded is how a proxy ends up serving gzip-labelled plaintext.
    headers.pop("accept-encoding", None)

    url = urlsplit(request.url)
    # The scheme the browser used, the only one that matters to a cookie: the auth
    # server defaults to https without it, which over local http mints an http:// issuer
    # whose __Host- cookies are dropped.
    if "x-forwarded-proto" not in headers:
        headers["x-forwarded-proto"] = url.scheme
    # Where the browser thinks it is: what makes a proxied request identifiable in a log.
    if "x-forwarded-host" not in headers:
        headers["x-forwarded-host"] = url.netloc
    headers["x-forwarded-for"] = _forwarded_for(request)
    return headers


def _ip_address(value: str) -> str | None:
    """
    ``value`` as an address, without the port a proxy may write
    (``1.2.3.4:5678``, ``[2001:db8::1]:443``), or None when it is not one. The
    auth server parses it again; this only keeps the forwarder from vouching
    for nonsense.
    """
    address = value.strip()
    bracketed = _BRACKETED.fullmatch(address)
    if bracketed:
        address = bracketed.group(1)
    elif _IPV4_WITH_PORT.fullmatch(address):
        address = address[: address.rindex(":")]
    if _IPV4.fullmatch(address):
        return address if all(int(octet) <= 255 for octet in address.split(".")) else None
    if ":" not in address or "%" in address:
        return None
    try:
        ipaddress.IPv6Address(address)
    except ValueError:
        return None
    return address


def client_address(request: AuthRequest, hops: int) -> str | None:
    """
    The user's address as the proxies in front of this server recorded it,
    read as the auth server reads its own: the ``X-Forwarded-For`` entry
    ``hops`` places from the end. Each proxy appends the address it accepted
    the connection from, and anything before those entries is what the client
    sent, so trusting an earlier one would let a client choose its address.
    With fewer entries than ``hops``, the first: the furthest any proxy saw.
    Without the header, ``X-Real-IP``. None when neither holds an address.
    """
    chain = [e.strip() for e in (request.headers.get("x-forwarded-for") or "").split(",") if e.strip()]
    if chain:
        return _ip_address(chain[max(len(chain) - hops, 0)])
    return _ip_address(request.headers.get("x-real-ip") or "")


def downstream_headers(response: httpx.Response) -> list[tuple[str, str]]:
    """
    The headers to send back, given what the auth server answered with. Each
    ``Set-Cookie`` on its own and untouched: a cookie with an ``Expires`` date
    holds a comma, so folding them makes two cookies where the browser can
    parse one, and the auth server wrote each host-only, which on this origin
    is exactly what the forwarding is for.
    """
    dropped = {*_HOP_BY_HOP, "set-cookie", "content-encoding", "content-length"}
    # The body handed on is already decoded, so content-encoding and content-length
    # would describe something that is not true of it.
    out = [(name, value) for name, value in response.headers.items() if name.lower() not in dropped]
    out += [("set-cookie", cookie) for cookie in response.headers.get_list("set-cookie")]
    return out


def forward_frontend_api(
    request: AuthRequest, options: FrontendApiForward, body: bytes | None = None
) -> Flow[AuthResponse | None]:
    """
    Forwards ``{base_path}/v1/frontend/…`` to the issuer's ``/v1/frontend/…``,
    or answers None for any other path (pontive-spec 52 §6.1). ``body`` is
    sent in place of the request's: a start the SDK has bound to its
    authorization request.

    By the auth proxy's rules: the issuer's Host, the client's address passed
    on, ``Set-Cookie`` passed back untouched, no redirect followed. Two
    differences. The app's own cookies are not sent to the auth server, which
    has no use for them. And the app vouches for its user's address with its
    credentials, so the auth server's brute-force protection, audit log and
    sessions see the user rather than this server, every user of which would
    otherwise share its one outbound address (pontive-spec 52 §14.4).
    """
    # Resolved first: a path that climbs out of the frontend API reaches nothing else.
    upstream_path = frontend_api_path(request.path, options.base_path)
    if upstream_path is None:
        return None
    parts = urlsplit(options.issuer)
    origin = f"{parts.scheme}://{parts.netloc}"
    query = urlsplit(request.url).query
    upstream = f"{origin}{upstream_path}" + (f"?{query}" if query else "")

    headers = upstream_headers(request)
    address = client_address(request, options.proxy_hops)
    if address:
        headers[CLIENT_IP_HEADER] = address
        headers[FORWARDER_AUTHORIZATION_HEADER] = basic_credentials(options.client_id, options.client_secret)
    headers.pop("cookie", None)
    cookie = _without_own_cookies("; ".join(request.headers.get_list("cookie")), options.own_cookie)
    if cookie:
        headers["cookie"] = cookie

    if body is None and request.method not in ("GET", "HEAD"):
        body = request.body
    try:
        res = yield _http.forwarded_request(request.method, upstream, headers=headers, content=body or None)
    except httpx.HTTPError as err:
        options.logger.warning("[pontive] could not reach the auth server at %s: %s", origin, err)
        return AuthResponse(502, [("content-type", "text/plain; charset=utf-8")], b"Bad Gateway")
    return AuthResponse(res.status_code, downstream_headers(res), res.content)
