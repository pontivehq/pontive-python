"""
The OIDC relying-party calls: discovery, the token grants, keys and ID token
verification, userinfo and RP-initiated logout. Standard OIDC only. Every
call is a :data:`~pontive._http.Flow`, driven sync or async by the caller.
"""

from __future__ import annotations

import base64
import logging
import threading
from collections.abc import Collection, Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote, urlencode, urlsplit, urlunsplit

import httpx

from . import _http
from ._http import Flow
from ._jwt import (
    DEFAULT_ALGORITHMS,
    NO_KEY,
    KeySetCache,
    TokenInvalid,
    check_claims,
    check_header,
    decode_unverified,
)
from ._jwt import verify_signature as _verify_signature
from ._util import trim_slash
from .errors import PontiveError, TokenEndpointError

logger = logging.getLogger("pontive")


@dataclass(frozen=True)
class Discovery:
    issuer: str
    authorization_endpoint: str
    token_endpoint: str
    jwks_uri: str
    userinfo_endpoint: str | None = None
    end_session_endpoint: str | None = None
    #: CIBA's (pontive-spec 51 §9.5).
    backchannel_authentication_endpoint: str | None = None

    @classmethod
    def from_json(cls, data: Any, where: str) -> Discovery:
        if not isinstance(data, dict):
            raise PontiveError(f"OIDC discovery for {where}: not a JSON object")
        fields: dict[str, Any] = {}
        for name in ("issuer", "authorization_endpoint", "token_endpoint", "jwks_uri"):
            value = data.get(name)
            if not isinstance(value, str) or not value:
                raise PontiveError(f"OIDC discovery for {where}: {name} is missing")
            fields[name] = value
        for name in ("userinfo_endpoint", "end_session_endpoint", "backchannel_authentication_endpoint"):
            value = data.get(name)
            fields[name] = value if isinstance(value, str) and value else None
        return cls(**fields)


@dataclass(frozen=True)
class TokenResponse:
    access_token: str
    token_type: str = "Bearer"  # noqa: S105 - a token type, not a secret
    expires_in: float | None = None
    refresh_token: str | None = None
    id_token: str | None = None
    scope: str | None = None


@dataclass(frozen=True)
class ClientAuth:
    """Who the SDK is at the token endpoint."""

    issuer: str
    client_id: str
    client_secret: str | None = None


def _set_query(url: str, params: Mapping[str, str]) -> str:
    parts = urlsplit(url)
    query = parts.query + ("&" if parts.query else "") + urlencode(params, quote_via=quote)
    return urlunsplit(parts._replace(query=query))


def _uri_component(value: str) -> str:
    """JavaScript's ``encodeURIComponent``, which ``@pontive/server`` uses for HTTP Basic."""
    return quote(value, safe="-_.!~*'()")


class Oidc:
    """Discovery documents and key sets, cached per process; a failure is never cached."""

    def __init__(self, algorithms: Collection[str] = DEFAULT_ALGORITHMS) -> None:
        self.algorithms = tuple(algorithms)
        self._lock = threading.Lock()
        self._discoveries: dict[str, Discovery] = {}
        self._key_sets: dict[str, KeySetCache] = {}

    def discover(self, issuer: str) -> Flow[Discovery]:
        key = trim_slash(issuer)
        cached = self._discoveries.get(key)
        if cached is not None:
            return cached
        res = yield _http.request("GET", f"{key}/.well-known/openid-configuration")
        if not res.is_success:
            raise PontiveError(f"OIDC discovery failed for {key}: {res.status_code}")
        disc = Discovery.from_json(_http.json_body(res, f"OIDC discovery for {key}"), key)
        with self._lock:
            self._discoveries[key] = disc
        return disc

    def _key_set(self, uri: str) -> KeySetCache:
        with self._lock:
            return self._key_sets.setdefault(uri, KeySetCache())

    def _fetch_keys(self, uri: str, cache: KeySetCache) -> Flow[None]:
        fetch = cache.begin()
        res = yield _http.request("GET", uri)
        if not res.is_success:
            raise PontiveError(f"JWKS fetch failed for {uri}: {res.status_code}")
        try:
            cache.store(_http.json_body(res, f"JWKS {uri}"), fetch)
        except ValueError as err:
            raise PontiveError(f"JWKS {uri}: {err}") from err

    def verify(
        self,
        token: str,
        *,
        issuer: str,
        audience: str | Collection[str],
        expected_issuer: str | None = None,
        typ: str | None = None,
        leeway: float = 0,
        required: Collection[str] = ("exp",),
    ) -> Flow[dict[str, Any]]:
        """
        Verifies a JWT ``issuer`` signed: signature, ``iss`` (the discovery
        document's, or ``expected_issuer``), ``aud`` (``audience``, or any of
        them), ``exp`` and ``nbf``.
        Raises :class:`TokenInvalid` for a bad token; anything else (the
        issuer unreachable) is a :class:`PontiveError`.
        """
        header, payload = decode_unverified(token)
        check_header(header, self.algorithms, typ)
        disc = yield from self.discover(issuer)

        cache = self._key_set(disc.jwks_uri)
        if not cache.fresh():
            try:
                yield from self._fetch_keys(disc.jwks_uri, cache)
            except (PontiveError, httpx.HTTPError) as err:
                # Keys that went stale while the issuer is unreachable still verify.
                if not cache.has_keys:
                    raise
                logger.warning("[pontive] could not refresh the signing keys; using the cached set: %s", err)
        keys = cache.candidates(header)
        if not keys:
            # Within the cooldown another request has just fetched the set,
            # perhaps after this one read it: read it again either way, or a
            # burst of requests after a rotation refuses tokens the new key signed.
            if cache.may_refetch():
                yield from self._fetch_keys(disc.jwks_uri, cache)
            keys = cache.candidates(header)
        if not keys:
            raise TokenInvalid("no key in the issuer's set matches the token", description=NO_KEY)

        failure: TokenInvalid | None = None
        for key in keys:
            try:
                _verify_signature(token, key, self.algorithms)
                failure = None
                break
            except TokenInvalid as err:
                failure = err
        if failure is not None:
            raise failure

        check_claims(
            payload,
            issuer=expected_issuer if expected_issuer is not None else disc.issuer,
            audience=audience,
            leeway=leeway,
            required=required,
        )
        return payload

    def authorization_url(
        self,
        client: ClientAuth,
        *,
        redirect_uri: str,
        scopes: str,
        state: str,
        nonce: str,
        code_challenge: str,
        prompt: str | None = None,
        organization_id: str | None = None,
        login_hint: str | None = None,
        resource: str | None = None,
        invite_token: str | None = None,
    ) -> Flow[str]:
        disc = yield from self.discover(client.issuer)
        params = {
            "response_type": "code",
            "client_id": client.client_id,
            "redirect_uri": redirect_uri,
            "scope": scopes,
            "state": state,
            "nonce": nonce,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
        }
        if prompt:
            params["prompt"] = prompt
        if organization_id:
            params["organization_id"] = organization_id
        if login_hint:
            params["login_hint"] = login_hint
        if resource:
            params["resource"] = resource
        # The invitation the sign-in accepts: the issuer carries it to the sign-in page, whose flow accepts it.
        if invite_token:
            params["invite_token"] = invite_token
        return _set_query(disc.authorization_endpoint, params)

    def token(self, client: ClientAuth, params: Mapping[str, str]) -> Flow[TokenResponse]:
        """
        A token-endpoint call. A confidential client authenticates with HTTP
        Basic (RFC 6749 §2.3.1); ``client_id`` is always in the form too.
        """
        disc = yield from self.discover(client.issuer)
        form = {**params, "client_id": client.client_id}
        headers = {"content-type": "application/x-www-form-urlencoded"}
        if client.client_secret:
            raw = f"{_uri_component(client.client_id)}:{_uri_component(client.client_secret)}"
            headers["authorization"] = "Basic " + base64.b64encode(raw.encode()).decode("ascii")
        res = yield _http.request("POST", disc.token_endpoint, headers=headers, content=urlencode(form))
        if not res.is_success:
            code, description = "unknown_error", ""
            try:
                err = res.json()
                if isinstance(err, dict):
                    if isinstance(err.get("error"), str):
                        code = err["error"]
                    desc = err.get("error_description")
                    description = desc if isinstance(desc, str) else ""
            except ValueError:
                pass  # Not JSON; the status says enough.
            raise TokenEndpointError(res.status_code, code, description)
        data = _http.json_body(res, "token endpoint")
        if not isinstance(data, dict) or not isinstance(data.get("access_token"), str):
            raise PontiveError("token endpoint: the response carries no access_token")
        expires_in = data.get("expires_in")
        return TokenResponse(
            access_token=data["access_token"],
            token_type=str(data.get("token_type") or "Bearer"),
            expires_in=float(expires_in) if isinstance(expires_in, (int, float)) else None,
            refresh_token=data.get("refresh_token") if isinstance(data.get("refresh_token"), str) else None,
            id_token=data.get("id_token") if isinstance(data.get("id_token"), str) else None,
            scope=data.get("scope") if isinstance(data.get("scope"), str) else None,
        )

    def userinfo(self, client: ClientAuth, access_token: str) -> Flow[dict[str, Any] | None]:
        """The user's profile claims (OIDC Core §5.3), or None when the issuer offers no userinfo endpoint."""
        disc = yield from self.discover(client.issuer)
        if not disc.userinfo_endpoint:
            return None
        res = yield _http.request("GET", disc.userinfo_endpoint, headers={"authorization": f"Bearer {access_token}"})
        if not res.is_success:
            raise PontiveError(f"userinfo {res.status_code}")
        data = _http.json_body(res, "userinfo")
        return data if isinstance(data, dict) else None

    def end_session_url(
        self, client: ClientAuth, *, post_logout_redirect_uri: str, session_id: str | None
    ) -> Flow[str | None]:
        """RP-initiated logout, or None when the issuer offers none."""
        disc = yield from self.discover(client.issuer)
        if not disc.end_session_endpoint:
            return None
        params = {"client_id": client.client_id, "post_logout_redirect_uri": post_logout_redirect_uri}
        # logout_hint lets the issuer end its session without asking "Sign out?":
        # only an app holding tokens from that session knows the sid.
        if session_id:
            params["logout_hint"] = session_id
        return _set_query(disc.end_session_endpoint, params)
