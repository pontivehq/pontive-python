"""
A user's provider token, released to an agent or an API's backend
(pontive-spec 62): token exchange (RFC 8693) at the instance auth domain's
token endpoint, with Pontive's provider-token profile::

    from pontive import InteractionRequiredError, ProviderTokens

    tokens = ProviderTokens(issuer="https://acme.auth.us.pontive.app", client_id="agt_…", client_secret="…")
    try:
        google = tokens.get(
            subject_token=delegated_token,  # or delegation_id="dlg_…"; on an API's backend, the user's token
            app_id="app_…",
            connection="google",
            scopes=["https://www.googleapis.com/auth/calendar.readonly"],
            purpose="Read Ann's calendar to prepare tomorrow's meeting",
        )
    except InteractionRequiredError as err:
        ...  # send the user to err.interaction_uri, then call again
    calendar.get(headers={"authorization": f"Bearer {google.access_token}"})

The client's credential decides the path: an agent (``agt_…``) acting for a
user who delegated to it, proving the delegation by its own delegated token,
the user's token or the grant's ``dlg_`` id (path A); or a registered API's
backend service account (``sa_…``) with the user's token its API received
(path B). Pontive releases only what the admin's ceiling and, on path A, the
user's grant allow, after any approval a rule asks for, and records the
release in the audit log.

**Errors.** :class:`~pontive.InteractionRequiredError` when the user must act
first: connect the account, connect it again, grant a scope, or have the
release approved; its ``interaction_uri`` is where. An approval denied or
expired is :class:`~pontive.ApprovalDeniedError`; an approval limit an
:class:`~pontive.ApprovalRequiredError` with that reason. Any other refusal is
:class:`~pontive.TokenEndpointError` with its OAuth code: ``invalid_grant``
(no live delegation), ``unauthorized_client`` (no ceiling, or the app or
connection unknown), ``invalid_scope``, ``temporarily_unavailable`` (the
provider could not refresh the token, 503) and the rest.

**Cache.** A release is kept in memory, per client, under the user and the
organization the subject names (read from the subject token's claims for the
key alone, or the delegation id), the app, the connection and the scopes
asked: until 60 seconds before it expires and at most 5 minutes, so a revoked
delegation or a disconnect is seen within that. A token that never expires
is kept 5 minutes. Concurrent gets of one key make one request. A refusal is
never kept. Each release is an audit entry and a quarter of a machine token
on the bill, so the cache matters.

A released token cannot be recalled: it works at the provider until the
provider expires it, and one with no expiry (``expires_at`` None) until the
user disconnects. The SDK never logs a token.
"""

from __future__ import annotations

import asyncio
import base64
import inspect
import json
import threading
from collections import OrderedDict
from collections.abc import Awaitable, Callable, Mapping, Sequence
from concurrent.futures import Future
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote, urlencode

import httpx

from . import _http, _util
from ._http import Flow, HttpClients, arun, run
from ._oidc import Oidc
from .errors import (
    ApprovalRequest,
    ConfigurationError,
    InteractionRequiredError,
    PontiveError,
    TokenEndpointError,
    approval_error,
)

__all__ = [
    "DELEGATION_GRANT_TOKEN_TYPE",
    "PROVIDER_ACCESS_TOKEN_TYPE",
    "TOKEN_EXCHANGE_GRANT_TYPE",
    "ProviderToken",
    "ProviderTokens",
]

#: RFC 8693's grant type.
TOKEN_EXCHANGE_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:token-exchange"  # noqa: S105 - a URN
#: The ``requested_token_type`` that picks the provider-token profile, and the answer's ``issued_token_type``.
PROVIDER_ACCESS_TOKEN_TYPE = "urn:pontive:params:oauth:token-type:provider-access-token"  # noqa: S105 - a URN
#: The subject type of an access token: the agent's delegated token or the user's.
ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token"  # noqa: S105 - a URN
#: The subject type of a delegation grant's id, ``dlg_…``.
DELEGATION_GRANT_TOKEN_TYPE = "urn:pontive:params:oauth:token-type:delegation-grant"  # noqa: S105 - a URN
#: RFC 7523's client assertion type, for ``private_key_jwt`` and a federated assertion.
JWT_BEARER_ASSERTION = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

#: The longest a release is kept (pontive-spec 62 §13): a revoked delegation is seen within it.
CACHE_MAX_SECONDS = 300.0
#: A release is kept until this long before it expires.
CACHE_EXPIRY_MARGIN_SECONDS = 60.0
#: The most releases one client keeps.
CACHE_MAX_ENTRIES = 1000

#: A client assertion: a string, or a function returning a fresh one (sync, or async for the async methods).
ClientAssertion = str | Callable[[], str] | Callable[[], Awaitable[str]]

_CacheKey = tuple[tuple[str, ...], str, str, tuple[str, ...]]


@dataclass(frozen=True)
class ProviderToken:
    """
    A released provider token: the access token the user's connected account
    holds at the provider, never a refresh token. Its ``repr`` leaves the
    token out.
    """

    #: The provider's access token: send it to the provider's API as a bearer token.
    access_token: str = field(repr=False)
    #: The connected account (``cac_…``) it belongs to.
    connected_account_id: str
    #: The scopes the token carries: every scope the user granted, which may be more than the caller asked for.
    scopes: tuple[str, ...]
    #: When it expires, in seconds since the epoch; None for a token the provider set no expiry on.
    expires_at: float | None = None


def _uri_component(value: str) -> str:
    """JavaScript's ``encodeURIComponent``, as the SDK's other HTTP Basic credentials are encoded."""
    return quote(value, safe="-_.!~*'()")


def _subject_claims(token: str) -> Mapping[str, Any] | None:
    """The subject token's payload, read unverified, for the cache key alone; None when it is not a JWT's."""
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        claims = json.loads(_util.b64url_decode(parts[1]))
    except ValueError:  # bad base64, bytes that are not UTF-8, or not JSON
        return None
    return claims if isinstance(claims, dict) else None


def _cache_key(
    subject_token: str | None, delegation_id: str | None, app_id: str, connection: str, scopes: Sequence[str]
) -> _CacheKey | None:
    """
    The user and organization the subject names, or the delegation id; the
    app; the connection; the scopes as a set. None, never kept, when the
    subject token's claims cannot be read.
    """
    if delegation_id:
        who: tuple[str, ...] = ("delegation", delegation_id)
    else:
        claims = _subject_claims(subject_token or "")
        sub = claims.get("sub") if claims is not None else None
        if not isinstance(sub, str) or not sub:
            return None
        org = claims.get("org_id") if claims is not None else None
        who = ("user", sub, org if isinstance(org, str) else "")
    return (who, app_id, connection, tuple(sorted(set(scopes))))


def _error(res: httpx.Response, app_id: str, connection: str) -> PontiveError:
    """The error a refusal stands for (pontive-spec 62 §6.5)."""
    try:
        body = res.json()
    except ValueError:
        body = None
    if not isinstance(body, dict):
        return TokenEndpointError(res.status_code, "unknown_error", "")
    code = body.get("error") if isinstance(body.get("error"), str) and body.get("error") else "unknown_error"
    description = body.get("error_description") if isinstance(body.get("error_description"), str) else ""
    request_id = body.get("approval_request_id")
    request_id = request_id if isinstance(request_id, str) and request_id else None
    if code == "interaction_required":
        reason = body.get("interaction_reason")
        uri = body.get("interaction_uri")
        return InteractionRequiredError(
            reason if isinstance(reason, str) else "",
            app_id=app_id,
            connection=connection,
            interaction_uri=uri if isinstance(uri, str) and uri else None,
            missing_scopes=_util.string_list(body.get("missing_scopes")),
            approval_request_id=request_id,
            status=res.status_code,
        )
    approval_reason = body.get("approval_reason")
    if code == "access_denied" and isinstance(approval_reason, str) and approval_reason:
        status = {"approval_denied": "denied", "approval_expired": "expired"}.get(approval_reason, "")
        request = ApprovalRequest(id=request_id, status=status) if request_id else None
        return approval_error(approval_reason, request)
    return TokenEndpointError(res.status_code, str(code), str(description))


class _Releases:
    """
    The client's releases, kept under their key until their bound, and the
    one request in flight per key: threads wait on the first caller's;
    coroutines on one event loop await one task.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._kept: OrderedDict[_CacheKey, tuple[ProviderToken, float]] = OrderedDict()
        self._threads: dict[_CacheKey, Future[ProviderToken]] = {}
        self._tasks: dict[_CacheKey, asyncio.Task[ProviderToken]] = {}

    def _hit(self, key: _CacheKey) -> ProviderToken | None:
        kept = self._kept.get(key)
        if kept is None:
            return None
        if _util.now() < kept[1]:
            return kept[0]
        del self._kept[key]
        return None

    def _keep(self, key: _CacheKey, token: ProviderToken, released_at: float) -> None:
        bound = CACHE_MAX_SECONDS
        if token.expires_at is not None:
            bound = min(bound, token.expires_at - released_at - CACHE_EXPIRY_MARGIN_SECONDS)
        if bound <= 0:
            return
        with self._lock:
            self._kept.pop(key, None)
            if len(self._kept) >= CACHE_MAX_ENTRIES:
                at = _util.now()
                for stale in [k for k, (_, until) in self._kept.items() if until <= at]:
                    del self._kept[stale]
                while len(self._kept) >= CACHE_MAX_ENTRIES:
                    self._kept.popitem(last=False)
            self._kept[key] = (token, released_at + bound)

    def get(self, key: _CacheKey, release: Callable[[], ProviderToken]) -> ProviderToken:
        with self._lock:
            hit = self._hit(key)
            if hit is not None:
                return hit
            pending = self._threads.get(key)
            owner = pending is None
            if pending is None:
                pending = Future()
                self._threads[key] = pending
        if not owner:
            return pending.result()
        try:
            released_at = _util.now()
            token = release()
        except BaseException as err:
            with self._lock:
                self._threads.pop(key, None)
            pending.set_exception(err)
            raise
        self._keep(key, token, released_at)
        with self._lock:
            self._threads.pop(key, None)
        pending.set_result(token)
        return token

    async def aget(self, key: _CacheKey, release: Callable[[], Awaitable[ProviderToken]]) -> ProviderToken:
        loop = asyncio.get_running_loop()
        with self._lock:
            hit = self._hit(key)
            if hit is not None:
                return hit
            task = self._tasks.get(key)
            if task is None or task.done() or task.get_loop() is not loop:
                task = loop.create_task(self._release(key, release))
                self._tasks[key] = task
        return await asyncio.shield(task)

    async def _release(self, key: _CacheKey, release: Callable[[], Awaitable[ProviderToken]]) -> ProviderToken:
        try:
            released_at = _util.now()
            token = await release()
            self._keep(key, token, released_at)
            return token
        finally:
            with self._lock:
                if self._tasks.get(key) is asyncio.current_task():
                    del self._tasks[key]


class ProviderTokens:
    """
    Releases users' provider tokens to this client (pontive-spec 62): an
    agent (``agt_…``) acting for a user who delegated to it, or a registered
    API's backend service account (``sa_…``) acting for its caller's user.
    The client authenticates as at any grant: ``client_secret`` (HTTP Basic),
    or ``client_assertion`` for ``private_key_jwt`` or a federated assertion
    (a function is called for a fresh one on every request).

    Safe to share across threads and coroutines; keep one per credential, so
    its cache serves every call.
    """

    def __init__(
        self,
        *,
        issuer: str,
        client_id: str,
        client_secret: str | None = None,
        client_assertion: ClientAssertion | None = None,
        client_assertion_type: str = JWT_BEARER_ASSERTION,
        http_client: httpx.Client | None = None,
        async_http_client: httpx.AsyncClient | None = None,
    ) -> None:
        if not issuer:
            raise ConfigurationError("provider tokens: issuer is required")
        if not client_id:
            raise ConfigurationError("provider tokens: client_id is required")
        if (client_secret is None) == (client_assertion is None):
            raise ConfigurationError("provider tokens: pass client_secret or client_assertion, one of them")
        self.issuer = _util.trim_slash(issuer)
        self.client_id = client_id
        self._secret = client_secret
        self._assertion = client_assertion
        self._assertion_type = client_assertion_type
        self._http = HttpClients(http_client, async_http_client)
        self._oidc = Oidc()
        self._releases = _Releases()

    def __repr__(self) -> str:
        return f"ProviderTokens(issuer={self.issuer!r}, client_id={self.client_id!r})"

    # --- client authentication -------------------------------------------------------

    def _assertion_value(self) -> str | None:
        value = self._assertion
        if value is None or isinstance(value, str):
            return value
        out = value()
        if inspect.isawaitable(out):
            if inspect.iscoroutine(out):
                out.close()
            raise ConfigurationError("provider tokens: an async client_assertion function needs aget")
        return out

    async def _aassertion_value(self) -> str | None:
        value = self._assertion
        if value is None or isinstance(value, str):
            return value
        out = value()
        return await out if inspect.isawaitable(out) else out

    def _post(self, url: str, params: Mapping[str, str], assertion: str | None) -> httpx.Request:
        form = {**params, "client_id": self.client_id}
        headers = {"content-type": "application/x-www-form-urlencoded"}
        if self._secret is not None:
            raw = f"{_uri_component(self.client_id)}:{_uri_component(self._secret)}"
            headers["authorization"] = "Basic " + base64.b64encode(raw.encode()).decode("ascii")
        elif assertion:
            form["client_assertion_type"] = self._assertion_type
            form["client_assertion"] = assertion
        return _http.request("POST", url, headers=headers, content=urlencode(form))

    # --- the exchange --------------------------------------------------------------------

    @staticmethod
    def _params(
        *,
        subject_token: str | None,
        delegation_id: str | None,
        app_id: str,
        connection: str,
        scopes: Sequence[str] | None,
        purpose: str | None,
        agent_instance: str | None,
    ) -> dict[str, str]:
        if bool(subject_token) == bool(delegation_id):
            raise ValueError("provider tokens: pass subject_token or delegation_id (dlg_…), one of them")
        if not app_id:
            raise ValueError("provider tokens: app_id, the app whose connection it is, is required")
        if not connection:
            raise ValueError("provider tokens: connection, the connection's slug, is required")
        if isinstance(scopes, str):
            raise ValueError("provider tokens: scopes is a list of scopes, not one string")
        params = {
            "grant_type": TOKEN_EXCHANGE_GRANT_TYPE,
            "requested_token_type": PROVIDER_ACCESS_TOKEN_TYPE,
            "app_id": app_id,
            "connection": connection,
        }
        if subject_token:
            params["subject_token"] = subject_token
            params["subject_token_type"] = ACCESS_TOKEN_TYPE
        else:
            params["subject_token"] = delegation_id or ""
            params["subject_token_type"] = DELEGATION_GRANT_TOKEN_TYPE
        if scopes:
            params["scope"] = " ".join(scopes)
        if purpose is not None:
            params["purpose"] = purpose
        if agent_instance is not None:
            params["agent_instance"] = agent_instance
        return params

    def _flow(self, params: Mapping[str, str], assertion: str | None) -> Flow[ProviderToken]:
        disc = yield from self._oidc.discover(self.issuer)
        res = yield self._post(disc.token_endpoint, params, assertion)
        if not res.is_success:
            raise _error(res, params["app_id"], params["connection"])
        try:
            body = res.json()
        except ValueError:
            body = None
        token = body.get("access_token") if isinstance(body, dict) else None
        if not isinstance(body, dict) or not isinstance(token, str) or not token:
            raise TokenEndpointError(res.status_code, "invalid_response", "the answer carries no access_token")
        expires_in = body.get("expires_in")
        scope = body.get("scope")
        account = body.get("connected_account_id")
        return ProviderToken(
            access_token=token,
            connected_account_id=account if isinstance(account, str) else "",
            scopes=tuple(scope.split()) if isinstance(scope, str) else (),
            expires_at=_util.now() + float(expires_in)
            if isinstance(expires_in, (int, float)) and not isinstance(expires_in, bool)
            else None,
        )

    def get(
        self,
        *,
        app_id: str,
        connection: str,
        subject_token: str | None = None,
        delegation_id: str | None = None,
        scopes: Sequence[str] | None = None,
        purpose: str | None = None,
        agent_instance: str | None = None,
    ) -> ProviderToken:
        """
        The user's token for ``app_id``'s ``connection``, released by token
        exchange, or the one this client was released for the same user,
        organization, app, connection and scopes within the cache's bound.

        - ``subject_token`` proves who the user is: on path A the agent's own
          delegated token or the user's access token, on path B the user's
          token for the API this backend serves. Or ``delegation_id``, the
          grant's ``dlg_…``, on path A.
        - ``scopes``: the provider scopes this call needs, each one the caller
          is allowed and the user granted; none asks for no minimum.
        - ``purpose``: why, 1 to 200 characters, recorded in the audit log and
          shown to an approver when a rule gates the release.
        - ``agent_instance``: the agent's running instance, agents only.

        Raises :class:`~pontive.InteractionRequiredError` when the user must
        act first, :class:`~pontive.ApprovalDeniedError` when the release was
        not approved, :class:`~pontive.TokenEndpointError` for any other
        refusal, and ``ValueError`` before sending anything for a request
        that names no subject, or both, or no app or connection.
        """
        params = self._params(
            subject_token=subject_token,
            delegation_id=delegation_id,
            app_id=app_id,
            connection=connection,
            scopes=scopes,
            purpose=purpose,
            agent_instance=agent_instance,
        )

        def release() -> ProviderToken:
            return run(self._flow(params, self._assertion_value()), self._http)

        key = _cache_key(subject_token, delegation_id, app_id, connection, scopes or ())
        if key is None:
            return release()
        return self._releases.get(key, release)

    async def aget(
        self,
        *,
        app_id: str,
        connection: str,
        subject_token: str | None = None,
        delegation_id: str | None = None,
        scopes: Sequence[str] | None = None,
        purpose: str | None = None,
        agent_instance: str | None = None,
    ) -> ProviderToken:
        """:meth:`get`, async."""
        params = self._params(
            subject_token=subject_token,
            delegation_id=delegation_id,
            app_id=app_id,
            connection=connection,
            scopes=scopes,
            purpose=purpose,
            agent_instance=agent_instance,
        )

        async def release() -> ProviderToken:
            return await arun(self._flow(params, await self._aassertion_value()), self._http)

        key = _cache_key(subject_token, delegation_id, app_id, connection, scopes or ())
        if key is None:
            return await release()
        return await self._releases.aget(key, release)
