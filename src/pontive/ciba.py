"""
Ask a person before acting, from an agent: OpenID Client-Initiated Backchannel
Authentication (CIBA) Core 1.0, poll mode, as Pontive serves it
(pontive-spec 51 §9)::

    from pontive import CibaClient, ResourceRef, details_digest

    ciba = CibaClient(issuer="https://acme.auth.us.pontive.app", client_id="agt_…", client_secret="…")
    token = ciba.request_approval(
        login_hint="user_…",                     # with a live delegation from that user to this agent
        organization_id="org_…",
        permission="invoice_pay",
        resource=ResourceRef("invoice", "res_inv42"),
        summary="Pay invoice INV-0042, $2,500.00 to Globex",
        details_digest=details_digest({"invoice": "INV-0042", "amount": 2500}),
        audience="https://api.acme.com",        # the API the token is for
        scopes=["invoices:write"],
    )
    # token.access_token: a delegated token; the API's action check spends the approval.

A provider token's release (pontive-spec 62 §8.3) is asked for by its
connection instead: ``app_id="app_…", connection="google"``, with no
``resource`` and no ``details_digest``; the exchange that releases the token
spends the approval (:class:`~pontive.ProviderTokens`).

``request_approval`` posts to ``/oauth2/bc-authorize`` and then polls the token
endpoint with ``grant_type=urn:openid:params:grant-type:ciba``, waiting the
interval and five seconds more after each ``slow_down``, until the person
approves (the token), denies (``access_denied``) or the request expires
(``expired_token``): the last two raise :class:`~pontive.TokenEndpointError`.
:meth:`CibaClient.start`, :meth:`~CibaClient.poll` and
:meth:`~CibaClient.cancel` are the steps on their own. Every method has an
``a``-prefixed async twin.
"""

from __future__ import annotations

import asyncio
import base64
import inspect
import json
import time
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote, urlencode

import httpx

from . import _http
from ._http import Flow, HttpClients, arun, run
from ._oidc import Oidc
from ._util import now, trim_slash
from .authorization import ResourceRef
from .errors import ConfigurationError, PontiveError, TokenEndpointError

__all__ = [
    "CIBA_GRANT_TYPE",
    "ApprovalToken",
    "BackchannelAuthorization",
    "CibaClient",
]

#: CIBA Core §10.1's grant type.
CIBA_GRANT_TYPE = "urn:openid:params:grant-type:ciba"
#: The RFC 9396 type of the one authorization detail a bc-authorize carries.
AUTHORIZATION_DETAILS_TYPE = "pontive_action"
#: RFC 7523's client assertion type, for ``private_key_jwt`` and a federated assertion.
JWT_BEARER_ASSERTION = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
#: What ``slow_down`` adds to the interval (RFC 8628 §3.5, as device sign-in).
SLOW_DOWN_SECONDS = 5
DEFAULT_INTERVAL = 5
MAX_BINDING_MESSAGE = 64

#: A client assertion: a string, or a function returning a fresh one (sync, or async for the async methods).
ClientAssertion = str | Callable[[], str] | Callable[[], Awaitable[str]]


@dataclass(frozen=True)
class BackchannelAuthorization:
    """bc-authorize's answer (CIBA Core §7.3). ``auth_req_id`` is the approval request's id (``apr_…``)."""

    auth_req_id: str
    expires_in: int
    #: Seconds to wait between polls.
    interval: int
    #: When the request stops waiting, in seconds since the epoch.
    expires_at: float


@dataclass(frozen=True)
class ApprovalToken:
    """The token the approval was given for: a delegated access token, at most 15 minutes, no refresh token."""

    access_token: str
    #: The approval request it was issued on.
    approval_request_id: str
    token_type: str = "Bearer"  # noqa: S105 - a token type, not a secret
    expires_in: float | None = None
    scope: str | None = None
    #: The response's ``authorization_details``, when it echoes them.
    authorization_details: list[dict[str, Any]] | None = field(default=None, repr=False)


def _uri_component(value: str) -> str:
    return quote(value, safe="-_.!~*'()")


def _oauth_error(res: httpx.Response) -> TokenEndpointError:
    code, description = "unknown_error", ""
    try:
        body = res.json()
    except ValueError:
        body = None
    if isinstance(body, dict):
        if isinstance(body.get("error"), str):
            code = body["error"]
        if isinstance(body.get("error_description"), str):
            description = body["error_description"]
    return TokenEndpointError(res.status_code, code, description)


def _action_detail(
    *,
    permission: str | None,
    resource: ResourceRef | None,
    api_scope: str | None,
    tool: str | None,
    app_id: str | None,
    connection: str | None,
    summary: str | None,
    details_digest: str | None,
) -> dict[str, Any]:
    named = sum(1 for v in (permission, api_scope, connection) if v is not None)
    if named != 1:
        raise ValueError(
            "ciba: name the action by permission (with resource), by api_scope, or by connection (with app_id),"
            " one of them"
        )
    detail: dict[str, Any] = {"type": AUTHORIZATION_DETAILS_TYPE}
    if permission is not None:
        if resource is None:
            raise ValueError("ciba: a permission action needs its resource")
        detail["action"] = {"type": "permission", "resource_type": resource.type, "permission": permission}
        detail["resource"] = {"type": resource.type, "id": resource.id}
    elif api_scope is not None:
        if resource is not None:
            raise ValueError("ciba: a scope action has no resource")
        action: dict[str, Any] = {"type": "scope", "scope": api_scope}
        if tool:
            action["tool"] = tool
        detail["action"] = action
    else:
        # A provider token's release (pontive-spec 62 §8.3): no resource, no details digest.
        if not app_id or not connection:
            raise ValueError("ciba: a connection action names its app_id and its connection")
        if resource is not None:
            raise ValueError("ciba: a connection action has no resource")
        if details_digest:
            raise ValueError("ciba: a connection action has no details_digest")
        if tool:
            raise ValueError("ciba: a connection action has no tool")
        detail["action"] = {"type": "connection", "app_id": app_id, "connection": connection}
    if app_id is not None and connection is None:
        raise ValueError("ciba: app_id names a connection action's app: pass connection too")
    if summary:
        detail["summary"] = summary
    if details_digest:
        detail["details_digest"] = details_digest
    return detail


class CibaClient:
    """
    An agent's CIBA client (pontive-spec 51 §9). The agent authenticates as
    at the token endpoint: ``client_secret`` (HTTP Basic), or
    ``client_assertion`` for ``private_key_jwt`` or a federated assertion (a
    function is called for a fresh one on every request).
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
            raise ConfigurationError("ciba: issuer is required")
        if not client_id:
            raise ConfigurationError("ciba: client_id is required")
        if (client_secret is None) == (client_assertion is None):
            raise ConfigurationError("ciba: pass client_secret or client_assertion: an agent authenticates")
        self.issuer = trim_slash(issuer)
        self.client_id = client_id
        self._secret = client_secret
        self._assertion = client_assertion
        self._assertion_type = client_assertion_type
        self._http = HttpClients(http_client, async_http_client)
        self._oidc = Oidc()
        self._sleep: Callable[[float], None] = time.sleep
        self._asleep: Callable[[float], Awaitable[None]] = asyncio.sleep

    def __repr__(self) -> str:
        return f"CibaClient(issuer={self.issuer!r}, client_id={self.client_id!r})"

    # --- client authentication -------------------------------------------------------

    def _assertion_value(self) -> str | None:
        value = self._assertion
        if value is None or isinstance(value, str):
            return value
        out = value()
        if inspect.isawaitable(out):
            if inspect.iscoroutine(out):
                out.close()
            raise ConfigurationError("ciba: an async client_assertion function needs the async methods")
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

    def _endpoint(self) -> Flow[str]:
        disc = yield from self._oidc.discover(self.issuer)
        if not disc.backchannel_authentication_endpoint:
            raise PontiveError(f"ciba: {self.issuer} advertises no backchannel_authentication_endpoint")
        return disc.backchannel_authentication_endpoint

    # --- flows ---------------------------------------------------------------------------

    def _start_flow(self, params: Mapping[str, str], assertion: str | None) -> Flow[BackchannelAuthorization]:
        url = yield from self._endpoint()
        res = yield self._post(url, params, assertion)
        if not res.is_success:
            raise _oauth_error(res)
        body = _http.json_body(res, "bc-authorize")
        auth_req_id = body.get("auth_req_id") if isinstance(body, dict) else None
        if not isinstance(auth_req_id, str) or not auth_req_id:
            raise PontiveError("bc-authorize: the response carries no auth_req_id")
        expires_in = body.get("expires_in")
        interval = body.get("interval")
        expires = int(expires_in) if isinstance(expires_in, (int, float)) and not isinstance(expires_in, bool) else 0
        every = int(interval) if isinstance(interval, (int, float)) and not isinstance(interval, bool) else 0
        return BackchannelAuthorization(
            auth_req_id=auth_req_id,
            expires_in=expires,
            interval=every if every > 0 else DEFAULT_INTERVAL,
            expires_at=now() + expires,
        )

    def _poll_flow(self, auth_req_id: str, assertion: str | None) -> Flow[ApprovalToken]:
        disc = yield from self._oidc.discover(self.issuer)
        res = yield self._post(
            disc.token_endpoint, {"grant_type": CIBA_GRANT_TYPE, "auth_req_id": auth_req_id}, assertion
        )
        if not res.is_success:
            raise _oauth_error(res)
        data = _http.json_body(res, "token endpoint")
        if not isinstance(data, dict) or not isinstance(data.get("access_token"), str):
            raise PontiveError("token endpoint: the response carries no access_token")
        expires_in = data.get("expires_in")
        details = data.get("authorization_details")
        return ApprovalToken(
            access_token=data["access_token"],
            approval_request_id=auth_req_id,
            token_type=str(data.get("token_type") or "Bearer"),
            expires_in=float(expires_in) if isinstance(expires_in, (int, float)) else None,
            scope=data.get("scope") if isinstance(data.get("scope"), str) else None,
            authorization_details=[d for d in details if isinstance(d, dict)] if isinstance(details, list) else None,
        )

    def _cancel_flow(self, auth_req_id: str, assertion: str | None) -> Flow[None]:
        url = yield from self._endpoint()
        res = yield self._post(f"{trim_slash(url)}/cancel", {"auth_req_id": auth_req_id}, assertion)
        if not res.is_success:
            raise _oauth_error(res)

    # --- the request -----------------------------------------------------------------------

    @staticmethod
    def _start_params(
        *,
        login_hint: str | None,
        login_hint_token: str | None,
        organization_id: str | None,
        permission: str | None,
        resource: ResourceRef | None,
        api_scope: str | None,
        tool: str | None,
        app_id: str | None,
        connection: str | None,
        summary: str | None,
        details_digest: str | None,
        binding_message: str | None,
        requested_expiry: int | None,
        audience: str,
        scopes: Sequence[str] | None,
        agent_instance: str | None,
    ) -> dict[str, str]:
        if (login_hint is None) == (login_hint_token is None):
            raise ValueError("ciba: name the user by login_hint (user_…) or login_hint_token, one of them")
        if not audience:
            raise ValueError("ciba: audience, the API the token is for, is required")
        if binding_message is not None and not 1 <= len(binding_message) <= MAX_BINDING_MESSAGE:
            raise ValueError(f"ciba: binding_message is 1 to {MAX_BINDING_MESSAGE} characters")
        detail = _action_detail(
            permission=permission,
            resource=resource,
            api_scope=api_scope,
            tool=tool,
            app_id=app_id,
            connection=connection,
            summary=summary,
            details_digest=details_digest,
        )
        params: dict[str, str] = {
            "authorization_details": json.dumps([detail], separators=(",", ":"), ensure_ascii=False),
            "resource": audience,
        }
        if login_hint is not None:
            params["login_hint"] = login_hint
        if login_hint_token is not None:
            params["login_hint_token"] = login_hint_token
        if organization_id:
            params["organization_id"] = organization_id
        if binding_message is not None:
            params["binding_message"] = binding_message
        if requested_expiry is not None:
            params["requested_expiry"] = str(int(requested_expiry))
        if scopes:
            params["scope"] = " ".join(scopes)
        if agent_instance:
            params["agent_instance"] = agent_instance
        return params

    def start(
        self,
        *,
        audience: str,
        login_hint: str | None = None,
        login_hint_token: str | None = None,
        organization_id: str | None = None,
        permission: str | None = None,
        resource: ResourceRef | None = None,
        api_scope: str | None = None,
        tool: str | None = None,
        app_id: str | None = None,
        connection: str | None = None,
        summary: str | None = None,
        details_digest: str | None = None,
        binding_message: str | None = None,
        requested_expiry: int | None = None,
        scopes: Sequence[str] | None = None,
        agent_instance: str | None = None,
    ) -> BackchannelAuthorization:
        """
        ``POST /oauth2/bc-authorize``: asks for one action, named by
        ``permission`` on ``resource``, by ``api_scope`` (and ``tool``) of
        the API ``audience`` names, or by ``connection`` of the app
        ``app_id``: the release of the user's provider token for that
        connection (pontive-spec 62 §8.3), which takes no ``resource`` and no
        ``details_digest`` and is spent by the token exchange that releases
        it, not by the token this request issues. The user is ``login_hint`` (``user_…``,
        with a live delegation to this agent in ``organization_id``) or
        ``login_hint_token`` (an access token of theirs). ``binding_message``
        (at most 64 characters) is shown with the summary; ``requested_expiry``
        is capped by the rules' pending lifetime. ``audience`` and ``scopes``
        are the token's, as at token exchange. Raises
        :class:`~pontive.TokenEndpointError` with CIBA's codes
        (``access_denied`` when the pair could not do it now).
        """
        params = self._start_params(
            login_hint=login_hint,
            login_hint_token=login_hint_token,
            organization_id=organization_id,
            permission=permission,
            resource=resource,
            api_scope=api_scope,
            tool=tool,
            app_id=app_id,
            connection=connection,
            summary=summary,
            details_digest=details_digest,
            binding_message=binding_message,
            requested_expiry=requested_expiry,
            audience=audience,
            scopes=scopes,
            agent_instance=agent_instance,
        )
        return run(self._start_flow(params, self._assertion_value()), self._http)

    def poll(self, auth_req_id: str) -> ApprovalToken:
        """
        One poll of the token endpoint. Raises
        :class:`~pontive.TokenEndpointError` with ``authorization_pending``,
        ``slow_down``, ``access_denied`` (denied or canceled),
        ``expired_token``, or ``invalid_grant`` (the token was issued already).
        """
        return run(self._poll_flow(auth_req_id, self._assertion_value()), self._http)

    def poll_until_decided(self, started: BackchannelAuthorization) -> ApprovalToken:
        """Polls every ``interval`` seconds, five more after each ``slow_down``, until the person decides."""
        interval = float(started.interval)
        while True:
            self._sleep(interval)
            try:
                return self.poll(started.auth_req_id)
            except TokenEndpointError as err:
                interval = self._next_interval(err, interval, started)

    def request_approval(
        self,
        *,
        audience: str,
        login_hint: str | None = None,
        login_hint_token: str | None = None,
        organization_id: str | None = None,
        permission: str | None = None,
        resource: ResourceRef | None = None,
        api_scope: str | None = None,
        tool: str | None = None,
        app_id: str | None = None,
        connection: str | None = None,
        summary: str | None = None,
        details_digest: str | None = None,
        binding_message: str | None = None,
        requested_expiry: int | None = None,
        scopes: Sequence[str] | None = None,
        agent_instance: str | None = None,
    ) -> ApprovalToken:
        """:meth:`start`, then :meth:`poll_until_decided`."""
        started = self.start(
            login_hint=login_hint,
            login_hint_token=login_hint_token,
            organization_id=organization_id,
            permission=permission,
            resource=resource,
            api_scope=api_scope,
            tool=tool,
            app_id=app_id,
            connection=connection,
            summary=summary,
            details_digest=details_digest,
            binding_message=binding_message,
            requested_expiry=requested_expiry,
            audience=audience,
            scopes=scopes,
            agent_instance=agent_instance,
        )
        return self.poll_until_decided(started)

    def cancel(self, auth_req_id: str) -> None:
        """
        Cancels this agent's own pending request (``/oauth2/bc-authorize/cancel``,
        a Pontive extension); a poll for it is then ``access_denied``.
        """
        run(self._cancel_flow(auth_req_id, self._assertion_value()), self._http)

    @staticmethod
    def _next_interval(err: TokenEndpointError, interval: float, started: BackchannelAuthorization) -> float:
        if err.code == "slow_down":
            return interval + SLOW_DOWN_SECONDS
        if err.code != "authorization_pending":
            raise err
        # The server answers expired_token past expires_at; stop anyway if it never does.
        if now() > started.expires_at + 2 * interval + SLOW_DOWN_SECONDS:
            raise TokenEndpointError(400, "expired_token", "the approval request expired before anyone decided")
        return interval

    # --- async ------------------------------------------------------------------------------

    async def astart(
        self,
        *,
        audience: str,
        login_hint: str | None = None,
        login_hint_token: str | None = None,
        organization_id: str | None = None,
        permission: str | None = None,
        resource: ResourceRef | None = None,
        api_scope: str | None = None,
        tool: str | None = None,
        app_id: str | None = None,
        connection: str | None = None,
        summary: str | None = None,
        details_digest: str | None = None,
        binding_message: str | None = None,
        requested_expiry: int | None = None,
        scopes: Sequence[str] | None = None,
        agent_instance: str | None = None,
    ) -> BackchannelAuthorization:
        """:meth:`start`, async."""
        params = self._start_params(
            login_hint=login_hint,
            login_hint_token=login_hint_token,
            organization_id=organization_id,
            permission=permission,
            resource=resource,
            api_scope=api_scope,
            tool=tool,
            app_id=app_id,
            connection=connection,
            summary=summary,
            details_digest=details_digest,
            binding_message=binding_message,
            requested_expiry=requested_expiry,
            audience=audience,
            scopes=scopes,
            agent_instance=agent_instance,
        )
        return await arun(self._start_flow(params, await self._aassertion_value()), self._http)

    async def apoll(self, auth_req_id: str) -> ApprovalToken:
        """:meth:`poll`, async."""
        return await arun(self._poll_flow(auth_req_id, await self._aassertion_value()), self._http)

    async def apoll_until_decided(self, started: BackchannelAuthorization) -> ApprovalToken:
        """:meth:`poll_until_decided`, async."""
        interval = float(started.interval)
        while True:
            await self._asleep(interval)
            try:
                return await self.apoll(started.auth_req_id)
            except TokenEndpointError as err:
                interval = self._next_interval(err, interval, started)

    async def arequest_approval(
        self,
        *,
        audience: str,
        login_hint: str | None = None,
        login_hint_token: str | None = None,
        organization_id: str | None = None,
        permission: str | None = None,
        resource: ResourceRef | None = None,
        api_scope: str | None = None,
        tool: str | None = None,
        app_id: str | None = None,
        connection: str | None = None,
        summary: str | None = None,
        details_digest: str | None = None,
        binding_message: str | None = None,
        requested_expiry: int | None = None,
        scopes: Sequence[str] | None = None,
        agent_instance: str | None = None,
    ) -> ApprovalToken:
        """:meth:`request_approval`, async."""
        started = await self.astart(
            login_hint=login_hint,
            login_hint_token=login_hint_token,
            organization_id=organization_id,
            permission=permission,
            resource=resource,
            api_scope=api_scope,
            tool=tool,
            app_id=app_id,
            connection=connection,
            summary=summary,
            details_digest=details_digest,
            binding_message=binding_message,
            requested_expiry=requested_expiry,
            audience=audience,
            scopes=scopes,
            agent_instance=agent_instance,
        )
        return await self.apoll_until_decided(started)

    async def acancel(self, auth_req_id: str) -> None:
        """:meth:`cancel`, async."""
        await arun(self._cancel_flow(auth_req_id, await self._aassertion_value()), self._http)
