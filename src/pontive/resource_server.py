"""
Resource server: protect an API or an MCP server with tokens a Pontive
instance issued for it (pontive-spec 44 §11), as ``@pontive/server/resource-server`` does.

:class:`ResourceServer` verifies bearer tokens locally against each issuer's
keys, answers a missing or failing token with the ``WWW-Authenticate``
challenge an MCP client follows, and serves the API's protected resource
metadata (RFC 9728). Per request it calls nothing but the cached JWKS, with
one exception (pontive-spec 51 §10): an action an approval rule gates for the
caller (a permission in the token's ``approval_permissions``, a tool whose
scope is in its ``approval_scopes``) makes one action check with the
configured secret key.
"""

from __future__ import annotations

import json
import logging
import re
import threading
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Generic, Literal, TypedDict, TypeVar
from urllib.parse import quote, urlsplit

import httpx

from . import _http
from ._env import env_value
from ._http import Flow, HttpClients, arun, run
from ._jwt import DEFAULT_ALGORITHMS, TokenInvalid, check_algorithms, decode_unverified
from ._management import ManagementCredential, ManagementTokenSource, management_base
from ._oidc import Oidc
from ._util import now, string_list, trim_slash
from .approval import ApprovalContext, details_digest
from .errors import (
    ApprovalRequiredError,
    ApprovalUnavailableError,
    AuthorizationError,
    BearerError,
    ConfigurationError,
    JSONRPCBodyError,
    PontiveError,
)
from .http import AuthResponse, HeadersLike

if TYPE_CHECKING:
    from .authorization import AuthorizationClient, ResourceRef

#: Writes the approver's summary of a tool call from its arguments (pontive-spec 51 §10.2).
ToolSummary = Callable[[Mapping[str, Any]], str]

PrincipalKind = Literal["user", "service_account", "agent"]

_KINDS: dict[str, PrincipalKind] = {"user": "user", "sa": "service_account", "agt": "agent"}

PRM_PATH = "/.well-known/oauth-protected-resource"
AS_PATH = "/.well-known/oauth-authorization-server"
METADATA_TTL_SECONDS = 300.0
AS_METADATA_TTL_SECONDS = 600.0

#: OIDC's own scopes, which a token may carry beside the API's.
OIDC_SCOPES = frozenset({"openid", "profile", "email", "address", "phone", "offline_access"})

_BEARER = re.compile(r"^Bearer[ ]+([^ ]+)[ ]*$", re.IGNORECASE)

_logger = logging.getLogger("pontive")


@dataclass(frozen=True)
class PrincipalActor:
    """Who acts for the subject, from the token's ``act`` claim (RFC 8693 §4.1)."""

    #: ``agt_…`` for an agent acting for its delegator; ``sa_…`` for an API's backend calling downstream for the user.
    sub: str
    kind: Literal["agent", "service_account"]
    #: The agent's running copy, when it named one.
    agent_instance: str | None = None


@dataclass(frozen=True)
class ThirdPartyClient:
    """
    The third-party app a user's token was issued to, from the token's
    ``third_party_client`` claim (pontive-spec 44 §8, §11): a CIMD or DCR
    client such as Claude, ChatGPT or Cursor.
    """

    #: The app's ``app_…`` id. Name the client by it, never by ``client_id``, which is a CIMD client's URL.
    id: str
    #: How the client registered: ``cimd`` or ``dcr``.
    origin: str


@dataclass(frozen=True)
class Principal:
    """
    The verified caller. Check :attr:`is_delegated` before trusting :attr:`sub`.

    **For a delegated principal this is the delegator, not the caller.** The
    caller is the agent in :attr:`actor`, and its authority is the
    intersection of the user's and the agent's, never the user's alone. Do not
    read or write your own data by ``principal.sub`` alone for a delegated
    principal: check by token with :class:`~pontive.AuthorizationClient`.
    """

    #: ``user_…``, ``sa_…`` or ``agt_…``: whom the token speaks for.
    sub: str
    #: From the sub's id prefix. A delegated token's subject is a user.
    kind: PrincipalKind
    #: The client the token was issued to.
    client_id: str
    #: The token's roles. For a delegated token, already intersected by Pontive.
    roles: tuple[str, ...]
    #: The token's permissions. For a delegated token, already intersected by Pontive.
    permissions: tuple[str, ...]
    #: The token's granted scopes.
    scopes: tuple[str, ...]
    #: The raw token, e.g. to check permissions by token.
    token: str = field(repr=False)
    #: Every claim of the verified token, the claims template's among them. Check a claim's type before using it.
    claims: Mapping[str, Any] = field(repr=False)
    #: An agent acting for a user (``act.sub`` is ``agt_…``).
    is_delegated: bool = False
    #: The actor: the agent when delegated, or an API's backend service account (a conduit) when not.
    actor: PrincipalActor | None = None
    #: The organization the token is scoped to, when it is.
    org_id: str | None = None
    #: The agent instance, when the subject itself is an agent.
    agent_instance: str | None = None
    #: Permissions held only with a person's approval, left out of :attr:`permissions` (pontive-spec 51 §10.1).
    approval_permissions: tuple[str, ...] = ()
    #: The token's scopes whose tools need a person's approval (pontive-spec 51 §10.2).
    approval_scopes: tuple[str, ...] = ()
    #: The third-party app the token was issued to, when it was one. A token a service account relayed
    #: through the resource-server exchange keeps the subject token's.
    third_party_client: ThirdPartyClient | None = None
    #: The API's identifier the token was verified for: the resource server's ``resource``, which the
    #: token's ``aud`` holds. A check by token sends it as ``subject.properties.audience`` and a decision
    #: as ``audience``, so Pontive refuses a token minted for another API too (pontive-spec 58 §12
    #: finding 2). None for a principal built by hand, which sends none.
    audience: str | None = None

    def has_scopes(self, *scopes: str) -> bool:
        return all(s in self.scopes for s in scopes)

    def has_roles(self, *roles: str) -> bool:
        return all(r in self.roles for r in roles)

    def needs_approval(self, *permissions: str) -> list[str]:
        """The ones of ``permissions`` the caller holds only with a person's approval (``approval_permissions``)."""
        return [p for p in permissions if p not in self.permissions and p in self.approval_permissions]

    def has_permissions(self, *permissions: str) -> bool:
        """
        Whether the token holds every one of ``permissions``. When the only
        ones missing are in ``approval_permissions``, raises
        :class:`~pontive.ApprovalRequiredError` instead of answering: the
        caller may do it once a person approves, which takes an action check
        (``require_bearer(rs, permissions=...)`` makes it, or
        :meth:`AuthorizationClient.check` with ``approval=``).
        """
        missing = [p for p in permissions if p not in self.permissions]
        if not missing:
            return True
        if all(p in self.approval_permissions for p in missing):
            raise ApprovalRequiredError(permission=missing[0])
        return False


class ApiScopeTool(TypedDict, total=False):
    """An MCP tool a scope covers (pontive-spec 44 §5, §12). Only ``name`` is read."""

    name: str
    title: str
    read_only: bool
    destructive: bool


class ApiScope(TypedDict, total=False):
    """An API scope as the management API returns it, so the dashboard's scopes can be pasted as they are."""

    key: str
    description: str
    display_name: str
    origin: str
    tools: list[ApiScopeTool]


@dataclass(frozen=True)
class _ToolIndex:
    #: Tool name → the scopes that list it.
    scopes: dict[str, list[str]]
    #: Tool name → its title, for the approver's default summary.
    titles: dict[str, str]


@dataclass(frozen=True)
class MetadataFetch:
    """Read the metadata (and tool scopes) from Pontive instead of building them from the configuration."""

    #: The API's id (``api_…``).
    api_id: str
    #: A credential the management API accepts for ``GET /v1/apis/{api_id}/resource-metadata``.
    credential: ManagementCredential
    #: The management API's origin in the instance's region, e.g. ``https://api.us.pontive.com``.
    management_url: str


def _third_party_client(claim: object) -> ThirdPartyClient | None:
    """The ``third_party_client`` claim, ``{ id, origin }``; None when the token carries none or no ``id``."""
    if not isinstance(claim, dict):
        return None
    app_id, origin = claim.get("id"), claim.get("origin")
    if not isinstance(app_id, str) or not app_id:
        return None
    return ThirdPartyClient(app_id, origin if isinstance(origin, str) else "")


def _quote(value: str) -> str:
    return '"' + re.sub(r'([\\"])', r"\\\1", value) + '"'


def _metadata_location(resource: str) -> tuple[str, list[str]] | None:
    """Where the metadata lives for an http(s) identifier (RFC 9728 §3.1); None for any other."""
    parts = urlsplit(resource)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        return None
    path = parts.path
    suffix = "" if path in ("", "/") else trim_slash(path)
    origin = f"{parts.scheme}://{parts.netloc}".lower()
    url = f"{origin}{PRM_PATH}{suffix}"
    return url, ([f"{PRM_PATH}{suffix}", PRM_PATH] if suffix else [PRM_PATH])


def bearer_token(authorization: str | None) -> str | None:
    """The token from ``Authorization: Bearer …``, the only bearer method a resource server supports."""
    match = _BEARER.match(authorization or "")
    return match.group(1) if match else None


def _authorization_of(headers: Any) -> str | None:
    if isinstance(headers, str):
        return headers
    getter = getattr(headers, "get", None)
    if getter is None:
        getter = dict(headers).get
    value = getter("authorization")
    if value is None:
        value = getter("Authorization")
    if isinstance(value, list):
        value = value[0] if value else None
    return value if isinstance(value, str) else None


T = TypeVar("T")


class _Cached(Generic[T]):
    """A value fetched on first use and kept five minutes. A failed refresh keeps the last good value, logged."""

    def __init__(self, what: str, ttl: float = METADATA_TTL_SECONDS) -> None:
        self.what = what
        self.ttl = ttl
        self._lock = threading.Lock()
        self._value: tuple[float, T] | None = None

    @property
    def last(self) -> T | None:
        return self._value[1] if self._value else None

    def fresh(self) -> T | None:
        with self._lock:
            if self._value and now() - self._value[0] < self.ttl:
                return self._value[1]
        return None

    def store(self, value: T) -> T:
        with self._lock:
            self._value = (now(), value)
        return value

    def fallback(self, err: Exception) -> T:
        if self._value is None:
            raise err
        _logger.warning("[pontive] %s refresh failed; serving the cached copy: %s", self.what, err)
        return self._value[1]


class ResourceServer:
    """
    Protects an API or MCP server with tokens a Pontive instance issued for it.

    Every method that may do I/O has a sync form and an ``a``-prefixed async
    form; one object serves both and shares its caches.
    """

    def __init__(
        self,
        *,
        issuer: str | Sequence[str],
        resource: str,
        scopes: Iterable[str | ApiScope] | None = None,
        unlisted_tools: Literal["deny", "allow"] = "deny",
        resource_name: str | None = None,
        resource_documentation: str | None = None,
        logo_uri: str | None = None,
        metadata_fetch: MetadataFetch | None = None,
        authorization_server_metadata_proxy: bool = False,
        leeway_seconds: float = 60,
        algorithms: Collection[str] = DEFAULT_ALGORITHMS,
        secret_key: str | None = None,
        authorization: AuthorizationClient | None = None,
        api_id: str | None = None,
        tool_summaries: Mapping[str, ToolSummary] | None = None,
        http_client: httpx.Client | None = None,
        async_http_client: httpx.AsyncClient | None = None,
        logger: logging.Logger | None = None,
    ) -> None:
        """
        Approval gates (pontive-spec 51 §10) make one action check per gated
        call, with ``authorization`` or a client built from ``secret_key``
        (default ``PONTIVE_SECRET_KEY``; it holds ``sys:authz:check`` and
        names its region). Without either, a gated call is refused with
        ``approval_unavailable``. A tool gate names the API by ``api_id``
        (default ``metadata_fetch.api_id``); ``tool_summaries`` maps a tool
        name to a function of its arguments that writes what the approver
        reads (default "Call {tool title}").
        """
        issuers = [issuer] if isinstance(issuer, str) else list(issuer)
        self.issuers: tuple[str, ...] = tuple(trim_slash(i) for i in issuers if isinstance(i, str))
        if not self.issuers or any(not i for i in self.issuers) or len(self.issuers) != len(issuers):
            raise ConfigurationError("resource server: issuer is required")
        if not resource:
            raise ConfigurationError("resource server: resource is required")

        #: The API identifier tokens must carry in ``aud``.
        self.resource = resource
        #: The clock skew allowed on ``exp`` and ``nbf``.
        self.leeway_seconds = leeway_seconds
        self._scope_entries: list[str | ApiScope] = list(scopes or [])
        self._configured_scopes = [s if isinstance(s, str) else s["key"] for s in self._scope_entries]
        self._unlisted_tools = unlisted_tools
        self._resource_name = resource_name
        self._resource_documentation = resource_documentation
        self._logo_uri = logo_uri
        self._metadata_fetch = metadata_fetch
        self._as_proxy = authorization_server_metadata_proxy
        self._log = logger or _logger
        self._http = HttpClients(http_client, async_http_client)
        self._http_clients = (http_client, async_http_client)
        self._oidc = Oidc(check_algorithms(algorithms))
        self._authorization = authorization
        self._secret_key = secret_key
        self._api_id = api_id or (metadata_fetch.api_id if metadata_fetch else None)
        self._tool_summaries: dict[str, ToolSummary] = dict(tool_summaries or {})
        self._authz_lock = threading.Lock()

        location = _metadata_location(resource)
        #: The metadata's URL, named in every challenge; None for an identifier that is not an http(s) URL.
        self.metadata_url: str | None = location[0] if location else None
        #: The paths the metadata is served at: the RFC 9728 §3.1 path-suffixed one first.
        self.metadata_paths: tuple[str, ...] = tuple(location[1]) if location else ()
        if metadata_fetch and not location:
            raise ConfigurationError("resource server: metadata is only served for an http(s) resource identifier")

        self._credential = (
            ManagementTokenSource(
                metadata_fetch.credential,
                management_url=metadata_fetch.management_url,
                issuer=self.issuers[0],
                oidc=self._oidc,
                http=self._http,
            )
            if metadata_fetch
            else None
        )
        self._fetched_metadata: _Cached[dict[str, Any]] = _Cached("resource metadata")
        self._configured_tools = self._tool_index_of(self._scope_entries)
        self._fetches_tools = not self._configured_tools.scopes and metadata_fetch is not None
        self._fetched_tools: _Cached[_ToolIndex] = _Cached("api scopes")
        self._as_metadata: _Cached[bytes] = _Cached("authorization server metadata", AS_METADATA_TTL_SECONDS)
        self._warned_scopes: set[str] = set()
        self._warned_tools: set[str] = set()

    @property
    def well_known_paths(self) -> tuple[str, ...]:
        """Every path :meth:`handle_well_known` answers: the metadata's, and the AS-metadata proxy's when on."""
        return self.metadata_paths + ((AS_PATH,) if self._as_proxy else ())

    # --- challenges ------------------------------------------------------------

    def _challenge(self, scopes: Sequence[str], error: str | None = None) -> str:
        params: list[str] = []
        if self.metadata_url:
            params.append(f"resource_metadata={_quote(self.metadata_url)}")
        if scopes:
            params.append(f"scope={_quote(' '.join(scopes))}")
        if error:
            params.append(f"error={_quote(error)}")
        return f"Bearer {', '.join(params)}" if params else "Bearer"

    def _unauthorized(self, scopes: Sequence[str], description: str, token_sent: bool) -> BearerError:
        code: Literal["invalid_token"] | None = "invalid_token" if token_sent else None
        return BearerError(401, code, self._challenge(scopes, code), description)

    def _insufficient_scope(
        self, scopes: Sequence[str], description: str = "the token lacks a scope this route needs"
    ) -> BearerError:
        params = ['error="insufficient_scope"', f"scope={_quote(' '.join(scopes))}"]
        if self.metadata_url:
            params.append(f"resource_metadata={_quote(self.metadata_url)}")
        return BearerError(403, "insufficient_scope", f"Bearer {', '.join(params)}", description)

    def _insufficient_permission(self, description: str) -> BearerError:
        # No step-up can grant a role or a permission, so the challenge asks for no scope.
        header = f"Bearer resource_metadata={_quote(self.metadata_url)}" if self.metadata_url else "Bearer"
        return BearerError(403, "insufficient_permission", header, description)

    # --- verification ----------------------------------------------------------

    def _verify_flow(
        self,
        token: str,
        scopes: Sequence[str],
        roles: Sequence[str],
        permissions: Sequence[str],
    ) -> Flow[tuple[Principal, list[str]]]:
        try:
            _, unverified = decode_unverified(token)
        except TokenInvalid:
            raise self._unauthorized(scopes, "the token is not a JWT", True) from None

        raw_iss = unverified.get("iss")
        issuer = trim_slash(raw_iss) if isinstance(raw_iss, str) else None
        if not issuer or issuer not in self.issuers:
            raise self._unauthorized(scopes, "the token's issuer is not accepted", True)
        assert isinstance(raw_iss, str)

        try:
            payload = yield from self._oidc.verify(
                token,
                issuer=issuer,
                audience=self.resource,
                expected_issuer=raw_iss,
                # An access token (RFC 9068). An ID token is never one, and its audience is the client besides.
                typ="at+jwt",
                leeway=self.leeway_seconds,
                required=("exp", "sub"),
            )
        except TokenInvalid as err:
            # Stable words: the error's own text, which may quote the token, stays in the cause, for the log.
            raise self._unauthorized(scopes, err.description, True) from err

        sub: str = payload["sub"]
        kind = _KINDS.get(sub.split("_", 1)[0]) if "_" in sub else None
        if kind is None:
            raise self._unauthorized(scopes, "the token's subject is not a user, service account or agent", True)

        client_id = payload.get("client_id") if isinstance(payload.get("client_id"), str) else None
        if client_id is None:
            client_id = payload.get("azp") if isinstance(payload.get("azp"), str) else ""
        org_id = payload.get("org_id") if isinstance(payload.get("org_id"), str) and payload["org_id"] else None
        scope_claim = payload.get("scope")
        agent_instance = payload.get("agent_instance")

        act = payload.get("act")
        actor_sub = act.get("sub") if isinstance(act, dict) and isinstance(act.get("sub"), str) else None
        actor: PrincipalActor | None = None
        delegated = False
        if actor_sub and actor_sub.startswith("agt_"):
            assert isinstance(act, dict)
            instance = act.get("agent_instance")
            actor = PrincipalActor(actor_sub, "agent", instance if isinstance(instance, str) else None)
            delegated = True
        elif actor_sub and actor_sub.startswith("sa_"):
            actor = PrincipalActor(actor_sub, "service_account")
        elif actor_sub or act is not None:
            # An act this server does not know how to evaluate: refuse it rather
            # than let the subject's authority stand for an unknown caller.
            raise self._unauthorized(scopes, "the token's actor is not an agent or a service account", True)

        principal = Principal(
            sub=sub,
            kind=kind,
            client_id=client_id or "",
            roles=tuple(string_list(payload.get("roles"))),
            permissions=tuple(string_list(payload.get("permissions"))),
            scopes=tuple(s for s in scope_claim.split(" ") if s) if isinstance(scope_claim, str) else (),
            token=token,
            claims=payload,
            is_delegated=delegated,
            actor=actor,
            org_id=org_id,
            agent_instance=agent_instance if kind == "agent" and isinstance(agent_instance, str) else None,
            approval_permissions=tuple(string_list(payload.get("approval_permissions"))),
            approval_scopes=tuple(string_list(payload.get("approval_scopes"))),
            third_party_client=_third_party_client(payload.get("third_party_client")),
            audience=self.resource,
        )

        self._warn_unknown_scopes(principal.scopes)

        if any(s not in principal.scopes for s in scopes):
            raise self._insufficient_scope(scopes)
        missing_roles = [r for r in roles if r not in principal.roles]
        if missing_roles:
            raise self._insufficient_permission(f"the token lacks a role this route needs: {', '.join(missing_roles)}")
        missing = [p for p in permissions if p not in principal.permissions]
        gated = principal.needs_approval(*missing)
        refused = [p for p in missing if p not in gated]
        if refused:
            raise self._insufficient_permission(f"the token lacks a permission this route needs: {', '.join(refused)}")
        # A permission held only with approval passes once its action check allows it.
        return principal, gated

    def _warn_unknown_scopes(self, scopes: Iterable[str]) -> None:
        known = set(self._configured_scopes)
        last = self._fetched_metadata.last
        if last:
            known.update(string_list(last.get("scopes_supported")))
        if not known:
            return  # Nothing declared, nothing to drift from.
        for scope in scopes:
            if scope in known or scope in OIDC_SCOPES or scope in self._warned_scopes:
                continue
            self._warned_scopes.add(scope)
            self._log.warning(
                '[pontive] a verified token for %s carries the scope "%s", which this resource server\'s '
                "configuration does not list",
                self.resource,
                scope,
            )

    def verify_token(
        self,
        token: str,
        *,
        scopes: Sequence[str] = (),
        roles: Sequence[str] = (),
        permissions: Sequence[str] = (),
    ) -> Principal:
        """
        Verifies a raw access token. Raises :class:`~pontive.BearerError` when it
        fails, or lacks one of ``scopes`` (``403 insufficient_scope``), ``roles``
        or ``permissions`` (``403 insufficient_permission``). Every one listed
        must be held.

        A permission in the token's ``approval_permissions`` makes an action
        check on the token's organization, else on the root (the token's
        ``instance``; with neither, ``approval_unavailable``): allowed, or
        :class:`~pontive.ApprovalRequiredError` with the approval request.
        """
        principal, gated = run(self._verify_flow(token, list(scopes), list(roles), list(permissions)), self._http)
        for permission in gated:
            authz, resource = self._permission_gate(principal, permission)
            try:
                allowed = authz.check(principal, permission, resource, approval=ApprovalContext())
            except AuthorizationError as err:
                raise self._gate_error(err, permission) from err
            if not allowed:
                raise self._insufficient_permission(f"Pontive refused the permission {permission}")
        return principal

    async def averify_token(
        self,
        token: str,
        *,
        scopes: Sequence[str] = (),
        roles: Sequence[str] = (),
        permissions: Sequence[str] = (),
    ) -> Principal:
        """:meth:`verify_token`, async."""
        flow = self._verify_flow(token, list(scopes), list(roles), list(permissions))
        principal, gated = await arun(flow, self._http)
        for permission in gated:
            authz, resource = self._permission_gate(principal, permission)
            try:
                allowed = await authz.acheck(principal, permission, resource, approval=ApprovalContext())
            except AuthorizationError as err:
                raise self._gate_error(err, permission) from err
            if not allowed:
                raise self._insufficient_permission(f"Pontive refused the permission {permission}")
        return principal

    # --- approval gates (51 §10) ------------------------------------------------

    def _authz(self) -> AuthorizationClient | None:
        """The client action checks are made with: the one given, or one built from the secret key."""
        if self._authorization is not None:
            return self._authorization
        key = self._secret_key or env_value("secret_key")
        if not key:
            return None
        with self._authz_lock:
            if self._authorization is None:
                from .authorization import AuthorizationClient
                from .management._client import secret_key_region

                region = secret_key_region(key)
                if region is None:
                    # Answered per request, so fail closed rather than with a 500.
                    raise ApprovalUnavailableError(
                        "resource server: the secret key names no region; pass authorization=AuthorizationClient(...)"
                    )
                self._authorization = AuthorizationClient(
                    management_url=f"https://api.{region}.pontive.com",
                    credential=key,
                    http_client=self._http_clients[0],
                    async_http_client=self._http_clients[1],
                )
            return self._authorization

    def _gate_error(self, err: AuthorizationError, action: str) -> PontiveError:
        """
        What a gated call answers when Pontive refused its action check in a way
        the authorization client leaves to the caller: a token Pontive no
        longer accepts is a ``401``; anything else is ``approval_unavailable``.
        """
        from .authorization import approval_unavailable

        if err.code == "invalid_token":
            return self._unauthorized([], "Pontive did not accept the token", True)
        return approval_unavailable(err, action)

    def _permission_gate(self, principal: Principal, permission: str) -> tuple[AuthorizationClient, ResourceRef]:
        from .authorization import ResourceRef

        authz = self._authz()
        if authz is None:
            raise ApprovalUnavailableError(
                f"the permission {permission} needs a person's approval, and this server has no secret key "
                "to ask Pontive with",
                permission=permission,
            )
        # A token's permissions are the organization's it is scoped to, or the
        # root's, whose object id is the instance id (the token's instance claim).
        if principal.org_id:
            return authz, ResourceRef("org", principal.org_id)
        instance = principal.claims.get("instance")
        if not isinstance(instance, str) or not instance:
            raise ApprovalUnavailableError(
                f"the permission {permission} needs a person's approval, and the token names neither an "
                "organization nor an instance to check it on",
                permission=permission,
            )
        return authz, ResourceRef("root", instance)

    def _tool_gate(
        self,
        principal: Principal,
        name: str,
        held: Sequence[str],
        titles: Mapping[str, str],
        arguments: Mapping[str, Any] | None,
        request_id: str | None,
    ) -> tuple[AuthorizationClient, str, str, ApprovalContext] | None:
        gated = [s for s in held if s in principal.approval_scopes]
        if not gated:
            return None
        authz = self._authz()
        if authz is None:
            raise ApprovalUnavailableError(
                f"the tool {name!r} needs a person's approval, and this server has no secret key to ask Pontive with",
                permission=gated[0],
            )
        if not self._api_id:
            raise ApprovalUnavailableError(
                f"the tool {name!r} needs a person's approval, and this server has no api_id to name its API with",
                permission=gated[0],
            )
        args: Mapping[str, Any] = arguments if arguments is not None else {}
        try:
            digest = details_digest(args)
        except (TypeError, ValueError) as err:
            # A number out of range, say: arguments no digest binds must not take an approval. Why is for the log.
            raise self._insufficient_permission(
                f'the arguments of the call to the tool "{name}" cannot be digested'
            ) from err
        summarize = self._tool_summaries.get(name)
        summary = summarize(args) if summarize else f"Call {titles.get(name) or name}"
        approval = ApprovalContext(summary=summary, details_digest=digest, request_id=request_id)
        # One check, on the first gated scope: reaching the tool through a sibling scope must not skip it.
        return authz, gated[0], self._api_id, approval

    def _token_from(self, headers: HeadersLike | str | None, scopes: Sequence[str]) -> str:
        token = bearer_token(_authorization_of(headers) if headers is not None else None)
        if not token:
            raise self._unauthorized(scopes, "a bearer token is required", False)
        return token

    def verify(
        self,
        headers: HeadersLike | str | None,
        *,
        scopes: Sequence[str] = (),
        roles: Sequence[str] = (),
        permissions: Sequence[str] = (),
    ) -> Principal:
        """
        Verifies a request's bearer token. ``headers`` is any mapping with
        the request's headers (a framework's ``request.headers``), or the
        ``Authorization`` header's value itself.
        """
        token = self._token_from(headers, scopes)
        return self.verify_token(token, scopes=scopes, roles=roles, permissions=permissions)

    async def averify(
        self,
        headers: HeadersLike | str | None,
        *,
        scopes: Sequence[str] = (),
        roles: Sequence[str] = (),
        permissions: Sequence[str] = (),
    ) -> Principal:
        """:meth:`verify`, async."""
        token = self._token_from(headers, scopes)
        return await self.averify_token(token, scopes=scopes, roles=roles, permissions=permissions)

    # --- metadata ----------------------------------------------------------------

    def _local_metadata(self) -> dict[str, Any]:
        doc: dict[str, Any] = {"resource": self.resource, "authorization_servers": list(self.issuers)}
        if self._configured_scopes:
            doc["scopes_supported"] = list(self._configured_scopes)
        doc["bearer_methods_supported"] = ["header"]
        if self._resource_name:
            doc["resource_name"] = self._resource_name
        if self._resource_documentation:
            doc["resource_documentation"] = self._resource_documentation
        if self._logo_uri:
            doc["logo_uri"] = self._logo_uri
        return doc

    def _management_get(self, path: str, token: str) -> Flow[Any]:
        assert self._metadata_fetch is not None
        url = f"{management_base(self._metadata_fetch.management_url)}{path}"
        res = yield _http.request("GET", url, headers={"authorization": f"Bearer {token}"})
        if not res.is_success:
            raise PontiveError(f"{path.rsplit('/', 1)[-1]} fetch failed: {res.status_code}")
        return _http.json_body(res, path)

    def _fetch_metadata_flow(self, token: str) -> Flow[dict[str, Any]]:
        assert self._metadata_fetch is not None
        api_id = quote(self._metadata_fetch.api_id, safe="")
        doc = yield from self._management_get(f"/v1/apis/{api_id}/resource-metadata", token)
        if not isinstance(doc, dict):
            raise PontiveError("resource metadata: not a JSON object")
        # The metadata must describe the resource whose tokens this server accepts.
        if doc.get("resource") != self.resource:
            raise PontiveError(
                f"resource metadata names {doc.get('resource')}, but this server accepts tokens for {self.resource}"
            )
        # Every issuer this server accepts is an authorization server for it.
        servers = string_list(doc.get("authorization_servers"))
        doc["authorization_servers"] = list(dict.fromkeys([*servers, *self.issuers]))
        doc["bearer_methods_supported"] = ["header"]
        return doc

    def _check_metadata_served(self) -> None:
        if not self.metadata_url:
            raise PontiveError(f"resource server: no metadata for {self.resource}, which is not an http(s) URL")

    def metadata(self) -> dict[str, Any]:
        """The protected resource metadata document (RFC 9728)."""
        self._check_metadata_served()
        if not self._credential:
            return self._local_metadata()
        cached = self._fetched_metadata.fresh()
        if cached is not None:
            return cached
        try:
            doc = run(self._fetch_metadata_flow(self._credential.get()), self._http)
        except Exception as err:
            return self._fetched_metadata.fallback(err)
        return self._fetched_metadata.store(doc)

    async def ametadata(self) -> dict[str, Any]:
        """:meth:`metadata`, async."""
        self._check_metadata_served()
        if not self._credential:
            return self._local_metadata()
        cached = self._fetched_metadata.fresh()
        if cached is not None:
            return cached
        try:
            doc = await arun(self._fetch_metadata_flow(await self._credential.aget()), self._http)
        except Exception as err:
            return self._fetched_metadata.fallback(err)
        return self._fetched_metadata.store(doc)

    # --- tool scopes (44 §12) ----------------------------------------------------

    @staticmethod
    def _tool_index_of(scopes: Iterable[Any]) -> _ToolIndex:
        out: dict[str, list[str]] = {}
        titles: dict[str, str] = {}
        for scope in scopes:
            if not isinstance(scope, dict) or not isinstance(scope.get("tools"), list):
                continue
            key = scope.get("key")
            if not isinstance(key, str):
                continue
            for tool in scope["tools"]:
                name = tool.get("name") if isinstance(tool, dict) else None
                if not isinstance(name, str):
                    continue
                keys = out.setdefault(name, [])
                if key not in keys:
                    keys.append(key)
                title = tool.get("title")
                if isinstance(title, str) and title and name not in titles:
                    titles[name] = title
        return _ToolIndex(out, titles)

    def _fetch_tools_flow(self, token: str) -> Flow[_ToolIndex]:
        assert self._metadata_fetch is not None
        api_id = quote(self._metadata_fetch.api_id, safe="")
        api = yield from self._management_get(f"/v1/apis/{api_id}", token)
        identifier = api.get("identifier") if isinstance(api, dict) else None
        if identifier != self.resource:
            raise PontiveError(
                f"api {self._metadata_fetch.api_id} is {identifier}, but this server accepts tokens for {self.resource}"
            )
        scopes = api.get("scopes")
        return self._tool_index_of(scopes if isinstance(scopes, list) else [])

    def _tool_index(self) -> _ToolIndex:
        if not self._fetches_tools:
            return self._configured_tools
        index = self._fetched_tools.fresh()
        if index is None:
            assert self._credential is not None
            try:
                index = self._fetched_tools.store(run(self._fetch_tools_flow(self._credential.get()), self._http))
            except Exception as err:
                index = self._fetched_tools.fallback(err)
        return index

    async def _atool_index(self) -> _ToolIndex:
        if not self._fetches_tools:
            return self._configured_tools
        index = self._fetched_tools.fresh()
        if index is None:
            assert self._credential is not None
            try:
                flow = self._fetch_tools_flow(await self._credential.aget())
                index = self._fetched_tools.store(await arun(flow, self._http))
            except Exception as err:
                index = self._fetched_tools.fallback(err)
        return index

    def scopes_for_tool(self, name: str) -> list[str]:
        """
        The scopes that list an MCP tool (pontive-spec 44 §12), from the
        configured scopes, else from the API in Pontive when ``metadata_fetch``
        is set. Empty for a tool no scope lists.
        """
        return list(self._tool_index().scopes.get(name, []))

    async def ascopes_for_tool(self, name: str) -> list[str]:
        """:meth:`scopes_for_tool`, async."""
        return list((await self._atool_index()).scopes.get(name, []))

    def _judge_tool(self, principal: Principal, name: str, scopes: list[str]) -> list[str]:
        """The token's scopes that list the tool; refuses a token holding none."""
        if not scopes:
            if name not in self._warned_tools:
                self._warned_tools.add(name)
                self._log.warning(
                    '[pontive] the tool "%s" is listed by no scope of %s%s',
                    name,
                    self.resource,
                    "; calls to it are refused until a tool import lists it" if self._unlisted_tools == "deny" else "",
                )
            if self._unlisted_tools == "allow":
                return []
            # No scope could allow it, so the challenge names none and asks for no step-up.
            params = f" resource_metadata={_quote(self.metadata_url)}" if self.metadata_url else ""
            raise BearerError(
                403, "insufficient_scope", f"Bearer{params}", f'no scope of this API lists the tool "{name}"'
            )
        held = [s for s in scopes if s in principal.scopes]
        if held:
            return held
        raise self._insufficient_scope(
            scopes, f'the token holds none of the scopes that list the tool "{name}": {", ".join(scopes)}'
        )

    def _tool_refused(self, name: str) -> BearerError:
        return self._insufficient_permission(f'Pontive refused the tool "{name}"')

    def authorize_tool(
        self,
        principal: Principal,
        name: str,
        arguments: Mapping[str, Any] | None = None,
        *,
        approval_request_id: str | None = None,
    ) -> None:
        """
        Refuses a principal that holds none of the scopes listing the tool: a
        ``BearerError`` ``403`` with ``error="insufficient_scope"`` and every
        scope that lists the tool. A tool no scope lists follows ``unlisted_tools``.

        A tool reached through a scope in the token's ``approval_scopes`` is
        gated (pontive-spec 51 §10.2): one action check by token, with the
        digest of ``arguments`` and the tool's summary. It raises
        :class:`~pontive.ApprovalRequiredError` until a person approves, and
        :class:`~pontive.ApprovalUnavailableError` without a secret key. Retry
        with ``approval_request_id`` to pin the request. In an MCP server,
        :func:`pontive.mcp.require_tool` does this and asks the client to open
        the approval page.
        """
        index = self._tool_index()
        held = self._judge_tool(principal, name, list(index.scopes.get(name, [])))
        gate = self._tool_gate(principal, name, held, index.titles, arguments, approval_request_id)
        if gate is not None:
            authz, scope, api_id, approval = gate
            try:
                allowed = authz.check_api_scope(principal, scope, api_id=api_id, tool=name, approval=approval)
            except AuthorizationError as err:
                raise self._gate_error(err, scope) from err
            if not allowed:
                raise self._tool_refused(name)

    async def aauthorize_tool(
        self,
        principal: Principal,
        name: str,
        arguments: Mapping[str, Any] | None = None,
        *,
        approval_request_id: str | None = None,
    ) -> None:
        """:meth:`authorize_tool`, async."""
        index = await self._atool_index()
        held = self._judge_tool(principal, name, list(index.scopes.get(name, [])))
        gate = self._tool_gate(principal, name, held, index.titles, arguments, approval_request_id)
        if gate is not None:
            authz, scope, api_id, approval = gate
            try:
                allowed = await authz.acheck_api_scope(principal, scope, api_id=api_id, tool=name, approval=approval)
            except AuthorizationError as err:
                raise self._gate_error(err, scope) from err
            if not allowed:
                raise self._tool_refused(name)

    def authorize_tool_calls(self, principal: Principal, body: bytes | bytearray | memoryview | str) -> None:
        """
        :meth:`authorize_tool` for every ``tools/call`` in an MCP request
        body, a JSON-RPC message or batch, with its arguments; any other
        message passes. Run it on the body as received, before the MCP
        transport sees it, so a refusal is an HTTP ``403`` the client can step
        up from. A gated tool raises :class:`~pontive.ApprovalRequiredError`
        here too; gate a tool in one place only, since an action check spends a
        one-call approval.

        The body is read as the MCP SDK reads it, member names exactly, and a
        body that is no JSON-RPC message, or that JSON readers read
        differently, raises :class:`~pontive.JSONRPCBodyError`, whose
        :meth:`~pontive.JSONRPCBodyError.to_response` is the ``400``: a gate
        must not pass on a body it read another way than the server, or cannot
        read at all. A message parsed already is refused with ``TypeError``:
        its parser may have read it another way, and kept no trace of a member
        named twice.
        """
        for name, arguments in _tool_calls(body):
            self.authorize_tool(principal, name, arguments)

    async def aauthorize_tool_calls(self, principal: Principal, body: bytes | bytearray | memoryview | str) -> None:
        """:meth:`authorize_tool_calls`, async."""
        for name, arguments in _tool_calls(body):
            await self.aauthorize_tool(principal, name, arguments)

    # --- well-known routes -------------------------------------------------------

    @staticmethod
    def _cors(headers: HeadersLike | None) -> list[tuple[str, str]]:
        requested = httpx.Headers(headers or {}).get("access-control-request-headers")
        return [
            ("access-control-allow-origin", "*"),
            ("access-control-allow-methods", "GET, OPTIONS"),
            ("access-control-allow-headers", requested or "*"),
            ("access-control-max-age", "86400"),
        ]

    def _route(self, path: str) -> Literal["metadata", "as", "none"]:
        path = trim_slash(path) or "/"
        if path in self.metadata_paths:
            return "metadata"
        if self._as_proxy and path == AS_PATH:
            return "as"
        return "none"

    def _not_get(self, method: str, headers: HeadersLike | None) -> AuthResponse | None:
        if method == "OPTIONS":
            return AuthResponse(204, self._cors(headers))
        if method not in ("GET", "HEAD"):
            return AuthResponse(405, [("allow", "GET, OPTIONS")])
        return None

    def _metadata_response(self, doc: dict[str, Any] | Exception, headers: HeadersLike | None) -> AuthResponse:
        if isinstance(doc, Exception):
            self._log.warning("[pontive] resource metadata unavailable: %s", doc)
            return AuthResponse(
                503,
                [("content-type", "application/json"), *self._cors(headers)],
                json.dumps({"error": "temporarily_unavailable"}).encode(),
            )
        return AuthResponse(
            200,
            [("content-type", "application/json"), ("cache-control", "max-age=300"), *self._cors(headers)],
            json.dumps(doc).encode(),
        )

    def _as_response(self, body: bytes | Exception, headers: HeadersLike | None) -> AuthResponse:
        if isinstance(body, Exception):
            self._log.warning("[pontive] authorization server metadata unavailable: %s", body)
            return AuthResponse(
                502,
                [("content-type", "application/json"), *self._cors(headers)],
                json.dumps({"error": "temporarily_unavailable"}).encode(),
            )
        return AuthResponse(
            200,
            [("content-type", "application/json"), ("cache-control", "max-age=300"), *self._cors(headers)],
            body,
        )

    def _as_flow(self) -> Flow[bytes]:
        # RFC 8414's document, or the OIDC discovery document, which is a superset.
        for path in (AS_PATH, "/.well-known/openid-configuration"):
            res = yield _http.request("GET", f"{self.issuers[0]}{path}")
            if res.is_success:
                return res.content
        raise PontiveError(f"no authorization server metadata at {self.issuers[0]}")

    def handle_well_known(self, method: str, path: str, headers: HeadersLike | None = None) -> AuthResponse | None:
        """
        Answers the well-known routes this server serves (both metadata paths,
        and the AS-metadata proxy when on), or None for any other path.
        """
        route = self._route(path)
        if route == "none":
            return None
        early = self._not_get(method.upper(), headers)
        if early:
            return early
        if route == "metadata":
            try:
                doc: dict[str, Any] | Exception = self.metadata()
            except Exception as err:
                doc = err
            return self._metadata_response(doc, headers)
        body: bytes | Exception
        try:
            body = self._as_metadata.fresh() or self._as_metadata.store(run(self._as_flow(), self._http))
        except Exception as err:
            body = err
        return self._as_response(body, headers)

    async def ahandle_well_known(
        self, method: str, path: str, headers: HeadersLike | None = None
    ) -> AuthResponse | None:
        """:meth:`handle_well_known`, async."""
        route = self._route(path)
        if route == "none":
            return None
        early = self._not_get(method.upper(), headers)
        if early:
            return early
        if route == "metadata":
            try:
                doc: dict[str, Any] | Exception = await self.ametadata()
            except Exception as err:
                doc = err
            return self._metadata_response(doc, headers)
        body: bytes | Exception
        try:
            body = self._as_metadata.fresh() or self._as_metadata.store(await arun(self._as_flow(), self._http))
        except Exception as err:
            body = err
        return self._as_response(body, headers)


# --- an MCP request body, read as the MCP server reads it (pontive-spec 58 D6) -------------

#: The members of a JSON-RPC message, and of a tools/call's params, the tool gate reads.
_MESSAGE_MEMBERS = ("id", "method", "params")
_CALL_MEMBERS = ("name", "arguments", "requestState")


class _Object(dict):  # type: ignore[type-arg]
    """A JSON object as read: its members, and each member's name in the order sent, twice when sent twice."""

    names: list[str]


def _object(pairs: list[tuple[str, Any]]) -> _Object:
    obj = _Object(pairs)
    obj.names = [name for name, _ in pairs]
    return obj


_DECODER = json.JSONDecoder(object_pairs_hook=_object)


def _ambiguous(reason: str) -> JSONRPCBodyError:
    return JSONRPCBodyError(JSONRPCBodyError.INVALID_REQUEST, reason)


def _members(obj: _Object, names: Sequence[str]) -> None:
    """Refuses one of ``names`` sent twice, or in another case: readers disagree on which one counts."""
    seen: set[str] = set()
    for sent in obj.names:
        for name in names:
            if sent.casefold() != name.casefold():
                continue
            if sent != name:
                raise _ambiguous(f'the member "{sent}", which some readers take for "{name}"')
            if name in seen:
                raise _ambiguous(f'the member "{name}" is named twice')
            seen.add(name)


def _plain(value: Any) -> Any:
    """A call's arguments as plain JSON values; a member named twice, at any depth, is refused."""
    if isinstance(value, _Object):
        if len(value.names) != len(value):
            twice = next(n for n in value.names if value.names.count(n) > 1)
            raise _ambiguous(f'the arguments name the member "{twice}" twice')
        return {k: _plain(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_plain(v) for v in value]
    return value


def _tool_calls(body: object) -> list[tuple[str, dict[str, Any] | None]]:
    """
    The ``tools/call`` requests of an MCP request body, a message or a
    2025-03-26 batch, as pontive-go's ``ReadMCPMessages`` reads them: each
    named call's name, and its arguments when they are an object. A call
    whose name is not a string, or any other message, is the MCP server's to
    run or refuse. Raises :class:`JSONRPCBodyError` for a body this reader
    cannot read, or one JSON readers read differently.
    """
    if isinstance(body, (bytes, bytearray, memoryview)):
        try:
            text = bytes(body).decode("utf-8")
        except UnicodeDecodeError as err:
            raise _ambiguous("it is not UTF-8") from err
    elif isinstance(body, str):
        text = body
    else:
        raise TypeError(
            "pontive: authorize_tool_calls reads the MCP request body as received, bytes or str: a message another"
            " reader parsed may not be the one the MCP server runs"
        )
    # Trimmed as broadly as any reader might, so that no reader finds a message here this one does not.
    text = text.strip()
    try:
        value, end = _DECODER.raw_decode(text)
    except (ValueError, RecursionError) as err:
        # The decoder's words stay in the cause, for the log: they may quote the body.
        raise JSONRPCBodyError(JSONRPCBodyError.PARSE_ERROR, "it is not JSON") from err
    if end != len(text):
        raise _ambiguous("data follows the message")
    if isinstance(value, _Object):
        messages: list[Any] = [value]
    elif isinstance(value, list):
        messages = value  # a batch element that is no object is no message an MCP server runs
    else:
        raise JSONRPCBodyError(JSONRPCBodyError.PARSE_ERROR, "it is neither an object nor an array")
    calls: list[tuple[str, dict[str, Any] | None]] = []
    for message in messages:
        if not isinstance(message, _Object):
            continue
        _members(message, _MESSAGE_MEMBERS)
        params = message.get("params")
        if message.get("method") != "tools/call" or not isinstance(params, _Object):
            continue
        _members(params, _CALL_MEMBERS)
        name = params.get("name")
        # A call whose name is not a string is the MCP server's to refuse, as invalid params.
        if not isinstance(name, str):
            continue
        arguments = params.get("arguments")
        calls.append((name, _plain(arguments) if isinstance(arguments, _Object) else None))
    return calls
