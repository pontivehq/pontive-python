"""
Authorization checks against Pontive for a verified principal, asked of the
authz host in the OpenID AuthZEN Authorization API 1.0's shapes
(``POST /access/v1/evaluation``, ``/access/v1/evaluations``,
``/access/v1/search/resource``), as ``@pontive/pontkit-server/authorization`` does.

Pass the :class:`~pontive.Principal` the resource server verified, never an id
you took from it. For a delegated principal (an agent acting for a user) the
client sends the raw token, and Pontive answers for the intersection of the
user and the agent. Checking by ``principal.sub`` would answer for the user
alone, wider than the agent may act; this client never does that.

**Scopes.** Pontive does not interpret scopes in a check. Pass ``scopes`` and
the answer is allowed only when the token was granted every one of them.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from typing import Any, TypeVar
from urllib.parse import urlsplit, urlunsplit

import httpx

from . import _http
from ._http import Flow, HttpClients, arun, run
from ._management import (
    ManagementCredential,
    ManagementTokenSource,
    management_audience,
    management_base,
)
from ._oidc import Oidc
from ._util import trim_slash
from .errors import AuthorizationError, ConfigurationError, ListingTooLargeError
from .resource_server import Principal

__all__ = [
    "DEFAULT_FILTER_THRESHOLD",
    "DEFAULT_MAX_LISTED",
    "MAX_BATCH_ITEMS",
    "AccessibleResourcePage",
    "AuthorizationClient",
    "CheckItem",
    "ResourceRef",
    "authz_url_for",
    "management_audience",
]

#: The most evaluations per AuthZEN evaluations request.
MAX_BATCH_ITEMS = 100
#: ``filter_accessible``'s default: up to 100 distinct ids are checked by batch, one request.
DEFAULT_FILTER_THRESHOLD: float = MAX_BATCH_ITEMS
#: ``filter_accessible``'s default cap on a listing: 100 pages of 100.
DEFAULT_MAX_LISTED = 10_000
_LIST_PAGE_SIZE = 100

T = TypeVar("T")


@dataclass(frozen=True)
class ResourceRef:
    """The object a permission is checked on: an organization (``org``), a resource of a custom type, or the root."""

    type: str
    id: str


@dataclass(frozen=True)
class CheckItem:
    permission: str
    resource: ResourceRef


@dataclass(frozen=True)
class AccessibleResourcePage:
    #: One dict per resource: ``id``, ``resource_type``, ``name``, ``roles`` and the rest the search returned.
    data: list[dict[str, Any]]
    #: The token of the next page; None on the last page.
    next_page_token: str | None = None
    #: How many resources the principal reaches in all, when the server says.
    total: int | None = None


def authz_url_for(management_url: str) -> str:
    """
    The authz host for a management API origin: its leading ``api.`` label
    replaced by ``authz.`` (``https://api.us.pontive.com/v1`` →
    ``https://authz.us.pontive.com``), or the management base itself.
    """
    base = management_base(management_url)
    parts = urlsplit(base)
    host = parts.hostname or ""
    if not parts.scheme or not host.lower().startswith("api."):
        return base
    netloc = parts.netloc.replace(host, f"authz.{host[len('api.') :]}", 1)
    return trim_slash(urlunsplit((parts.scheme, netloc, parts.path, "", "")))


def _has_scopes(granted: Iterable[str], required: Sequence[str] | None) -> bool:
    if not required:
        return True
    have = set(granted)
    return all(s in have for s in required)


def _echoed(context: Any) -> dict[str, Any] | None:
    principal = context.get("principal") if isinstance(context, dict) else None
    return principal if isinstance(principal, dict) else None


def _granted_scopes(principal: Principal, verified: dict[str, Any] | None) -> list[str]:
    # For a check by token, the scopes of the principal Pontive verified and
    # echoed; otherwise the verified token's own.
    if principal.is_delegated and verified is not None:
        scope = verified.get("scope")
        return [s for s in scope.split(" ") if s] if isinstance(scope, str) else []
    return list(principal.scopes)


def _evaluation(item: CheckItem) -> dict[str, Any]:
    return {"action": {"name": item.permission}, "resource": {"type": item.resource.type, "id": item.resource.id}}


def _subject(principal: Principal) -> dict[str, str]:
    # The token for a delegated principal, which Pontive evaluates as the
    # (user, agent) pair; the principal by its kind and id otherwise.
    if principal.is_delegated:
        return {"type": "token", "id": principal.token}
    return {"type": principal.kind, "id": principal.sub}


def _str(value: Any) -> str | None:
    return value if isinstance(value, str) and value else None


def _refusal(res: httpx.Response) -> tuple[str | None, str | None]:
    try:
        body = res.json()
    except ValueError:
        return None, None
    if not isinstance(body, dict):
        return None, None
    err = body.get("error")
    if isinstance(err, dict):
        return _str(err.get("code")), _str(err.get("message"))
    return _str(err) or _str(body.get("code")), _str(body.get("error_description")) or _str(body.get("message"))


class AuthorizationClient:
    """
    Permission checks and listings for a verified principal, delegated or not.
    Every method has an ``a``-prefixed async twin.
    """

    def __init__(
        self,
        *,
        management_url: str,
        credential: ManagementCredential,
        issuer: str | None = None,
        authz_url: str | None = None,
        http_client: httpx.Client | None = None,
        async_http_client: httpx.AsyncClient | None = None,
    ) -> None:
        if not management_url:
            raise ConfigurationError("authorization client: management_url is required")
        self._base = f"{trim_slash(authz_url) if authz_url else authz_url_for(management_url)}/access/v1"
        self._http = HttpClients(http_client, async_http_client)
        self._token = ManagementTokenSource(
            credential,
            management_url=management_url,
            issuer=trim_slash(issuer) if issuer else None,
            oidc=Oidc(),
            http=self._http,
        )

    # Every AuthZEN call is a POST with a JSON body, so a token never goes in a
    # URL, where proxies and access logs keep it.
    def _post(self, path: str, body: Any, token: str) -> Flow[Any]:
        res = yield _http.request(
            "POST",
            f"{self._base}{path}",
            headers={"authorization": f"Bearer {token}", "content-type": "application/json"},
            json=body,
        )
        if not res.is_success:
            code, message = _refusal(res)
            raise AuthorizationError(
                res.status_code, code, message or f"authorization request failed: {res.status_code}"
            )
        return _http.json_body(res, "authz")

    # --- flows --------------------------------------------------------------------

    def _check_flow(
        self, principal: Principal, permission: str, resource: ResourceRef, scopes: Sequence[str] | None, token: str
    ) -> Flow[bool]:
        res = yield from self._post(
            "/evaluation",
            {"subject": _subject(principal), **_evaluation(CheckItem(permission, resource))},
            token,
        )
        decision = res.get("decision") if isinstance(res, dict) else None
        context = res.get("context") if isinstance(res, dict) else None
        return decision is True and _has_scopes(_granted_scopes(principal, _echoed(context)), scopes)

    def _check_batch_flow(
        self, principal: Principal, items: Sequence[CheckItem], scopes: Sequence[str] | None, token: str
    ) -> Flow[list[bool]]:
        out: list[bool] = []
        for i in range(0, len(items), MAX_BATCH_ITEMS):
            chunk = items[i : i + MAX_BATCH_ITEMS]
            res = yield from self._post(
                "/evaluations",
                {
                    "subject": _subject(principal),
                    "evaluations": [_evaluation(item) for item in chunk],
                    "options": {"evaluations_semantic": "execute_all"},
                },
                token,
            )
            results = res.get("evaluations") if isinstance(res, dict) else None
            results = results if isinstance(results, list) else []
            if len(results) != len(chunk):
                raise AuthorizationError(502, None, f"evaluations answered {len(results)} of {len(chunk)} items")
            for r in results:
                r = r if isinstance(r, dict) else {}
                granted = _granted_scopes(principal, _echoed(r.get("context")))
                out.append(r.get("decision") is True and _has_scopes(granted, scopes))
        return out

    def _list_flow(
        self,
        principal: Principal,
        resource_type: str,
        permission: str | None,
        organization_id: str | None,
        page_token: str | None,
        limit: int | None,
        scopes: Sequence[str] | None,
        token: str,
    ) -> Flow[AccessibleResourcePage]:
        body: dict[str, Any] = {"subject": _subject(principal)}
        if permission:
            body["action"] = {"name": permission}
        body["resource"] = {"type": resource_type}
        if organization_id:
            body["context"] = {"organization_id": organization_id}
        page: dict[str, Any] = {}
        if page_token:
            page["token"] = page_token
        if limit is not None:
            page["limit"] = limit
        if page:
            body["page"] = page
        answer = yield from self._post("/search/resource", body, token)
        res: dict[str, Any] = answer if isinstance(answer, dict) else {}
        data: list[dict[str, Any]] = []
        for r in res.get("results") or []:
            if not isinstance(r, dict) or not _str(r.get("id")):
                continue
            props: dict[str, Any] = r["properties"] if isinstance(r.get("properties"), dict) else {}
            data.append(
                {"roles": [], "name": "", **props, "id": r["id"], "resource_type": r.get("type") or resource_type}
            )
        page_info: dict[str, Any] = res["page"] if isinstance(res.get("page"), dict) else {}
        total = page_info.get("total")
        return AccessibleResourcePage(
            data=data,
            next_page_token=_str(page_info.get("next_token")),
            total=total if isinstance(total, int) and not isinstance(total, bool) else None,
        )

    # --- validation shared by both forms --------------------------------------------

    @staticmethod
    def _list_precheck(
        principal: Principal, resource_type: str, permission: str | None, scopes: Sequence[str] | None
    ) -> AccessibleResourcePage | None:
        if not resource_type:
            raise ValueError("list_accessible: resource_type is required")
        if principal.is_delegated and not permission:
            # A pair holding different roles has no single "reach"; the server refuses it too.
            raise AuthorizationError(400, "delegated_permission_required", "a delegated listing needs a permission")
        # Without the API's scopes the token reaches nothing here: ask nothing.
        if not _has_scopes(principal.scopes, scopes):
            return AccessibleResourcePage(data=[])
        return None

    @staticmethod
    def _distinct_ids(items: Sequence[T], id_of: Callable[[T], str | None]) -> list[str]:
        return list(dict.fromkeys(i for i in (id_of(item) for item in items) if isinstance(i, str) and i))

    @staticmethod
    def _filter_check(resource_type: str, permission: str) -> None:
        if not resource_type:
            raise ValueError("filter_accessible: resource_type is required")
        if not permission:
            raise ValueError("filter_accessible: permission is required")

    # --- sync -------------------------------------------------------------------------

    def check(
        self, principal: Principal, permission: str, resource: ResourceRef, *, scopes: Sequence[str] | None = None
    ) -> bool:
        """Whether the principal holds ``permission`` on ``resource``. A denial is ``False``; a refusal raises."""
        return run(self._check_flow(principal, permission, resource, scopes, self._token.get()), self._http)

    def check_batch(
        self, principal: Principal, items: Sequence[CheckItem], *, scopes: Sequence[str] | None = None
    ) -> list[bool]:
        """One answer per item, in order. Sent 100 evaluations per request."""
        if not items:
            return []
        return run(self._check_batch_flow(principal, items, scopes, self._token.get()), self._http)

    def list_accessible(
        self,
        principal: Principal,
        *,
        resource_type: str,
        permission: str | None = None,
        organization_id: str | None = None,
        page_token: str | None = None,
        limit: int | None = None,
        scopes: Sequence[str] | None = None,
    ) -> AccessibleResourcePage:
        """
        The resources of one type the principal can reach, a page at a time.
        A delegated principal's listing needs ``permission``.
        """
        early = self._list_precheck(principal, resource_type, permission, scopes)
        if early is not None:
            return early
        flow = self._list_flow(
            principal, resource_type, permission, organization_id, page_token, limit, scopes, self._token.get()
        )
        return run(flow, self._http)

    def filter_accessible(
        self,
        principal: Principal,
        items: Sequence[T],
        id_of: Callable[[T], str | None],
        *,
        resource_type: str,
        permission: str,
        threshold: float = DEFAULT_FILTER_THRESHOLD,
        max_listed: int = DEFAULT_MAX_LISTED,
        scopes: Sequence[str] | None = None,
    ) -> list[T]:
        """
        The items the principal may access, in their order: a retrieval set
        filtered to what the principal holds ``permission`` on. Items sharing
        an id are checked once and kept or dropped together; an item without
        one is excluded. Up to ``threshold`` distinct ids are checked by batch;
        above it the principal's reach is listed (``math.inf`` always checks,
        ``0`` always lists).
        """
        self._filter_check(resource_type, permission)
        ids = self._distinct_ids(items, id_of)
        if not ids:
            return []
        allowed: set[str] = set()
        if len(ids) <= threshold:
            answers = self.check_batch(
                principal, [CheckItem(permission, ResourceRef(resource_type, i)) for i in ids], scopes=scopes
            )
            allowed = {i for i, ok in zip(ids, answers, strict=True) if ok}
        else:
            listed = 0
            page_token: str | None = None
            while True:
                res = self.list_accessible(
                    principal,
                    resource_type=resource_type,
                    permission=permission,
                    page_token=page_token,
                    limit=_LIST_PAGE_SIZE,
                    scopes=scopes,
                )
                listed = self._take_page(res, listed, max_listed, resource_type, allowed)
                page_token = res.next_page_token if res.data else None
                if not page_token:
                    break
        return [item for item in items if id_of(item) in allowed]

    @staticmethod
    def _take_page(
        res: AccessibleResourcePage, listed: int, max_listed: int, resource_type: str, allowed: set[str]
    ) -> int:
        if res.total is not None and res.total > max_listed:
            raise ListingTooLargeError(resource_type, max_listed)
        listed += len(res.data)
        if listed > max_listed:
            raise ListingTooLargeError(resource_type, max_listed)
        # An ancestor listed only because something below it is reachable grants nothing.
        allowed.update(r["id"] for r in res.data if not r.get("via_descendant"))
        return listed

    # --- async ------------------------------------------------------------------------

    async def acheck(
        self, principal: Principal, permission: str, resource: ResourceRef, *, scopes: Sequence[str] | None = None
    ) -> bool:
        """:meth:`check`, async."""
        token = await self._token.aget()
        return await arun(self._check_flow(principal, permission, resource, scopes, token), self._http)

    async def acheck_batch(
        self, principal: Principal, items: Sequence[CheckItem], *, scopes: Sequence[str] | None = None
    ) -> list[bool]:
        """:meth:`check_batch`, async."""
        if not items:
            return []
        token = await self._token.aget()
        return await arun(self._check_batch_flow(principal, items, scopes, token), self._http)

    async def alist_accessible(
        self,
        principal: Principal,
        *,
        resource_type: str,
        permission: str | None = None,
        organization_id: str | None = None,
        page_token: str | None = None,
        limit: int | None = None,
        scopes: Sequence[str] | None = None,
    ) -> AccessibleResourcePage:
        """:meth:`list_accessible`, async."""
        early = self._list_precheck(principal, resource_type, permission, scopes)
        if early is not None:
            return early
        token = await self._token.aget()
        flow = self._list_flow(principal, resource_type, permission, organization_id, page_token, limit, scopes, token)
        return await arun(flow, self._http)

    async def afilter_accessible(
        self,
        principal: Principal,
        items: Sequence[T],
        id_of: Callable[[T], str | None],
        *,
        resource_type: str,
        permission: str,
        threshold: float = DEFAULT_FILTER_THRESHOLD,
        max_listed: int = DEFAULT_MAX_LISTED,
        scopes: Sequence[str] | None = None,
    ) -> list[T]:
        """:meth:`filter_accessible`, async."""
        self._filter_check(resource_type, permission)
        ids = self._distinct_ids(items, id_of)
        if not ids:
            return []
        allowed: set[str] = set()
        if len(ids) <= threshold:
            answers = await self.acheck_batch(
                principal, [CheckItem(permission, ResourceRef(resource_type, i)) for i in ids], scopes=scopes
            )
            allowed = {i for i, ok in zip(ids, answers, strict=True) if ok}
        else:
            listed = 0
            page_token: str | None = None
            while True:
                res = await self.alist_accessible(
                    principal,
                    resource_type=resource_type,
                    permission=permission,
                    page_token=page_token,
                    limit=_LIST_PAGE_SIZE,
                    scopes=scopes,
                )
                listed = self._take_page(res, listed, max_listed, resource_type, allowed)
                page_token = res.next_page_token if res.data else None
                if not page_token:
                    break
        return [item for item in items if id_of(item) in allowed]
