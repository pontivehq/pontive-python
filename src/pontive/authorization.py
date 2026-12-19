"""
Authorization checks against Pontive for a verified principal, asked of the
authz host in the OpenID AuthZEN Authorization API 1.0's shapes
(``POST /access/v1/evaluation``, ``/access/v1/evaluations``,
``/access/v1/search/resource``), as ``@pontive/server/authorization`` does.

Pass the :class:`~pontive.Principal` the resource server verified, never an id
you took from it. For a delegated principal (an agent acting for a user) the
client sends the raw token, and Pontive answers for the intersection of the
user and the agent. Checking by ``principal.sub`` would answer for the user
alone, wider than the agent may act; this client never does that. A check by
token names the API the token was verified for, ``principal.audience``, as
``subject.properties.audience``, so Pontive refuses a token minted for another
API of the instance too (pontive-spec 58 §12 finding 2).

**Scopes.** Pontive does not interpret scopes in a check. Pass ``scopes`` and
the answer is allowed only when the token was granted every one of them. They
are tested first, against the verified token, so a call without them asks
nothing, and never makes or spends an approval (pontive-spec 56 D7).

**Approvals** (pontive-spec 51). An allowed action an approval rule gates for
the caller answers "approval required": :meth:`AuthorizationClient.check`
raises :class:`~pontive.ApprovalRequiredError`, a batch answers it per item,
and a listing's rows carry ``approval_required``. Pass ``approval=`` when the
server is about to act (an action check): only then is a request created, or
an approval spent.
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal, TypeVar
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
from .approval import ApprovalContext, approval_error_of
from .errors import (
    ApprovalRequiredError,
    ApprovalUnavailableError,
    AuthorizationError,
    ConfigurationError,
    ListingTooLargeError,
    PontiveError,
)
from .resource_server import Principal

__all__ = [
    "DEFAULT_FILTER_THRESHOLD",
    "DEFAULT_MAX_LISTED",
    "MAX_BATCH_ITEMS",
    "SYS_API",
    "AccessibleResourcePage",
    "AuthorizationClient",
    "CheckDecision",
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
#: The resource type a tool gate's check names, with the API's id (pontive-spec 51 §10.2).
SYS_API = "sys_api"

#: What ``filter_accessible`` does with an item whose access needs a person's approval.
OnApproval = Literal["raise", "exclude", "include"]

T = TypeVar("T")

_logger = logging.getLogger("pontive")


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
class CheckDecision:
    """
    One batch answer. Truthy only when allowed: an item that needs approval
    is falsy, with :attr:`approval` saying so (call its ``raise`` yourself, or
    send its URL on).
    """

    allowed: bool
    #: Set when the check would allow the item once a person approves (pontive-spec 51 §7.1).
    approval: ApprovalRequiredError | None = None

    def __bool__(self) -> bool:
        return self.allowed


@dataclass(frozen=True)
class AccessibleResourcePage:
    #: One dict per resource: ``id``, ``resource_type``, ``name``, ``roles`` and the rest the search returned.
    #: ``approval_required`` is True on a row a rule gates for this caller (pontive-spec 51 §7.1).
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


def _subject(principal: Principal, by_token: bool = False) -> dict[str, Any]:
    # The token for a delegated principal, which Pontive evaluates as the
    # (user, agent) pair; the principal by its kind and id otherwise. An
    # action check always goes by token: a third-party client's call is gated
    # only when Pontive sees its token (pontive-spec 51 §5.1). A token goes
    # with the API's identifier it was verified for, so Pontive refuses a
    # token minted for another API too (pontive-spec 58 §12 finding 2).
    if by_token or principal.is_delegated:
        subject: dict[str, Any] = {"type": "token", "id": principal.token}
        if principal.audience:
            subject["properties"] = {"audience": principal.audience}
        return subject
    return {"type": principal.kind, "id": principal.sub}


def _unavailable(err: Exception, action: str) -> ApprovalUnavailableError | None:
    """
    An action check Pontive could not answer, as ``approval_unavailable``:
    the credential refused (401, 403), the authz host down (5xx) or
    unreachable, the credential exchange failed, or an answer that is not
    JSON. Failing closed: the gated action is never allowed.
    """
    if isinstance(err, ApprovalRequiredError):
        return None
    if isinstance(err, AuthorizationError):
        if err.status not in (401, 403) and err.status < 500:
            return None
    elif not isinstance(err, (PontiveError, httpx.HTTPError)):
        return None
    return approval_unavailable(err, action)


def approval_unavailable(err: Exception, action: str) -> ApprovalUnavailableError:
    """
    ``approval_unavailable`` for a gated action Pontive could not be asked
    about. ``err`` is logged, and is the error's cause: its text is never in
    the message, which a caller may be shown.
    """
    _logger.warning("[pontive] the action check for %s could not be made", action, exc_info=err)
    status = getattr(err, "status", None)
    code = getattr(err, "code", None)
    answered = f" (it answered {status}{' ' + code if isinstance(code, str) and code else ''})" if status else ""
    return ApprovalUnavailableError(
        f"{action} needs a person's approval, and Pontive could not be asked{answered}", permission=action
    )


def _decision(
    answer: Any, principal: Principal, scopes: Sequence[str] | None, permission: str, resource: ResourceRef | None
) -> CheckDecision:
    answer = answer if isinstance(answer, dict) else {}
    if not _has_scopes(_granted_scopes(principal, _echoed(answer.get("context"))), scopes):
        # Without the scopes the caller could not do it anyway: nothing to approve.
        return CheckDecision(False)
    if answer.get("decision") is True:
        return CheckDecision(True)
    return CheckDecision(False, approval_error_of(answer, permission, resource))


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
        self,
        principal: Principal,
        permission: str,
        resource: ResourceRef,
        scopes: Sequence[str] | None,
        approval: ApprovalContext | None,
        token: str,
        context: Mapping[str, Any] | None = None,
    ) -> Flow[bool]:
        if not _has_scopes(principal.scopes, scopes):
            # The scope conjunct first: without the scopes nothing is allowed, approved or not.
            return False
        body: dict[str, Any] = {
            "subject": _subject(principal, by_token=approval is not None),
            **_evaluation(CheckItem(permission, resource)),
        }
        ctx = {**(context or {}), **(approval.context() if approval is not None else {})}
        if ctx:
            body["context"] = ctx
        res = yield from self._post("/evaluation", body, token)
        decision = _decision(res, principal, scopes, permission, None if resource.type == SYS_API else resource)
        if decision.approval is not None:
            raise decision.approval
        return decision.allowed

    def _check_batch_flow(
        self, principal: Principal, items: Sequence[CheckItem], scopes: Sequence[str] | None, token: str
    ) -> Flow[list[CheckDecision]]:
        if not _has_scopes(principal.scopes, scopes):
            return [CheckDecision(False) for _ in items]
        out: list[CheckDecision] = []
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
            for item, r in zip(chunk, results, strict=True):
                out.append(_decision(r, principal, scopes, item.permission, item.resource))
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
            row = {"roles": [], "name": "", **props, "id": r["id"], "resource_type": r.get("type") or resource_type}
            row["approval_required"] = props.get("approval_required") is True or r.get("approval_required") is True
            data.append(row)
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
        self,
        principal: Principal,
        permission: str,
        resource: ResourceRef,
        *,
        scopes: Sequence[str] | None = None,
        approval: ApprovalContext | None = None,
    ) -> bool:
        """
        Whether the principal holds ``permission`` on ``resource``. A denial is
        ``False``; a refusal raises :class:`~pontive.AuthorizationError`.

        An allowed action an approval rule gates raises
        :class:`~pontive.ApprovalRequiredError`, with the approval request when
        there is one. Pass ``approval`` (an :class:`~pontive.ApprovalContext`,
        possibly empty) when about to act: that action check is made by token,
        creates the request the first time, and spends an approval once one
        is given. Retry it the same way; the binding finds the request.

        An action check Pontive cannot answer (its credential refused, the
        host down or unreachable) raises
        :class:`~pontive.ApprovalUnavailableError`: never allowed.
        """
        try:
            flow = self._check_flow(principal, permission, resource, scopes, approval, self._token.get())
            return run(flow, self._http)
        except Exception as err:
            failed = _unavailable(err, permission) if approval is not None else None
            if failed is not None:
                raise failed from err
            raise

    def check_api_scope(
        self,
        principal: Principal,
        scope: str,
        *,
        api_id: str,
        tool: str | None = None,
        approval: ApprovalContext | None = None,
    ) -> bool:
        """
        A tool gate's action check (pontive-spec 51 §10.2): the principal's
        token, the scope as the action, ``sys_api`` with the API's id as the
        resource. Pontive evaluates only the scope's approval rules, so it
        answers allowed, or raises :class:`~pontive.ApprovalRequiredError`;
        :class:`~pontive.ApprovalUnavailableError` when it cannot be asked.
        """
        try:
            flow = self._check_flow(
                principal,
                scope,
                ResourceRef(SYS_API, api_id),
                None,
                approval if approval is not None else ApprovalContext(),
                self._token.get(),
                {"tool": tool} if tool else None,
            )
            return run(flow, self._http)
        except Exception as err:
            failed = _unavailable(err, scope)
            if failed is not None:
                raise failed from err
            raise

    def check_batch(
        self, principal: Principal, items: Sequence[CheckItem], *, scopes: Sequence[str] | None = None
    ) -> list[CheckDecision]:
        """
        One answer per item, in order, truthy when allowed. Sent 100
        evaluations per request. An item that needs approval is falsy with its
        :attr:`CheckDecision.approval`; a batch never creates or spends a request.
        """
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
        A delegated principal's listing needs ``permission``. A row a rule
        gates for this caller has ``approval_required`` True; a listing never
        creates a request.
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
        on_approval: OnApproval = "exclude",
    ) -> list[T]:
        """
        The items the principal may access, in their order: a retrieval set
        filtered to what the principal holds ``permission`` on. Items sharing
        an id are checked once and kept or dropped together; an item without
        one is excluded. Up to ``threshold`` distinct ids are checked by batch;
        above it the principal's reach is listed (``math.inf`` always checks,
        ``0`` always lists).

        An item whose access needs a person's approval is left out
        (``on_approval="exclude"``, the default), kept (``"include"``, for a
        later action check), or raises :class:`~pontive.ApprovalRequiredError`
        for the first such item (``"raise"``). Filtering never creates a
        request, so the error carries none.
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
            allowed = self._allowed_ids(ids, answers, on_approval)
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
                listed = self._take_page(res, listed, max_listed, resource_type, permission, on_approval, allowed)
                page_token = res.next_page_token if res.data else None
                if not page_token:
                    break
        return [item for item in items if id_of(item) in allowed]

    @staticmethod
    def _allowed_ids(ids: Sequence[str], answers: Sequence[CheckDecision], on_approval: OnApproval) -> set[str]:
        allowed: set[str] = set()
        for i, answer in zip(ids, answers, strict=True):
            if answer.approval is not None:
                if on_approval == "raise":
                    raise answer.approval
                if on_approval == "include":
                    allowed.add(i)
            elif answer:
                allowed.add(i)
        return allowed

    @staticmethod
    def _take_page(
        res: AccessibleResourcePage,
        listed: int,
        max_listed: int,
        resource_type: str,
        permission: str,
        on_approval: OnApproval,
        allowed: set[str],
    ) -> int:
        if res.total is not None and res.total > max_listed:
            raise ListingTooLargeError(resource_type, max_listed)
        listed += len(res.data)
        if listed > max_listed:
            raise ListingTooLargeError(resource_type, max_listed)
        for r in res.data:
            # An ancestor listed only because something below it is reachable grants nothing.
            if r.get("via_descendant"):
                continue
            if r.get("approval_required"):
                if on_approval == "raise":
                    raise ApprovalRequiredError(permission=permission, resource=ResourceRef(resource_type, r["id"]))
                if on_approval == "exclude":
                    continue
            allowed.add(r["id"])
        return listed

    # --- async ------------------------------------------------------------------------

    async def acheck(
        self,
        principal: Principal,
        permission: str,
        resource: ResourceRef,
        *,
        scopes: Sequence[str] | None = None,
        approval: ApprovalContext | None = None,
    ) -> bool:
        """:meth:`check`, async."""
        try:
            token = await self._token.aget()
            return await arun(self._check_flow(principal, permission, resource, scopes, approval, token), self._http)
        except Exception as err:
            failed = _unavailable(err, permission) if approval is not None else None
            if failed is not None:
                raise failed from err
            raise

    async def acheck_api_scope(
        self,
        principal: Principal,
        scope: str,
        *,
        api_id: str,
        tool: str | None = None,
        approval: ApprovalContext | None = None,
    ) -> bool:
        """:meth:`check_api_scope`, async."""
        try:
            token = await self._token.aget()
            flow = self._check_flow(
                principal,
                scope,
                ResourceRef(SYS_API, api_id),
                None,
                approval if approval is not None else ApprovalContext(),
                token,
                {"tool": tool} if tool else None,
            )
            return await arun(flow, self._http)
        except Exception as err:
            failed = _unavailable(err, scope)
            if failed is not None:
                raise failed from err
            raise

    async def acheck_batch(
        self, principal: Principal, items: Sequence[CheckItem], *, scopes: Sequence[str] | None = None
    ) -> list[CheckDecision]:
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
        on_approval: OnApproval = "exclude",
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
            allowed = self._allowed_ids(ids, answers, on_approval)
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
                listed = self._take_page(res, listed, max_listed, resource_type, permission, on_approval, allowed)
                page_token = res.next_page_token if res.data else None
                if not page_token:
                    break
        return [item for item in items if id_of(item) in allowed]
