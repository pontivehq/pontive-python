"""
``client.authz``: the generated authorization namespace, and ``filter``, a
resource filter for the caller's own copy of its organizations and resources
(pontive-spec 60).
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, TypedDict, cast

import httpx

from ._core import RequestOptions
from ._errors import APIError
from ._generated.namespaces import AsyncAuthz as _GeneratedAsyncAuthz
from ._generated.namespaces import Authz as _GeneratedAuthz
from ._resource_filter import ResourceFilter

if TYPE_CHECKING:
    from ._generated import types as t


class FilterRequest(TypedDict, total=False):
    """``POST /v1/resource-filters``'s request, whose ``action`` may also be the permission alone."""

    subject: t.AuthZENSubject
    action: str | t.AuthZENAction
    resource: t.AuthZENResource
    context: t.ResourceFilterContext


def _body(request: FilterRequest) -> t.ResourceFilterRequest:
    body: dict[str, Any] = dict(request)
    if isinstance(body.get("action"), str):
        body["action"] = {"name": body["action"]}
    return cast("t.ResourceFilterRequest", body)


class _Answer:
    """The call's request options with an ``on_response`` that keeps the last response, then calls the caller's."""

    def __init__(self, options: RequestOptions | None) -> None:
        self.response: httpx.Response | None = None
        self._theirs = (options or {}).get("on_response")
        self.options = cast("RequestOptions", dict(options or {}))
        self.options["on_response"] = self._seen

    def _seen(self, response: httpx.Response) -> None:
        self.response = response
        if self._theirs is not None:
            self._theirs(response)

    def filter(self, answer: t.ResourceFilterResponse) -> ResourceFilter:
        etag = self.response.headers.get("etag") if self.response is not None else None
        return ResourceFilter.from_answer(answer, etag=etag)


class Authz(_GeneratedAuthz):
    """
    ``client.authz``: the generated AuthZEN decisions and searches, and
    :meth:`filter`, a resource filter for your own copy of your organizations
    and resources (pontive-spec 60).
    """

    def filter(
        self,
        request: FilterRequest,
        *,
        previous: ResourceFilter | None = None,
        request_options: RequestOptions | None = None,
    ) -> ResourceFilter:
        """
        Which rows of ``resource.type`` the subject may do ``action`` on, as a
        :class:`~pontive.management.ResourceFilter` to apply to your own copy:
        ``to_sql`` for Postgres, MySQL or SQLite, ``explain`` for a row. A
        filter decides what a list, a search or a retrieval shows; opening,
        changing, deleting, sharing or exporting a row, and any tool an agent
        calls on one, takes a live check::

            f = client.authz.filter(
                {"subject": {"type": "user", "id": user_id}, "action": "doc:read", "resource": {"type": "doc"}}
            )
            select, where, params = f.to_sql(
                dialect="postgres",
                paramstyle="format",
                columns={"id": "d.id", "organization": "d.org_id", "ancestors": "d.ancestor_ids"},
            )

        :param request: ``subject``, ``action`` (the permission, or ``{"name": …}``), ``resource`` and
            ``context``, as ``create_resource_filter`` takes them.
        :param previous: The filter this one replaces, kept up to its answer's ``max-age``. Its ``ETag`` is
            sent as ``If-None-Match``; an unchanged answer, ``304``, returns ``previous`` itself.

        An answer this SDK cannot read raises
        :class:`~pontive.management.ResourceFilterError`; the API's refusals
        raise as every call's do.
        """
        answer = _Answer(request_options)
        try:
            body = self.create_resource_filter(
                _body(request),
                if_none_match=previous.etag if previous is not None else None,
                request_options=answer.options,
            )
        except APIError as err:
            if previous is not None and err.status == 304:
                return previous
            raise
        return answer.filter(body)


class AsyncAuthz(_GeneratedAsyncAuthz):
    """``client.authz`` on :class:`~pontive.management.AsyncPontive`: as :class:`Authz`, awaited."""

    async def filter(
        self,
        request: FilterRequest,
        *,
        previous: ResourceFilter | None = None,
        request_options: RequestOptions | None = None,
    ) -> ResourceFilter:
        """As :meth:`Authz.filter`."""
        answer = _Answer(request_options)
        try:
            body = await self.create_resource_filter(
                _body(request),
                if_none_match=previous.etag if previous is not None else None,
                request_options=answer.options,
            )
        except APIError as err:
            if previous is not None and err.status == 304:
                return previous
            raise
        return answer.filter(body)
