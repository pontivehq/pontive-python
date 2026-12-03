"""
The request engine every generated method calls.

One protocol, written once as a generator that yields what it needs (a
request sent, a pause, a token) and receives the answer; :class:`SyncCore`
and :class:`AsyncCore` drive it with a sync or an async client, so retries,
idempotency and errors cannot drift apart between the two.
"""

from __future__ import annotations

import asyncio
import email.utils
import json
import random
import time
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable, Generator, Iterator, Mapping
from dataclasses import dataclass
from typing import Any, Generic, Literal, TypedDict, TypeVar

import httpx

from .._http import USER_AGENT, HttpClients
from .._management import ManagementTokenSource
from ..errors import ConfigurationError
from ._errors import APIConnectionError, APIError

T = TypeVar("T")
Item = TypeVar("Item")

MAX_RETRY_WAIT = 60.0
DEFAULT_TIMEOUT = 60.0


class RequestOptions(TypedDict, total=False):
    """Options for one call."""

    idempotency_key: str
    """
    The call's ``X-Idempotency-Key``. Operations that take one get a random key
    by default, the same across the call's retries; set your own to make a
    call safe to repeat across processes.
    """
    headers: Mapping[str, str]
    """Extra headers."""
    max_retries: int
    """How many times the call is retried; ``0`` turns retries off."""
    timeout: float
    """Seconds each attempt may take."""
    on_response: Callable[[httpx.Response], None]
    """
    Called with every HTTP response the call gets, to read a header such as
    the ``ETag`` an ``if_match`` update needs.
    """


@dataclass(frozen=True)
class Request:
    """One call, as a generated method describes it."""

    method: str
    host: Literal["api", "authz", "ingest", "auth"]
    path: str
    query: Mapping[str, Any] | None = None
    headers: Mapping[str, str | None] | None = None
    body: Any = None
    idempotent: bool = False
    binary: bool = False


@dataclass(frozen=True)
class _Sleep:
    seconds: float


@dataclass(frozen=True)
class _Token:
    pass


@dataclass(frozen=True)
class _Reauth:
    """Drop the cached token; answered with whether a new one can be had."""


_Step = httpx.Request | _Sleep | _Token | _Reauth
_Flow = Generator[_Step, Any, T]


@dataclass
class CoreConfig:
    hosts: Mapping[str, str]
    tokens: ManagementTokenSource
    http: HttpClients
    instance_id: str | None = None
    max_retries: int = 2
    timeout: float = DEFAULT_TIMEOUT
    sleep: Callable[[float], None] = time.sleep
    async_sleep: Callable[[float], Awaitable[None]] = asyncio.sleep


def _query(query: Mapping[str, Any] | None) -> list[tuple[str, str | int | float | bool | None]]:
    out: list[tuple[str, str | int | float | bool | None]] = []
    for key, value in (query or {}).items():
        if value is None:
            continue
        for v in value if isinstance(value, (list, tuple)) else [value]:
            out.append((key, "true" if v is True else "false" if v is False else str(v)))
    return out


def _retryable(status: int, repeatable: bool) -> bool:
    """A 429 was not executed, so it is always retried; a 408 or 5xx only when the call is safe to repeat."""
    if status == 429:
        return True
    return repeatable and status in (408, 500, 502, 503, 504)


def backoff(attempt: int, headers: httpx.Headers | None = None) -> float:
    """Honours Retry-After (seconds or an HTTP date, at most a minute), else 0.5s doubling, at most 8s, with jitter."""
    ra = headers.get("retry-after", "").strip() if headers is not None else ""
    if ra:
        try:
            return min(max(float(ra), 0.0), MAX_RETRY_WAIT)
        except ValueError:
            pass
        try:
            at: float = email.utils.parsedate_to_datetime(ra).timestamp()
            return float(min(max(at - time.time(), 0.0), MAX_RETRY_WAIT))
        except (TypeError, ValueError):
            pass
    base: float = min(0.5 * 2.0**attempt, 8.0)
    return base * (0.75 + random.random() * 0.5)  # noqa: S311 - jitter, not a secret


def _decode(res: httpx.Response, binary: bool) -> Any:
    if binary:
        return res.content
    if res.status_code == 204 or not res.content.strip():
        return None
    try:
        return res.json()
    except ValueError as err:
        raise APIConnectionError(f"pontive: the {res.status_code} response is not JSON") from err


def _flow(config: CoreConfig, req: Request, options: RequestOptions | None) -> _Flow[tuple[Any, httpx.Response]]:
    opts: RequestOptions = options or {}
    retries = max(opts.get("max_retries", config.max_retries), 0)
    idempotency_key = opts.get("idempotency_key") or (str(uuid.uuid4()) if req.idempotent else None)
    # Safe to repeat: the method is, or an idempotency key makes the API answer a repeat from its record.
    repeatable = req.method != "POST" or idempotency_key is not None
    host = config.hosts.get(req.host)
    if not host:
        raise ConfigurationError(
            "pontive: client.me is served on the instance's auth domain: pass issuer or set PONTIVE_ISSUER"
            if req.host == "auth"
            else "pontive: no region: pass region or management_url"
        )
    url = host + req.path
    content = None if req.body is None else json.dumps(req.body, separators=(",", ":")).encode()
    timeout = opts.get("timeout", config.timeout)
    on_response = opts.get("on_response")

    reauthed = False
    attempt = 0
    while True:
        token = yield _Token()
        headers: dict[str, str] = {k: v for k, v in (req.headers or {}).items() if v}
        headers.update(opts.get("headers") or {})
        headers["authorization"] = f"Bearer {token}"
        headers["accept"] = "*/*" if req.binary else "application/json"
        headers["user-agent"] = USER_AGENT
        if content is not None:
            headers["content-type"] = "application/json"
        if idempotency_key:
            headers["x-idempotency-key"] = idempotency_key
        if config.instance_id:
            headers["x-pontive-instance-id"] = config.instance_id
        request = httpx.Request(
            req.method,
            url,
            params=_query(req.query),
            headers=headers,
            content=content,
            extensions={"timeout": _timeout(timeout)},
        )
        try:
            res: httpx.Response = yield request
        except httpx.HTTPError as err:
            if not repeatable or attempt >= retries:
                raise APIConnectionError(f"pontive: {req.method} {req.path}: {err}") from err
            yield _Sleep(backoff(attempt))
            attempt += 1
            continue
        if on_response is not None:
            on_response(res)
        if res.is_success:
            return _decode(res, req.binary), res
        if res.status_code == 401 and not reauthed:
            reauthed = True
            if (yield _Reauth()):
                # A cached client-credentials token the API no longer accepts: exchange again, once.
                continue
        if attempt < retries and _retryable(res.status_code, repeatable):
            yield _Sleep(backoff(attempt, res.headers))
            attempt += 1
            continue
        raise APIError.from_response(res)


def _timeout(seconds: float) -> dict[str, float]:
    return {"connect": seconds, "read": seconds, "write": seconds, "pool": seconds}


class SyncCore:
    """Drives calls with the sync client."""

    def __init__(self, config: CoreConfig) -> None:
        self.config = config

    def send(self, req: Request, options: RequestOptions | None) -> tuple[Any, httpx.Response]:
        flow = _flow(self.config, req, options)
        value: Any = None
        try:
            step = next(flow)
            while True:
                if isinstance(step, httpx.Request):
                    try:
                        value = self.config.http.send(step)
                    except httpx.HTTPError as err:
                        step = flow.throw(err)
                        continue
                elif isinstance(step, _Sleep):
                    self.config.sleep(step.seconds)
                    value = None
                elif isinstance(step, _Token):
                    value = self.config.tokens.get()
                else:
                    value = self.config.tokens.invalidate()
                step = flow.send(value)
        except StopIteration as stop:
            return stop.value  # type: ignore[no-any-return]

    def request(self, req: Request, options: RequestOptions | None) -> Any:
        return self.send(req, options)[0]

    def page(self, kind: Literal["page", "cursor"], req: Request, options: RequestOptions | None) -> SyncPage[Any]:
        body, _ = self.send(req, options)
        return SyncPage(self, kind, req, options, body)


class AsyncCore:
    """Drives calls with the async client."""

    def __init__(self, config: CoreConfig) -> None:
        self.config = config

    async def send(self, req: Request, options: RequestOptions | None) -> tuple[Any, httpx.Response]:
        flow = _flow(self.config, req, options)
        value: Any = None
        try:
            step = next(flow)
            while True:
                if isinstance(step, httpx.Request):
                    try:
                        value = await self.config.http.asend(step)
                    except httpx.HTTPError as err:
                        step = flow.throw(err)
                        continue
                elif isinstance(step, _Sleep):
                    await self.config.async_sleep(step.seconds)
                    value = None
                elif isinstance(step, _Token):
                    value = await self.config.tokens.aget()
                else:
                    value = self.config.tokens.invalidate()
                step = flow.send(value)
        except StopIteration as stop:
            return stop.value  # type: ignore[no-any-return]

    async def request(self, req: Request, options: RequestOptions | None) -> Any:
        return (await self.send(req, options))[0]

    def page(self, kind: Literal["page", "cursor"], req: Request, options: RequestOptions | None) -> AsyncPager[Any]:
        return AsyncPager(self, kind, req, options)


def _items(body: Any) -> list[Any]:
    data = body.get("data") if isinstance(body, dict) else None
    return data if isinstance(data, list) else []


def _next_query(kind: str, req: Request, body: Any) -> dict[str, Any] | None:
    """The query of the page after ``body``, or None when it is the last."""
    if not _items(body) or not isinstance(body, dict):
        return None
    query = dict(req.query or {})
    if kind == "cursor":
        nxt = body.get("next_cursor")
        if not nxt or nxt == query.get("after"):
            return None
        query["after"] = nxt
        return query
    pagination = body.get("pagination") or {}
    page, total = pagination.get("page") or 0, pagination.get("total_pages") or 0
    if page >= total:
        return None
    query["page"] = page + 1
    return query


class SyncPage(Generic[Item]):
    """
    A page of a list. Iterate it for every item from this page on, fetching
    the next pages as it goes; ``data`` is this page's items and ``body`` the
    response as the API sent it.
    """

    def __init__(
        self, core: SyncCore, kind: Literal["page", "cursor"], req: Request, options: RequestOptions | None, body: Any
    ) -> None:
        self._core, self._kind, self._req, self._options = core, kind, req, options
        self.body: dict[str, Any] = body if isinstance(body, dict) else {}
        self.data: list[Item] = _items(body)

    def has_next_page(self) -> bool:
        return _next_query(self._kind, self._req, self.body) is not None

    def next_page(self) -> SyncPage[Item]:
        """The next page; call only when :meth:`has_next_page`."""
        query = _next_query(self._kind, self._req, self.body)
        if query is None:
            raise IndexError("pontive: no page after this one")
        req = Request(**{**self._req.__dict__, "query": query})
        return self._core.page(self._kind, req, self._options)

    def __iter__(self) -> Iterator[Item]:
        page: SyncPage[Item] = self
        while True:
            yield from page.data
            if not page.has_next_page():
                return
            page = page.next_page()


class AsyncPage(Generic[Item]):
    """A page of a list, async: ``async for`` it for every item from this page on."""

    def __init__(
        self, core: AsyncCore, kind: Literal["page", "cursor"], req: Request, options: RequestOptions | None, body: Any
    ) -> None:
        self._core, self._kind, self._req, self._options = core, kind, req, options
        self.body: dict[str, Any] = body if isinstance(body, dict) else {}
        self.data: list[Item] = _items(body)

    def has_next_page(self) -> bool:
        return _next_query(self._kind, self._req, self.body) is not None

    async def next_page(self) -> AsyncPage[Item]:
        """The next page; call only when :meth:`has_next_page`."""
        query = _next_query(self._kind, self._req, self.body)
        if query is None:
            raise IndexError("pontive: no page after this one")
        req = Request(**{**self._req.__dict__, "query": query})
        return await AsyncPager[Item](self._core, self._kind, req, self._options)

    async def __aiter__(self) -> AsyncIterator[Item]:
        page: AsyncPage[Item] = self
        while True:
            for item in page.data:
                yield item
            if not page.has_next_page():
                return
            page = await page.next_page()


class AsyncPager(Generic[Item]):
    """An async list call: ``await`` it for the first :class:`AsyncPage`, or ``async for`` it for every item."""

    def __init__(
        self, core: AsyncCore, kind: Literal["page", "cursor"], req: Request, options: RequestOptions | None
    ) -> None:
        self._core, self._kind, self._req, self._options = core, kind, req, options

    async def _first(self) -> AsyncPage[Item]:
        body, _ = await self._core.send(self._req, self._options)
        return AsyncPage(self._core, self._kind, self._req, self._options, body)

    def __await__(self) -> Generator[Any, None, AsyncPage[Item]]:
        return self._first().__await__()

    async def __aiter__(self) -> AsyncIterator[Item]:
        page = await self._first()
        async for item in page:
            yield item
