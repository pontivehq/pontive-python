"""
HTTP for the SDK's own calls: discovery, keys, the token endpoint, AuthZEN,
and the requests it forwards for the browser.

The protocol logic is written once, as generators that yield the
``httpx.Request`` they need sent and receive its ``httpx.Response``;
:func:`run` and :func:`arun` drive them with a sync or an async client. So the
sync and async APIs cannot drift apart.
"""

from __future__ import annotations

import asyncio
import contextlib
import threading
from collections.abc import Awaitable, Callable, Generator
from concurrent.futures import Future
from typing import Any, Generic, TypeVar

import httpx

from ._util import now, sha256_hex
from ._version import __version__
from .errors import PontiveError

T = TypeVar("T")

#: A protocol step: yields requests, receives responses, returns T.
Flow = Generator[httpx.Request, httpx.Response, T]

USER_AGENT = f"pontive-python/{__version__}"
DEFAULT_TIMEOUT = 10.0


#: Marks a request the SDK forwards for the browser (the auth server's frontend API).
_FORWARDED = "pontive.forwarded"


def request(method: str, url: str, **kwargs: Any) -> httpx.Request:
    headers = {"user-agent": USER_AGENT, "accept": "application/json", **kwargs.pop("headers", {})}
    return httpx.Request(method, url, headers=headers, **kwargs)


def forwarded_request(method: str, url: str, *, headers: httpx.Headers, content: bytes | None) -> httpx.Request:
    """
    A request forwarded for the browser: sent with exactly the headers given
    (the browser's, never the SDK's own), without the client's auth, and with
    a redirect answered back rather than followed, whatever the app's client
    is set to do.
    """
    return httpx.Request(method, url, headers=headers, content=content, extensions={_FORWARDED: True})


def _forget_cookies(client: httpx.Client | httpx.AsyncClient, response: httpx.Response) -> None:
    """
    Takes out of the client's cookie jar what a forwarded response set. httpx
    keeps every cookie a response sets, and these are the browser's, its
    sign-in flow's: the app's client must neither hold one user's nor send it
    on with a request of its own.
    """
    names = {c.split("=", 1)[0].strip() for c in response.headers.get_list("set-cookie")}
    if not names:
        return
    jar = client.cookies.jar
    # CookieJar locks its writes but not iteration; hold its lock over both.
    with getattr(jar, "_cookies_lock", None) or contextlib.nullcontext():
        for cookie in [c for c in jar if c.name in names]:
            jar.clear(cookie.domain, cookie.path, cookie.name)


def json_body(response: httpx.Response, what: str) -> Any:
    try:
        return response.json()
    except ValueError as err:
        raise PontiveError(f"{what}: the response is not JSON") from err


class HttpClients:
    """
    The app's clients, or the SDK's own. A sync client is shared (httpx's is
    thread-safe); without an async client each async call opens one, since an
    ``AsyncClient`` belongs to the event loop it was first used on. Pass
    ``async_http_client`` to reuse connections.
    """

    def __init__(self, http_client: httpx.Client | None, async_http_client: httpx.AsyncClient | None) -> None:
        self._sync = http_client
        self._async = async_http_client
        self._lock = threading.Lock()

    def send(self, req: httpx.Request) -> httpx.Response:
        if self._sync is None:
            with self._lock:
                if self._sync is None:
                    self._sync = httpx.Client(timeout=DEFAULT_TIMEOUT)
        if not req.extensions.get(_FORWARDED):
            return self._sync.send(req)
        res = self._sync.send(req, follow_redirects=False, auth=None)
        _forget_cookies(self._sync, res)
        return res

    async def asend(self, req: httpx.Request) -> httpx.Response:
        if self._async is not None:
            return await self._asend(self._async, req)
        async with httpx.AsyncClient(timeout=DEFAULT_TIMEOUT) as client:
            return await self._asend(client, req)

    @staticmethod
    async def _asend(client: httpx.AsyncClient, req: httpx.Request) -> httpx.Response:
        if not req.extensions.get(_FORWARDED):
            return await client.send(req)
        res = await client.send(req, follow_redirects=False, auth=None)
        _forget_cookies(client, res)
        return res


def run(flow: Flow[T], http: HttpClients) -> T:
    """Drives a flow with the sync client. A transport error is raised inside the flow, where it may be handled."""
    try:
        req = next(flow)
        while True:
            try:
                res = http.send(req)
            except httpx.HTTPError as err:
                req = flow.throw(err)
                continue
            req = flow.send(res)
    except StopIteration as stop:
        return stop.value  # type: ignore[no-any-return]


async def arun(flow: Flow[T], http: HttpClients) -> T:
    """Drives a flow with the async client, as :func:`run` does."""
    try:
        req = next(flow)
        while True:
            try:
                res = await http.asend(req)
            except httpx.HTTPError as err:
                req = flow.throw(err)
                continue
            req = flow.send(res)
    except StopIteration as stop:
        return stop.value  # type: ignore[no-any-return]


#: How long a refresh's result is handed to late arrivals. Matches the issuer's grace window.
RECENT_RESULT_SECONDS = 30.0


class RefreshCoordinator(Generic[T]):
    """
    One refresh per session, however many requests ask for it.

    With rotation on, every refresh spends the token it presents. A page that
    fires several requests the moment its access token expires would otherwise
    refresh once per request, and every request after the first would present
    a token the first had already spent, which the issuer reads as theft.

    Two layers, in this process:

    - In flight: requests for the same refresh token share one call (threads
      wait on the first; coroutines on one event loop await one task).
    - Recently done: a request that arrives a moment later still holding the
      old cookie is handed the same result rather than spending the old token
      again.

    Across processes the issuer's reuse grace window covers the same race.
    Keys are the token's SHA-256, so the maps never hold a live credential.
    """

    def __init__(self, recent_seconds: float = RECENT_RESULT_SECONDS) -> None:
        self._recent_seconds = recent_seconds
        self._lock = threading.Lock()
        self._recent: dict[str, tuple[float, T]] = {}
        self._threads: dict[str, Future[T]] = {}
        self._tasks: dict[str, asyncio.Task[T]] = {}

    def _sweep(self) -> None:
        cutoff = now() - self._recent_seconds
        for key in [k for k, (at, _) in self._recent.items() if at < cutoff]:
            del self._recent[key]

    def run(self, refresh_token: str, refresh: Callable[[], T]) -> T:
        key = sha256_hex(refresh_token)
        with self._lock:
            self._sweep()
            if key in self._recent:
                return self._recent[key][1]
            pending = self._threads.get(key)
            owner = pending is None
            if pending is None:
                pending = Future()
                self._threads[key] = pending
        if not owner:
            return pending.result()
        try:
            result = refresh()
        except BaseException as err:
            with self._lock:
                self._threads.pop(key, None)
            pending.set_exception(err)
            raise
        with self._lock:
            self._recent[key] = (now(), result)
            self._threads.pop(key, None)
        pending.set_result(result)
        return result

    async def arun(self, refresh_token: str, refresh: Callable[[], Awaitable[T]]) -> T:
        key = sha256_hex(refresh_token)
        loop = asyncio.get_running_loop()
        with self._lock:
            self._sweep()
            if key in self._recent:
                return self._recent[key][1]
            task = self._tasks.get(key)
            if task is None or task.done() or task.get_loop() is not loop:
                task = loop.create_task(self._complete(key, refresh))
                self._tasks[key] = task
        return await asyncio.shield(task)

    async def _complete(self, key: str, refresh: Callable[[], Awaitable[T]]) -> T:
        try:
            result = await refresh()
        finally:
            with self._lock:
                self._tasks.pop(key, None)
        with self._lock:
            self._recent[key] = (now(), result)
        return result
