"""
The metered transports (pontive-spec 57 §7.3), for ``httpx`` and for
``httpx2``, the fork the current ``anthropic`` and ``openai`` packages are
built on. The two share their API, so each class is made once per module.

A transport passes every request through to the one it wraps. A metered one
(:func:`.wire.read`) made under a binding is held first; its answer's body is
handed back untouched as it arrives, read on the way for its usage, and once
it ends the hold is settled, or released, off the response path.
"""

from __future__ import annotations

import hashlib
import json
import logging
import math
import threading
import uuid
from collections.abc import AsyncIterator, Callable, Iterator
from types import ModuleType
from typing import Any

from ..errors import ConfigurationError, UnmeteredCallError
from . import engine, wire
from .context import AsyncBound, Bound, SyncBound, current

_logger = logging.getLogger("pontive")

#: The request headers a count does not copy from its call.
_NOT_COPIED = frozenset(
    {
        "host",
        "content-length",
        "content-type",
        "transfer-encoding",
        "accept",
        "accept-encoding",
        "idempotency-key",
        "x-stainless-retry-count",
        "x-stainless-timeout",
    }
)
#: Seconds a count may take: it is on the blocking path, so it gives up early and the estimate stands.
COUNT_TIMEOUT = {"connect": 5.0, "read": 10.0, "write": 10.0, "pool": 5.0}

_warned: set[str] = set()
_warned_lock = threading.Lock()

#: Why an LLM call outside any binding is not metered.
UNBOUND = "it was made outside pontive.ai's binding: bind one with client.ai.from_token(principal).bind(...)"


def _new_id() -> str:
    return f"llm_{uuid.uuid4()}"


def _warn_once(key: str, message: str, *args: object) -> None:
    """Logs a warning once per process for each ``key``."""
    with _warned_lock:
        if key in _warned or len(_warned) >= 10_000:
            return
        _warned.add(key)
    _logger.warning(message, *args)


def _unmetered(request: Any, why: str, strict: bool) -> None:
    """A request on a metered path that cannot be metered: refused when ``strict``, else sent with a warning."""
    url = f"{request.url.scheme}://{request.url.host}{request.url.path}"
    if strict:
        raise engine.provider_safe(UnmeteredCallError(why, url))
    _warn_once(f"unmetered:{why}", "[pontive] an LLM call to %s was sent unmetered: %s", url, why)


def _fingerprint(request: Any, content: bytes) -> str:
    """A call's method, URL and body, which its retry repeats."""
    digest = hashlib.sha256()
    for part in (request.method, str(request.url)):
        digest.update(part.encode())
        digest.update(b"\0")
    digest.update(content)
    return digest.hexdigest()


def _request_id(response: Any) -> str | None:
    value = response.headers.get("request-id") or response.headers.get("x-request-id")
    return value if isinstance(value, str) and value else None


class _Prepared:
    """A metered request, read: the call, its binding, its attempt, and the request to send."""

    def __init__(self, module: ModuleType, request: Any, content: bytes, bound: Bound, call: wire.Call) -> None:
        self.call = call
        self.bound = bound
        fingerprint = _fingerprint(request, content)
        self.attempt = bound.attempts.take(fingerprint, str(request.url), call.body, _new_id)
        self.countable = engine.countable(call)
        if call.rewritten:
            headers = [(k, v) for k, v in request.headers.multi_items() if k.lower() != "content-length"]
            request = module.Request(
                request.method,
                request.url,
                headers=headers,
                content=wire.encode(call.body),
                extensions=request.extensions,
            )
        # Only encodings the transport can read as they pass.
        request.headers["accept-encoding"] = "gzip, deflate"
        self.request = request

    def decide(self) -> Any:
        return engine.decide(
            self.call,
            self.bound.options,
            self.bound.payer,
            self.attempt.transaction_id,
            countable=self.countable,
            learn=self.bound.learn,
            proceeds=self.bound.proceeds,
        )

    def count_request(self, module: ModuleType) -> Any:
        call = self.call
        assert call.count_url is not None
        assert call.count_body is not None
        headers = [(k, v) for k, v in self.request.headers.multi_items() if k.lower() not in _NOT_COPIED]
        req = module.Request(
            "POST",
            call.count_url,
            headers=headers,
            content=wire.encode(call.count_body),
            extensions={"timeout": dict(COUNT_TIMEOUT)},
        )
        req.headers["content-type"] = "application/json"
        req.headers["accept"] = "application/json"
        req.headers["accept-encoding"] = "gzip, deflate"
        return req

    def counted(self, status: int, body: bytes) -> int | None:
        """A count endpoint's answer: the count, or None; a ``404`` or ``405`` remembered for the process."""
        if status in (404, 405):
            assert self.call.count_url is not None
            engine.count_refused(self.call.count_url)
            return None
        if not 200 <= status < 300:
            return None
        try:
            parsed = json.loads(body)
        except ValueError:
            return None
        tokens = parsed.get("input_tokens") if isinstance(parsed, dict) else None
        if isinstance(tokens, (int, float)) and not isinstance(tokens, bool) and 0 <= tokens < float("inf"):
            return max(1, math.ceil(tokens))
        return None

    def apply(self, effect: engine.Effect) -> None:
        """The effects sent off the response path."""
        if isinstance(effect, engine.Release):
            self.bound.release(self.attempt, effect.hold_id, effect.expires_at)
        elif isinstance(effect, engine.ReleaseTransaction):
            # A hold whose answer was lost: a retry takes {id}-r{n} until its release lands.
            self.attempt.failed()
            self.bound.release_transaction(self.attempt)

    def proceeding(self, plan: engine.Plan) -> None:
        if plan.sink == "closed":
            _warn_once(
                f"closed:{plan.transaction_id}",
                "[pontive] transaction %s was already settled or expired; the call is sent and not paid again",
                plan.transaction_id,
            )

    def failed(self, plan: engine.Plan) -> None:
        """The provider did not answer with a 2xx: the hold is released, and a retry told apart."""
        try:
            self.attempt.failed()
            if plan.sink == "hold":
                assert plan.hold_id is not None
                self.bound.release(self.attempt, plan.hold_id, plan.expires_at)
            elif plan.sink == "late":
                # A hold may have landed before billing stopped answering.
                self.bound.release_transaction(self.attempt)
            else:
                self.attempt.released()
        except Exception:
            _logger.exception("[pontive] the hold of transaction %s was not released", plan.transaction_id)

    def finished(self, plan: engine.Plan, seen: wire.Observation, request_id: str | None) -> None:
        """The answer ended, read or cut short: settle from its usage, off the response path."""
        try:
            if plan.sink == "closed":
                return
            lines = engine.settle_lines(self.call, self.bound.options, plan, seen, request_id)
            if plan.sink == "late":
                if lines:
                    self.bound.write_late(self.attempt, plan.lines, lines)
                else:
                    self.bound.release_transaction(self.attempt)
            elif lines:
                assert plan.hold_id is not None
                self.bound.settle(self.attempt, plan.hold_id, plan.expires_at, lines)
            else:
                assert plan.hold_id is not None
                self.bound.release(self.attempt, plan.hold_id, plan.expires_at)
        except Exception:
            _logger.exception("[pontive] the hold of transaction %s was not settled", plan.transaction_id)


def _metered(request: Any, strict: bool, asynchronous: bool) -> Bound | None:
    """The binding a request is metered under; None to pass it through."""
    if wire.kind_of(request.url.path) is None or request.method != "POST":
        return None
    bound = current.get()
    if bound is None:
        _unmetered(request, UNBOUND, strict)
        return None
    if bound.asynchronous != asynchronous:
        kind = "an async" if asynchronous else "a sync"
        wanted = "AsyncPontive" if asynchronous else "Pontive"
        raise engine.provider_safe(
            ConfigurationError(f"pontive: {kind} client's LLM call is bound with {wanted}().ai, not this binding")
        )
    return bound


def _reader(call: wire.Call, response: Any) -> wire.Reader:
    return wire.Reader(call.kind, response.headers.get("content-type"), response.headers.get("content-encoding"))


def _preloaded(response: Any) -> bytes | None:
    """A response built with its body already read, such as a test's: its bytes, decoded."""
    return response.content if hasattr(response, "_content") else None


_classes: dict[str, tuple[type, type]] = {}


def classes(module: ModuleType) -> tuple[type, type]:
    """The sync and async metered transports of ``httpx`` or ``httpx2``."""
    made = _classes.get(module.__name__)
    if made is None:
        made = _classes[module.__name__] = _make(module)
    return made


def _make(module: ModuleType) -> tuple[type, type]:
    class _Observed(module.SyncByteStream):  # type: ignore[name-defined,misc]
        def __init__(self, inner: Any, reader: wire.Reader, done: Callable[[wire.Observation], None]) -> None:
            self._inner = inner
            self._reader = reader
            self._done: Callable[[wire.Observation], None] | None = done
            self._complete = False

        def __iter__(self) -> Iterator[bytes]:
            for chunk in self._inner:
                self._reader.feed(chunk)
                yield chunk
            self._complete = True

        def close(self) -> None:
            try:
                self._inner.close()
            finally:
                self._end()

        def _end(self) -> None:
            done, self._done = self._done, None
            if done is not None:
                done(self._reader.end() if self._complete else self._reader.seen)

    class _AsyncObserved(module.AsyncByteStream):  # type: ignore[name-defined,misc]
        def __init__(self, inner: Any, reader: wire.Reader, done: Callable[[wire.Observation], None]) -> None:
            self._inner = inner
            self._reader = reader
            self._done: Callable[[wire.Observation], None] | None = done
            self._complete = False

        async def __aiter__(self) -> AsyncIterator[bytes]:
            async for chunk in self._inner:
                self._reader.feed(chunk)
                yield chunk
            self._complete = True

        async def aclose(self) -> None:
            try:
                await self._inner.aclose()
            finally:
                done, self._done = self._done, None
                if done is not None:
                    done(self._reader.end() if self._complete else self._reader.seen)

    def _read_whole(prepared: _Prepared, plan: engine.Plan, response: Any, body: bytes) -> None:
        reader = wire.Reader(prepared.call.kind, response.headers.get("content-type"), None)
        reader.feed(body)
        prepared.finished(plan, reader.end(), _request_id(response))

    class MeteredTransport(module.BaseTransport):  # type: ignore[name-defined,misc]
        """
        A transport that meters LLM calls made under ``pontive.ai``'s
        binding, and passes every other request to ``inner`` as it is.
        """

        def __init__(self, inner: Any = None, *, strict: bool = False) -> None:
            self.inner = inner if inner is not None else module.HTTPTransport()
            self.strict = strict

        def handle_request(self, request: Any) -> Any:
            bound = _metered(request, self.strict, asynchronous=False)
            if bound is None:
                return self.inner.handle_request(request)
            content = request.read()
            call = wire.read(str(request.url), content, bound.options.default_max_output_tokens)
            if isinstance(call, str):
                _unmetered(request, call, self.strict)
                call = None
            if call is None:
                return self.inner.handle_request(request)
            try:
                prepared = _Prepared(module, request, content, bound, call)
            except Exception as err:
                raise engine.provider_safe(err)  # noqa: B904 — a transaction_id refused, as raised
            plan = self._decide(prepared, bound)  # type: ignore[arg-type]
            prepared.proceeding(plan)
            try:
                response = self.inner.handle_request(prepared.request)
            except BaseException:
                prepared.failed(plan)
                raise
            if not 200 <= response.status_code < 300:
                prepared.failed(plan)
                return response
            prepared.attempt.succeeded()
            body = _preloaded(response)
            if body is not None:
                _read_whole(prepared, plan, response, body)
                return response
            rid = _request_id(response)
            response.stream = _Observed(
                response.stream, _reader(call, response), lambda seen: prepared.finished(plan, seen, rid)
            )
            return response

        def _decide(self, prepared: _Prepared, bound: SyncBound) -> engine.Plan:
            flow = prepared.decide()
            value: Any = None
            error: BaseException | None = None
            while True:
                try:
                    effect = flow.throw(error) if error is not None else flow.send(value)
                except StopIteration as stop:
                    plan: engine.Plan = stop.value
                    return plan
                except Exception as err:
                    raise engine.provider_safe(err)  # noqa: B904 — the error as the engine raised it
                value, error = None, None
                try:
                    if isinstance(effect, engine.Hold):
                        value = bound.hold(effect.body)
                    elif isinstance(effect, engine.Count):
                        value = self._count(prepared)
                    elif isinstance(effect, engine.Sleep):
                        bound.sleep(effect.seconds)
                    else:
                        prepared.apply(effect)
                except Exception as err:
                    error = err

        def _count(self, prepared: _Prepared) -> int | None:
            try:
                response = self.inner.handle_request(prepared.count_request(module))
                try:
                    body = response.read()
                finally:
                    response.close()
                return prepared.counted(response.status_code, body)
            except Exception:
                return None  # a count that fails leaves the estimate

        def close(self) -> None:
            self.inner.close()

    class AsyncMeteredTransport(module.AsyncBaseTransport):  # type: ignore[name-defined,misc]
        """:class:`MeteredTransport` for an async client."""

        def __init__(self, inner: Any = None, *, strict: bool = False) -> None:
            self.inner = inner if inner is not None else module.AsyncHTTPTransport()
            self.strict = strict

        async def handle_async_request(self, request: Any) -> Any:
            bound = _metered(request, self.strict, asynchronous=True)
            if bound is None:
                return await self.inner.handle_async_request(request)
            content = await request.aread()
            call = wire.read(str(request.url), content, bound.options.default_max_output_tokens)
            if isinstance(call, str):
                _unmetered(request, call, self.strict)
                call = None
            if call is None:
                return await self.inner.handle_async_request(request)
            try:
                prepared = _Prepared(module, request, content, bound, call)
            except Exception as err:
                raise engine.provider_safe(err)  # noqa: B904 — a transaction_id refused, as raised
            plan = await self._decide(prepared, bound)  # type: ignore[arg-type]
            prepared.proceeding(plan)
            try:
                response = await self.inner.handle_async_request(prepared.request)
            except BaseException:
                prepared.failed(plan)
                raise
            if not 200 <= response.status_code < 300:
                prepared.failed(plan)
                return response
            prepared.attempt.succeeded()
            body = _preloaded(response)
            if body is not None:
                _read_whole(prepared, plan, response, body)
                return response
            rid = _request_id(response)
            response.stream = _AsyncObserved(
                response.stream, _reader(call, response), lambda seen: prepared.finished(plan, seen, rid)
            )
            return response

        async def _decide(self, prepared: _Prepared, bound: AsyncBound) -> engine.Plan:
            flow = prepared.decide()
            value: Any = None
            error: BaseException | None = None
            while True:
                try:
                    effect = flow.throw(error) if error is not None else flow.send(value)
                except StopIteration as stop:
                    plan: engine.Plan = stop.value
                    return plan
                except Exception as err:
                    raise engine.provider_safe(err)  # noqa: B904 — the error as the engine raised it
                value, error = None, None
                try:
                    if isinstance(effect, engine.Hold):
                        value = await bound.hold(effect.body)
                    elif isinstance(effect, engine.Count):
                        value = await self._count(prepared)
                    elif isinstance(effect, engine.Sleep):
                        await bound.sleep(effect.seconds)
                    else:
                        prepared.apply(effect)
                except Exception as err:
                    error = err

        async def _count(self, prepared: _Prepared) -> int | None:
            try:
                response = await self.inner.handle_async_request(prepared.count_request(module))
                try:
                    body = await response.aread()
                finally:
                    await response.aclose()
                return prepared.counted(response.status_code, body)
            except Exception:
                return None

        async def aclose(self) -> None:
            await self.inner.aclose()

    for made in (MeteredTransport, AsyncMeteredTransport, _Observed, _AsyncObserved):
        made.__qualname__ = made.__name__
    return MeteredTransport, AsyncMeteredTransport


def wrap_client(client: Any, transport: type, strict: bool) -> Any:
    """
    Puts the metered transport around a client's own: its default transport
    and the proxy transports it mounted from the environment, so the client
    is otherwise as its library builds it.
    """
    client._transport = transport(client._transport, strict=strict)
    client._mounts = {
        pattern: None if inner is None else transport(inner, strict=strict) for pattern, inner in client._mounts.items()
    }
    return client
