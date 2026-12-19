"""
``client.ai``: the metered LLM client's bindings (pontive-spec 57 §7.3).

A binding says who pays for the LLM calls made under it, who used, and
which features each token type is held against. It is a context variable,
so ``with client.ai.from_token(principal).bind(preset="ai_credits_starter"):``
meters every call that request makes through :func:`pontive.ai.http_client`,
in threads and asyncio tasks alike.

Holds are made through the client's ``billing.entitlements.holds``, and
settles and releases sent by the queue ``client.transactions`` sends its own
with: ``client.close()`` sends what is left.
"""

from __future__ import annotations

import contextvars
from collections.abc import Callable, Mapping
from types import TracebackType
from typing import TYPE_CHECKING, Any, cast

from .._meter import engine
from .._meter.clients import async_http_client, http_client
from .._meter.context import Bound, current
from .._meter.engine import Attempt, Attempts, CountTokens, Features, MeteredRequest, Options, Payer
from ..resource_server import Principal
from ._errors import APIError, CustomerUnresolvedError
from ._transactions import (
    _NO_RETRIES,
    AsyncTransactions,
    SettleErrorHandler,
    Transactions,
    _AsyncBackground,
    _Job,
    _report_settle,
    _settle_failure,
    _SyncBackground,
    _until,
    late_hold_job,
)
from ._usage import (
    Attribution,
    OnUnavailable,
    PropertyValue,
    _principal,
    payer_fields,
    payer_key,
    token_attribution,
)

if TYPE_CHECKING:
    import httpx2

    from ._core import AsyncCore, SyncCore
    from ._generated.namespaces import AsyncBillingEntitlements, BillingEntitlements
    from ._generated.types import (
        ActorInput,
        ActorRefInput,
        CreateHoldRequest,
        ReleaseHoldByTransactionRequest,
        SettleHoldRequest,
        SettleLineInput,
    )

_tokens: contextvars.ContextVar[tuple[contextvars.Token[Bound | None], ...]] = contextvars.ContextVar(
    "pontive_ai_tokens", default=()
)


def _who(principal: Principal, customer_id: str | None) -> Payer:
    try:
        named: dict[str, Any] | None = payer_fields(principal, customer_id)
        error: Exception | None = None
    except CustomerUnresolvedError as err:
        named, error = None, err
    return Payer(named, payer_key(principal, customer_id), dict(token_attribution(principal)), error)


def _customer(
    customer_id: str,
    actor: ActorInput | None,
    on_behalf_of: ActorRefInput | None,
    third_party_client_id: str | None,
    via: ActorRefInput | None,
) -> Payer:
    if not isinstance(customer_id, str) or not customer_id:
        raise ValueError("pontive: for_customer takes the cus_… id that pays")
    attribution: Attribution = {}
    if actor is not None:
        attribution["actor"] = actor
    if on_behalf_of is not None:
        attribution["on_behalf_of"] = on_behalf_of
    if third_party_client_id:
        attribution["third_party_client_id"] = third_party_client_id
    if via is not None:
        attribution["via"] = via
    return Payer({"customer_id": customer_id}, f"customer:{customer_id}", dict(attribution))


class _BoundBase:
    """What both kinds of binding share: the hold's body, ``on_unavailable``, and the jobs' failures."""

    asynchronous = False

    def __init__(
        self,
        payer: Payer,
        options: Options,
        transaction_id: str | Callable[[MeteredRequest], str] | None,
        memory: OnUnavailable,
        on_settle_error: SettleErrorHandler | None,
    ) -> None:
        self.payer = payer
        self.options = options
        self.attempts = Attempts(transaction_id)
        self._memory = memory
        self._on_settle_error = on_settle_error

    def learn(self, answer: object) -> None:
        self._memory.learn(self.payer.key, None, answer)

    def proceeds(self, features: list[str]) -> bool:
        return bool(features) and all(self._memory.get(self.payer.key, f) == "allow" for f in features)

    def _unresolved(self, err: APIError) -> CustomerUnresolvedError | None:
        named = self.payer.named or {}
        if "subject" in named and err.status == 404 and err.code == "customer_not_found":
            return CustomerUnresolvedError(named["subject"].get("id"))
        return None

    def _job(
        self,
        key: str,
        run: Callable[[], Any],
        action: str,
        attempt: Attempt,
        hold_id: str | None,
        lines: list[Any] | None,
        expires_at: object,
    ) -> _Job:
        handler = self._on_settle_error
        tid = attempt.transaction_id

        def fail(err: Exception) -> None:
            if action != "settle":
                attempt.released()  # given up: a retry decides afresh under the id
            _report_settle(handler, _settle_failure(action, hold_id, tid, lines, err))

        return _Job(key=key, run=run, fail=fail, until=_until(expires_at))

    def _late(
        self, attempt: Attempt, held: list[dict[str, Any]], lines: list[dict[str, Any]]
    ) -> tuple[CreateHoldRequest, list[SettleLineInput]]:
        """The hold the call would have made, and the settle of its usage: the late write records each line."""
        hold = cast("CreateHoldRequest", engine.hold_body(attempt.transaction_id, held, self.options, self.payer))
        return hold, cast("list[SettleLineInput]", lines)

    def _by_transaction(self, attempt: Attempt) -> ReleaseHoldByTransactionRequest | None:
        try:
            body = cast("ReleaseHoldByTransactionRequest", self.payer.fields())
        except CustomerUnresolvedError:
            return None
        body["transaction_id"] = attempt.transaction_id
        return body


def _gone(err: APIError) -> bool:
    """A release billing answered ``hold_not_found``: nothing is held under the id."""
    return err.code == "hold_not_found"


class _SyncBound(_BoundBase):
    def __init__(
        self,
        ai: AI,
        payer: Payer,
        options: Options,
        transaction_id: str | Callable[[MeteredRequest], str] | None,
        on_settle_error: SettleErrorHandler | None,
    ) -> None:
        super().__init__(payer, options, transaction_id, ai._memory, on_settle_error)
        self._ai = ai

    @property
    def _background(self) -> _SyncBackground:
        return self._ai._transactions._background

    def hold(self, body: dict[str, Any]) -> Any:
        try:
            return self._ai._entitlements.holds.create(cast("CreateHoldRequest", body), request_options=_NO_RETRIES)
        except APIError as err:
            refused = self._unresolved(err)
            if refused is None:
                raise
            raise refused from err

    def sleep(self, seconds: float) -> None:
        self._ai._core.config.sleep(seconds)

    def settle(self, attempt: Attempt, hold_id: str, expires_at: str | None, lines: list[dict[str, Any]]) -> None:
        holds = self._ai._entitlements.holds
        body: SettleHoldRequest = {"lines": cast("list[SettleLineInput]", lines)}
        self._background.submit(
            self._job(
                f"hold:{hold_id}",
                lambda: holds.settle(hold_id, body, request_options=_NO_RETRIES),
                "settle",
                attempt,
                hold_id,
                lines,
                expires_at,
            )
        )

    def release(self, attempt: Attempt, hold_id: str, expires_at: str | None) -> None:
        holds = self._ai._entitlements.holds

        def run() -> None:
            try:
                holds.release(hold_id, request_options=_NO_RETRIES)
            except APIError as err:
                if not _gone(err):
                    raise
            attempt.released()

        self._background.submit(self._job(f"hold:{hold_id}", run, "release", attempt, hold_id, None, expires_at))

    def release_transaction(self, attempt: Attempt) -> None:
        body = self._by_transaction(attempt)
        if body is None:
            attempt.released()
            return
        holds = self._ai._entitlements.holds

        def run() -> None:
            try:
                holds.release_by_transaction(body, request_options=_NO_RETRIES)
            except APIError as err:
                if not _gone(err):
                    raise
            attempt.released()

        key = f"release:{attempt.transaction_id}"
        self._background.submit(self._job(key, run, "release_by_transaction", attempt, None, None, None))

    def write_late(self, attempt: Attempt, held: list[dict[str, Any]], lines: list[dict[str, Any]]) -> None:
        hold, settled = self._late(attempt, held, lines)
        entitlements = self._ai._entitlements
        job = late_hold_job(
            f"late:{attempt.transaction_id}",
            hold,
            settled,
            self.learn,
            self._on_settle_error,
            lambda late: late.send(entitlements),
        )
        if job is not None:
            self._background.submit(job)


class _AsyncBound(_BoundBase):
    asynchronous = True

    def __init__(
        self,
        ai: AsyncAI,
        payer: Payer,
        options: Options,
        transaction_id: str | Callable[[MeteredRequest], str] | None,
        on_settle_error: SettleErrorHandler | None,
    ) -> None:
        super().__init__(payer, options, transaction_id, ai._memory, on_settle_error)
        self._ai = ai

    @property
    def _background(self) -> _AsyncBackground:
        return self._ai._transactions._background

    async def hold(self, body: dict[str, Any]) -> Any:
        try:
            return await self._ai._entitlements.holds.create(
                cast("CreateHoldRequest", body), request_options=_NO_RETRIES
            )
        except APIError as err:
            refused = self._unresolved(err)
            if refused is None:
                raise
            raise refused from err

    async def sleep(self, seconds: float) -> None:
        await self._ai._core.config.async_sleep(seconds)

    def settle(self, attempt: Attempt, hold_id: str, expires_at: str | None, lines: list[dict[str, Any]]) -> None:
        holds = self._ai._entitlements.holds
        body: SettleHoldRequest = {"lines": cast("list[SettleLineInput]", lines)}

        async def run() -> None:
            await holds.settle(hold_id, body, request_options=_NO_RETRIES)

        self._background.submit(self._job(f"hold:{hold_id}", run, "settle", attempt, hold_id, lines, expires_at))

    def release(self, attempt: Attempt, hold_id: str, expires_at: str | None) -> None:
        holds = self._ai._entitlements.holds

        async def run() -> None:
            try:
                await holds.release(hold_id, request_options=_NO_RETRIES)
            except APIError as err:
                if not _gone(err):
                    raise
            attempt.released()

        self._background.submit(self._job(f"hold:{hold_id}", run, "release", attempt, hold_id, None, expires_at))

    def release_transaction(self, attempt: Attempt) -> None:
        body = self._by_transaction(attempt)
        if body is None:
            attempt.released()
            return
        holds = self._ai._entitlements.holds

        async def run() -> None:
            try:
                await holds.release_by_transaction(body, request_options=_NO_RETRIES)
            except APIError as err:
                if not _gone(err):
                    raise
            attempt.released()

        key = f"release:{attempt.transaction_id}"
        self._background.submit(self._job(key, run, "release_by_transaction", attempt, None, None, None))

    def write_late(self, attempt: Attempt, held: list[dict[str, Any]], lines: list[dict[str, Any]]) -> None:
        hold, settled = self._late(attempt, held, lines)
        entitlements = self._ai._entitlements
        job = late_hold_job(
            f"late:{attempt.transaction_id}",
            hold,
            settled,
            self.learn,
            self._on_settle_error,
            lambda late: late.send_async(entitlements),
        )
        if job is not None:
            self._background.submit(job)


class Binding:
    """
    The binding :meth:`Meter.bind` returns: a context manager under which
    every LLM call made through :func:`pontive.ai.http_client` is metered,
    ``with`` in sync code and in async code alike (``async with`` too). Each
    entry starts its own count of calls, for transaction ids. Bindings nest:
    the innermost applies.
    """

    def __init__(self, make: Callable[[], Bound]) -> None:
        self._make = make

    def __enter__(self) -> Binding:
        token = current.set(self._make())
        _tokens.set((*_tokens.get(), token))
        return self

    def __exit__(
        self, exc_type: type[BaseException] | None, exc: BaseException | None, tb: TracebackType | None
    ) -> None:
        stack = _tokens.get()
        if stack:
            _tokens.set(stack[:-1])
            current.reset(stack[-1])

    async def __aenter__(self) -> Binding:
        return self.__enter__()

    async def __aexit__(
        self, exc_type: type[BaseException] | None, exc: BaseException | None, tb: TracebackType | None
    ) -> None:
        self.__exit__(exc_type, exc, tb)


class _MeterBase:
    def __init__(self, payer: Payer) -> None:
        self._payer = payer

    @property
    def attribution(self) -> Mapping[str, Any]:
        """Who used, as each hold names it."""
        return self._payer.attribution

    @staticmethod
    def _options(
        feature: str | Features | None,
        preset: str | None,
        key_prefix: str | None,
        transaction_id: str | Callable[[MeteredRequest], str] | None,
        properties: Mapping[str, PropertyValue] | None,
        hold_ttl: int | None,
        default_max_output_tokens: int,
        count_tokens: CountTokens,
        count_margin: float,
        estimate_divisor: float,
        estimate_part_tokens: int,
    ) -> Options:
        Attempts(transaction_id)  # checks it now, not at the first call
        return engine.options(
            feature=feature,
            preset=preset,
            key_prefix=key_prefix,
            properties=properties,
            hold_ttl=hold_ttl,
            default_max_output_tokens=default_max_output_tokens,
            count_tokens=count_tokens,
            count_margin=count_margin,
            estimate_divisor=estimate_divisor,
            estimate_part_tokens=estimate_part_tokens,
        )


class Meter(_MeterBase):
    """``client.ai.from_token(principal)`` or ``for_customer(…)``: who pays and who used, to :meth:`bind`."""

    def __init__(self, ai: AI, payer: Payer) -> None:
        super().__init__(payer)
        self._ai = ai

    def bind(
        self,
        *,
        feature: str | Features | None = None,
        preset: str | None = None,
        key_prefix: str | None = None,
        transaction_id: str | Callable[[MeteredRequest], str] | None = None,
        properties: Mapping[str, PropertyValue] | None = None,
        hold_ttl: int | None = None,
        default_max_output_tokens: int = 4096,
        count_tokens: CountTokens = "near_limit",
        count_margin: float = 0.5,
        estimate_divisor: float = 3,
        estimate_part_tokens: int = 1600,
        on_settle_error: SettleErrorHandler | None = None,
    ) -> Binding:
        """
        A binding to enter around the LLM calls it pays for (pontive-spec 57 §7.3, §7.4).

        :param feature: The feature every input and output token is held on, or a
            :class:`~pontive.ai.Features` naming one per token type: ``input``, ``output``,
            ``cached_input`` and ``cache_write``, which are otherwise settled as ``input``, and
            ``requests``, one per call. With ``preset``, merged over the preset's.
        :param preset: ``"ai_credits_starter"``: the AI starter template's four token features.
        :param key_prefix: The ``key_prefix`` the template was rendered with: the preset's features
            and the lines' ``llm_call`` event type are ``{key_prefix}_{key}``, less one trailing
            underscore of the prefix, as billing renders them.
        :param transaction_id: Each call's transaction id, at most 120 printable ASCII characters.
            Default: ``llm_`` and a new UUID per call. A string is the first call's, and the n-th
            call's is ``{transaction_id}.{n}``; a function is given each call's
            :class:`~pontive.ai.MeteredRequest`. A retry of a failed call keeps its id.
        :param properties: Added to every line's usage event. ``provider`` may be replaced, for a
            gateway; ``model`` is always the call's.
        :param hold_ttl: Seconds an unsettled hold lives, 30 to 3,600, before it is charged its held
            amounts. Default: billing's, ten minutes.
        :param default_max_output_tokens: The output held when a request sets no ``max_tokens`` or
            its equivalent.
        :param count_tokens: ``near_limit`` counts the input with the provider's free count endpoint
            only when the hold is refused for an amount or near the limit; ``always`` before every hold
            it can; ``never`` keeps the estimate.
        :param count_margin: The hold's ``estimate_margin``: ``near_limit`` is answered when one and a
            half times the estimated input, by default, would not fit.
        :param estimate_divisor: The estimate's UTF-8 bytes per token.
        :param estimate_part_tokens: The tokens an image, file, document or audio part is estimated at.
        :param on_settle_error: Receives this binding's settles and releases billing never took.
            Default: the client's ``on_settle_error``.
        """
        options = self._options(
            feature,
            preset,
            key_prefix,
            transaction_id,
            properties,
            hold_ttl,
            default_max_output_tokens,
            count_tokens,
            count_margin,
            estimate_divisor,
            estimate_part_tokens,
        )
        handler = on_settle_error or self._ai._transactions._on_settle_error
        return Binding(lambda: _SyncBound(self._ai, self._payer, options, transaction_id, handler))


class AsyncMeter(_MeterBase):
    """:class:`Meter` for an ``AsyncPontive``, whose bindings meter async clients."""

    def __init__(self, ai: AsyncAI, payer: Payer) -> None:
        super().__init__(payer)
        self._ai = ai

    def bind(
        self,
        *,
        feature: str | Features | None = None,
        preset: str | None = None,
        key_prefix: str | None = None,
        transaction_id: str | Callable[[MeteredRequest], str] | None = None,
        properties: Mapping[str, PropertyValue] | None = None,
        hold_ttl: int | None = None,
        default_max_output_tokens: int = 4096,
        count_tokens: CountTokens = "near_limit",
        count_margin: float = 0.5,
        estimate_divisor: float = 3,
        estimate_part_tokens: int = 1600,
        on_settle_error: SettleErrorHandler | None = None,
    ) -> Binding:
        """As :meth:`Meter.bind`."""
        options = self._options(
            feature,
            preset,
            key_prefix,
            transaction_id,
            properties,
            hold_ttl,
            default_max_output_tokens,
            count_tokens,
            count_margin,
            estimate_divisor,
            estimate_part_tokens,
        )
        handler = on_settle_error or self._ai._transactions._on_settle_error
        return Binding(lambda: _AsyncBound(self._ai, self._payer, options, transaction_id, handler))


class AI:
    """
    ``client.ai``: metered LLM calls through the provider's own SDK
    (pontive-spec 57 §7.3)::

        anthropic = Anthropic(http_client=pontive.ai.http_client())
        with client.ai.from_token(principal).bind(preset="ai_credits_starter"):
            message = anthropic.messages.create(model=model, max_tokens=1024, messages=messages)

    Each call is held before it is sent, and settled from its usage after;
    a refused one raises :class:`~pontive.MeteredCallRefusedError` before the
    provider is called.
    """

    def __init__(
        self,
        core: SyncCore,
        *,
        entitlements: BillingEntitlements,
        transactions: Transactions,
        on_unavailable: OnUnavailable,
    ) -> None:
        self._core = core
        self._entitlements = entitlements
        self._transactions = transactions
        self._memory = on_unavailable

    def from_token(self, principal: Principal, *, customer_id: str | None = None) -> Meter:
        """
        Calls paid for by ``customer_id``, else by the token's organization's
        Customer, which billing finds inside each hold, and attributed to the
        token as ``client.entitlements.from_token`` attributes a consume.
        """
        return Meter(self, _who(_principal(principal), customer_id))

    def for_customer(
        self,
        customer_id: str,
        *,
        actor: ActorInput | None = None,
        on_behalf_of: ActorRefInput | None = None,
        third_party_client_id: str | None = None,
        via: ActorRefInput | None = None,
    ) -> Meter:
        """Calls paid for by ``customer_id``, attributed as you say: a batch job's, for one."""
        return Meter(self, _customer(customer_id, actor, on_behalf_of, third_party_client_id, via))

    @staticmethod
    def http_client(*, strict: bool = False, **kwargs: Any) -> httpx2.Client:
        """As :func:`pontive.ai.http_client`: for ``Anthropic`` and ``OpenAI``."""
        return http_client(strict=strict, **kwargs)

    @staticmethod
    def async_http_client(*, strict: bool = False, **kwargs: Any) -> httpx2.AsyncClient:
        """As :func:`pontive.ai.async_http_client`: its calls are bound by an ``AsyncPontive``'s ``client.ai``."""
        return async_http_client(strict=strict, **kwargs)

    def flush(self) -> None:
        """Sends the settles and releases left now: those of ``client.transactions`` too, which share the queue."""
        self._transactions.flush()


class AsyncAI:
    """:class:`AI` for ``AsyncPontive``: its bindings meter ``AsyncAnthropic`` and ``AsyncOpenAI``."""

    def __init__(
        self,
        core: AsyncCore,
        *,
        entitlements: AsyncBillingEntitlements,
        transactions: AsyncTransactions,
        on_unavailable: OnUnavailable,
    ) -> None:
        self._core = core
        self._entitlements = entitlements
        self._transactions = transactions
        self._memory = on_unavailable

    def from_token(self, principal: Principal, *, customer_id: str | None = None) -> AsyncMeter:
        """As :meth:`AI.from_token`."""
        return AsyncMeter(self, _who(_principal(principal), customer_id))

    def for_customer(
        self,
        customer_id: str,
        *,
        actor: ActorInput | None = None,
        on_behalf_of: ActorRefInput | None = None,
        third_party_client_id: str | None = None,
        via: ActorRefInput | None = None,
    ) -> AsyncMeter:
        """As :meth:`AI.for_customer`."""
        return AsyncMeter(self, _customer(customer_id, actor, on_behalf_of, third_party_client_id, via))

    @staticmethod
    def async_http_client(*, strict: bool = False, **kwargs: Any) -> httpx2.AsyncClient:
        """As :func:`pontive.ai.async_http_client`: for ``AsyncAnthropic`` and ``AsyncOpenAI``."""
        return async_http_client(strict=strict, **kwargs)

    async def flush(self) -> None:
        """As :meth:`AI.flush`."""
        await self._transactions.flush()
