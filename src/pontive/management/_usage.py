"""
Usage attribution: ``client.usage`` and ``client.entitlements``, by hand
beside the generated namespaces (pontive-spec 33, *SDK*; 53 §5.2, §8).

``from_token(principal)`` fills who used from the token the resource-server
middleware verified, and who pays: the ``customer_id`` the caller passes,
else the token's organization's Customer. A check and a consume name the
organization as their ``subject``, which billing resolves inside the call;
``track`` looks its Customer up once and caches it, since ingest takes a
``customer_id`` only. ``track`` batches events to 500 or one second; a batch
is retried on a 429, a 5xx or no answer with the same transaction ids.
``flush``, the client's ``close`` and interpreter exit send what is queued.
"""

from __future__ import annotations

import asyncio
import atexit
import logging
import math
import threading
import time
import weakref
from collections.abc import Awaitable, Callable, Mapping
from datetime import datetime, timezone
from decimal import Decimal
from typing import TYPE_CHECKING, Any, Literal, TypedDict, cast

from .. import _util
from ..errors import TransactionIdRequiredError
from ..resource_server import Principal
from ._core import RequestOptions
from ._errors import APIError, CustomerUnresolvedError, UsageDeliveryError

if TYPE_CHECKING:
    from ._generated.namespaces import (
        AsyncBillingEntitlements,
        AsyncBillingUsage,
        BillingEntitlements,
        BillingUsage,
    )
    from ._generated.types import (
        ActorInput,
        ActorLimitReached,
        ActorRefInput,
        CheckEntitlementRequest,
        CheckEntitlementResponse,
        ConsumeEntitlementRequest,
        ConsumeEntitlementResponse,
        EntitlementSubjectInput,
        IngestResult,
        MeteredEntitlement,
        SentUsageEventInput,
    )

#: Events per ingest request, the API's limit.
MAX_BATCH = 500
#: Seconds an event waits for its batch to fill before the batch is sent.
FLUSH_INTERVAL = 1.0
#: Events held unsent (queued or being sent) before ``track`` turns more away as ``usage_queue_full``.
MAX_PENDING = 10_000
#: How many times a batch is retried on a 429, a 5xx or no answer, honouring ``Retry-After``.
INGEST_RETRIES = 5
#: Seconds a looked-up Customer is kept, and an organization found to have none.
CUSTOMER_TTL = 300.0
NO_CUSTOMER_TTL = 30.0
CUSTOMER_CACHE_SIZE = 10_000
#: Customer and feature pairs whose last ``on_unavailable`` is kept.
ON_UNAVAILABLE_SIZE = 10_000

#: Receives tracked events that were not stored.
UsageErrorHandler = Callable[[UsageDeliveryError], None]
#: An amount: a decimal string, an int, a float or a :class:`~decimal.Decimal`.
Quantity = int | float | str | Decimal
#: A usage event's property value.
PropertyValue = str | int | float | bool

_logger = logging.getLogger("pontive")


class Attribution(TypedDict, total=False):
    """
    Who used, as ``from_token`` sends it on events, checks and consumes
    (pontive-spec 33, *Actor attribution*). A field the token does not name is
    absent; a token outside the table is ``{}``, unattributed.
    """

    actor: ActorInput
    on_behalf_of: ActorRefInput
    third_party_client_id: str
    via: ActorRefInput


def token_attribution(principal: Principal) -> Attribution:
    """
    The attribution of a verified principal, by pontive-spec 33's ``fromToken``
    table, as management-api fills its own end-user check
    (``core/billing/entitlement/attribution.go``):

    - a user's token: the user, with the third-party client it was issued to;
    - an agent's own token: the agent, with its ``agent_instance``;
    - a service account's own token: the service account;
    - delegated to an agent (``act.sub`` an ``agt_``): the agent, with
      ``act.agent_instance``, on behalf of the user;
    - relayed by a service account (``act.sub`` an ``sa_``): the user, with the
      third-party client the exchange copied, via the service account (53 R7).

    Subjects and actors are told apart by their id prefixes, so a token the
    table does not cover is unattributed. The ids go as the token names them:
    billing checks their form and drops a broken one with an ``invalid_actor``
    warning, never refusing the usage.
    """
    sub = principal.sub
    if not sub:
        return {}
    tpc = principal.third_party_client.id if principal.third_party_client else None
    act = principal.actor
    if act is not None:
        if act.sub.startswith("agt_"):
            agent: ActorInput = {"type": "agent", "id": act.sub}
            if act.agent_instance:
                agent["instance"] = act.agent_instance
            return {"actor": agent, "on_behalf_of": {"type": "user", "id": sub}}
        if act.sub.startswith("sa_"):
            relayed: Attribution = {"actor": {"type": "user", "id": sub}}
            if tpc:
                relayed["third_party_client_id"] = tpc
            relayed["via"] = {"type": "service_account", "id": act.sub}
            return relayed
        return {}
    if sub.startswith("user_"):
        user: Attribution = {"actor": {"type": "user", "id": sub}}
        if tpc:
            user["third_party_client_id"] = tpc
        return user
    if sub.startswith("agt_"):
        own: ActorInput = {"type": "agent", "id": sub}
        if principal.agent_instance:
            own["instance"] = principal.agent_instance
        return {"actor": own}
    if sub.startswith("sa_"):
        return {"actor": {"type": "service_account", "id": sub}}
    return {}


def _attribute(body: Any, attribution: Attribution) -> None:
    """Copies the attribution's fields onto an event, check or consume body, so a queued event owns its own."""
    for key in ("actor", "on_behalf_of", "third_party_client_id", "via"):
        if key in attribution:
            value = attribution[key]
            body[key] = dict(value) if isinstance(value, dict) else value


def _principal(principal: object) -> Principal:
    if not isinstance(principal, Principal):
        raise TypeError(
            "pontive: from_token takes the Principal the resource-server middleware verified, never a raw token"
        )
    return principal


# --- who pays ---------------------------------------------------------------------


class _Customers:
    """
    The organization → Customer lookups, kept :data:`CUSTOMER_TTL` seconds
    (:data:`NO_CUSTOMER_TTL` for an organization with none), shared by a
    client's ``usage`` and ``entitlements``.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._entries: dict[str, tuple[float, str | None]] = {}

    def get(self, org_id: str) -> tuple[bool, str | None]:
        with self._lock:
            entry = self._entries.get(org_id)
            if entry is None:
                return False, None
            if entry[0] <= _util.now():
                del self._entries[org_id]
                return False, None
            return True, entry[1]

    def put(self, org_id: str, customer_id: str | None) -> None:
        ttl = CUSTOMER_TTL if customer_id else NO_CUSTOMER_TTL
        with self._lock:
            self._entries.pop(org_id, None)
            while len(self._entries) >= CUSTOMER_CACHE_SIZE:
                del self._entries[next(iter(self._entries))]
            self._entries[org_id] = (_util.now() + ttl, customer_id)


def _found(answer: Any) -> str | None:
    customer_id = answer.get("customer_id") if isinstance(answer, dict) else None
    return customer_id if isinstance(customer_id, str) and customer_id else None


def _not_found(err: APIError) -> bool:
    """``customer_not_found``, which from_token answers as ``customer_unresolved``; any other refusal is raised."""
    return err.status == 404 and err.code == "customer_not_found"


def payer_key(principal: Principal, customer_id: str | None) -> str | None:
    """
    Who pays, as a key: the Customer named, else the token's organization,
    whose own Customer pays; None when the token names neither.
    """
    if customer_id:
        return f"customer:{customer_id}"
    return f"organization:{principal.org_id}" if principal.org_id else None


def payer_fields(principal: Principal, customer_id: str | None) -> dict[str, Any]:
    """
    Who pays, as a check, a consume or a hold names it: ``customer_id`` when
    the caller named one, else the token's organization as ``subject``, which
    billing resolves to its Customer inside the call (pontive-spec 56 §5.7).
    Raises :class:`CustomerUnresolvedError` when the token names neither.
    """
    if customer_id:
        return {"customer_id": customer_id}
    if not principal.org_id:
        raise CustomerUnresolvedError(None)
    subject: EntitlementSubjectInput = {"type": "organization", "id": principal.org_id}
    return {"subject": subject}


def unresolved(err: APIError, principal: Principal, customer_id: str | None) -> CustomerUnresolvedError | None:
    """A check, consume or hold by subject answered ``customer_not_found``: the organization has no Customer."""
    if customer_id or not _not_found(err):
        return None
    return CustomerUnresolvedError(principal.org_id)


class OnUnavailable:
    """
    The last ``on_unavailable`` billing answered for each Customer and feature,
    kept in memory (pontive-spec 56 §5.8, the plan's U2): what a decision
    applies to a feature while billing does not answer. A feature never seen
    has none, and is refused. Every check, consume and hold answer that names
    one updates it, the client's decisions and ``from_token``'s alike.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._entries: dict[tuple[str, str], str] = {}

    def get(self, payer: str | None, feature: str) -> str | None:
        if payer is None:
            return None
        with self._lock:
            return self._entries.get((payer, feature))

    def put(self, payer: str | None, feature: str, value: object) -> None:
        if payer is None or not feature or value not in ("allow", "deny"):
            return
        assert isinstance(value, str)
        with self._lock:
            self._entries.pop((payer, feature), None)
            while len(self._entries) >= ON_UNAVAILABLE_SIZE:
                del self._entries[next(iter(self._entries))]
            self._entries[(payer, feature)] = value

    def learn(self, payer: str | None, feature: str | None, answer: object) -> None:
        """
        Keeps what an entitlement answer says: a check's or a consume's
        ``on_unavailable`` for ``feature``, or a hold's, by feature.
        """
        if not isinstance(answer, dict):
            return
        value = answer.get("on_unavailable")
        if isinstance(value, dict):
            for key, by_feature in value.items():
                self.put(payer, key, by_feature)
        elif feature:
            self.put(payer, feature, value)


class _SyncPayer:
    """Who pays for a principal's usage, sync."""

    def __init__(self, api: BillingEntitlements, customers: _Customers) -> None:
        self._api = api
        self._customers = customers

    def resolve(self, principal: Principal, customer_id: str | None) -> str:
        if customer_id:
            return customer_id
        org_id = principal.org_id
        if not org_id:
            raise CustomerUnresolvedError(None)
        hit, found = self._customers.get(org_id)
        if not hit:
            try:
                found = _found(self._api.get_customer(subject_type="organization", subject_id=org_id))
            except APIError as err:
                if not _not_found(err):
                    raise
                found = None
            self._customers.put(org_id, found)
        if not found:
            raise CustomerUnresolvedError(org_id)
        return found


class _AsyncPayer:
    """Who pays for a principal's usage, async."""

    def __init__(self, api: AsyncBillingEntitlements, customers: _Customers) -> None:
        self._api = api
        self._customers = customers

    async def resolve(self, principal: Principal, customer_id: str | None) -> str:
        if customer_id:
            return customer_id
        org_id = principal.org_id
        if not org_id:
            raise CustomerUnresolvedError(None)
        hit, found = self._customers.get(org_id)
        if not hit:
            try:
                found = _found(await self._api.get_customer(subject_type="organization", subject_id=org_id))
            except APIError as err:
                if not _not_found(err):
                    raise
                found = None
            self._customers.put(org_id, found)
        if not found:
            raise CustomerUnresolvedError(org_id)
        return found


# --- events -----------------------------------------------------------------------


def _timestamp(value: datetime | str | None) -> str:
    """RFC 3339 UTC; a naive datetime is read as UTC, and none is now."""
    if isinstance(value, str):
        return value
    at = value if value is not None else datetime.fromtimestamp(_util.now(), timezone.utc)
    if at.tzinfo is None:
        at = at.replace(tzinfo=timezone.utc)
    return at.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _decimal(value: Quantity) -> str:
    """A quantity as the API's decimal string: no exponent."""
    if isinstance(value, bool):
        raise TypeError("pontive: a quantity is a number, not a bool")
    if isinstance(value, str):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("pontive: a quantity is a finite number")
        value = Decimal(repr(value))
    return format(value, "f") if isinstance(value, Decimal) else str(value)


def _need_event(transaction_id: str, event_type: str) -> None:
    """Checked before anything is looked up or queued: a transaction id is never generated for the caller."""
    if not isinstance(transaction_id, str) or not transaction_id:
        raise ValueError(
            "pontive: track needs the usage's transaction_id, fixed when it happened and resent unchanged on a retry"
        )
    if not isinstance(event_type, str) or not event_type:
        raise ValueError("pontive: track needs an event_type")


def _event(
    *,
    transaction_id: str,
    customer_id: str,
    event_type: str,
    timestamp: datetime | str | None,
    properties: Mapping[str, PropertyValue] | None,
    attribution: Attribution,
) -> SentUsageEventInput:
    event: SentUsageEventInput = {
        "transaction_id": transaction_id,
        "customer_id": customer_id,
        "event_type": event_type,
        "timestamp": _timestamp(timestamp),
    }
    _attribute(event, attribution)
    if properties:
        event["properties"] = dict(properties)
    return event


def _report(handler: UsageErrorHandler | None, error: UsageDeliveryError) -> None:
    if handler is None:
        _logger.warning("[pontive] %s", error)
        return
    try:
        handler(error)
    except Exception:
        _logger.exception("[pontive] on_usage_error raised")


def _rejections(batch: list[SentUsageEventInput], result: IngestResult | None) -> list[UsageDeliveryError]:
    """One error per event ingest rejected; duplicates were stored before, and warnings are not refusals."""
    errors: list[UsageDeliveryError] = []
    for item in (result or {}).get("results") or []:
        index = item.get("index")
        if item.get("status") != "rejected" or not isinstance(index, int) or not 0 <= index < len(batch):
            continue
        code = item.get("code")
        errors.append(UsageDeliveryError(code, item.get("message") or "rejected by ingest", [batch[index]]))
    return errors


def _failed(batch: list[SentUsageEventInput], err: Exception) -> UsageDeliveryError:
    code = err.code if isinstance(err, APIError) else None
    failure = UsageDeliveryError(code, str(err), batch)
    failure.__cause__ = err
    return failure


def _queue_full(event: SentUsageEventInput) -> UsageDeliveryError:
    return UsageDeliveryError(
        "usage_queue_full", f"the SDK holds {MAX_PENDING} unsent events; ingest is not keeping up", [event]
    )


_INGEST_OPTIONS: RequestOptions = {"max_retries": INGEST_RETRIES}

# Batchers with events to send, flushed at interpreter exit.
_live: weakref.WeakSet[_SyncBatcher | _AsyncBatcher] = weakref.WeakSet()


@atexit.register
def _flush_at_exit() -> None:
    for batcher in list(_live):
        batcher.at_exit()


class _SyncBatcher:
    """
    Events queued by ``track`` and sent by a worker thread: a batch when 500
    are queued or a second after the first, one batch at a time. The thread
    ends when the queue is empty and starts again with the next event.
    """

    def __init__(self, send: Callable[[list[SentUsageEventInput]], None], report: UsageErrorHandler) -> None:
        self._send_batch = send
        self._report = report
        self._cond = threading.Condition()
        self._queue: list[SentUsageEventInput] = []
        self._first_at = 0.0
        self._inflight: dict[int, int] = {}  # batch number → its event count
        self._batches = 0
        self._worker: threading.Thread | None = None
        self._sender = threading.local()  # the batch this thread is sending, if any

    def add(self, event: SentUsageEventInput) -> None:
        with self._cond:
            if len(self._queue) + sum(self._inflight.values()) >= MAX_PENDING:
                full = True
            else:
                full = False
                if not self._queue:
                    self._first_at = time.monotonic()
                self._queue.append(event)
                _live.add(self)
                if self._worker is None:
                    self._worker = threading.Thread(target=self._run, name="pontive-usage", daemon=True)
                    self._worker.start()
                elif len(self._queue) >= MAX_BATCH:
                    self._cond.notify_all()
        if full:
            self._report(_queue_full(event))

    def _take(self) -> tuple[int, list[SentUsageEventInput]]:
        """The next batch, marked in flight. Called with the lock held."""
        batch = self._queue[:MAX_BATCH]
        del self._queue[:MAX_BATCH]
        self._batches += 1
        self._inflight[self._batches] = len(batch)
        return self._batches, batch

    def _send(self, number: int, batch: list[SentUsageEventInput]) -> None:
        self._sender.number = number
        try:
            self._send_batch(batch)
        finally:
            self._sender.number = None
            with self._cond:
                del self._inflight[number]
                self._cond.notify_all()

    def _run(self) -> None:
        while True:
            with self._cond:
                while self._queue and len(self._queue) < MAX_BATCH:
                    left = self._first_at + FLUSH_INTERVAL - time.monotonic()
                    if left <= 0:
                        break
                    self._cond.wait(left)
                if not self._queue:
                    self._worker = None
                    return
                number, batch = self._take()
            self._send(number, batch)

    def flush(self) -> None:
        """
        Sends every queued event now, then waits for the batches already being
        sent, except one this thread is sending (an ``on_usage_error`` that flushes).
        """
        with self._cond:
            mine = [self._take() for _ in range(math.ceil(len(self._queue) / MAX_BATCH))]
            waiting = set(self._inflight) - {number for number, _ in mine} - {getattr(self._sender, "number", None)}
        for number, batch in mine:
            self._send(number, batch)
        with self._cond:
            while waiting & set(self._inflight):
                self._cond.wait()

    def at_exit(self) -> None:
        try:
            self.flush()
        except Exception:
            _logger.exception("[pontive] usage could not be flushed at exit")


class _AsyncBatcher:
    """
    Events queued by ``track`` and sent as tasks on the running event loop: a
    batch when 500 are queued or a second after the first. Events still queued
    when the loop ends are sent at interpreter exit on a new one; close the
    client before the loop ends (``await client.close()``) so none are left.
    """

    def __init__(self, send: Callable[[list[SentUsageEventInput]], Awaitable[None]], report: UsageErrorHandler) -> None:
        self._send_batch = send
        self._report = report
        self._queue: list[SentUsageEventInput] = []
        self._loop: asyncio.AbstractEventLoop | None = None
        self._timer: asyncio.TimerHandle | None = None
        self._tasks: set[asyncio.Task[None]] = set()
        self._sending = 0

    def _on(self, loop: asyncio.AbstractEventLoop) -> None:
        """Adopts the running loop. The previous loop's timer and sends ended with it; the queue is kept."""
        if self._loop is not loop:
            self._loop, self._timer, self._tasks, self._sending = loop, None, set(), 0

    def add(self, event: SentUsageEventInput) -> None:
        loop = asyncio.get_running_loop()
        self._on(loop)
        if len(self._queue) + self._sending >= MAX_PENDING:
            self._report(_queue_full(event))
            return
        self._queue.append(event)
        _live.add(self)
        if len(self._queue) >= MAX_BATCH:
            self._spawn(loop)
        elif self._timer is None:
            self._timer = loop.call_later(FLUSH_INTERVAL, self._on_timer)

    def _on_timer(self) -> None:
        self._timer = None
        if self._loop is not None:
            while self._queue:
                self._spawn(self._loop)

    def _spawn(self, loop: asyncio.AbstractEventLoop) -> None:
        batch = self._queue[:MAX_BATCH]
        del self._queue[:MAX_BATCH]
        if not self._queue and self._timer is not None:
            self._timer.cancel()
            self._timer = None
        self._sending += len(batch)
        task = loop.create_task(self._send(batch))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def _send(self, batch: list[SentUsageEventInput]) -> None:
        try:
            await self._send_batch(batch)
        except asyncio.CancelledError:
            self._report(UsageDeliveryError("canceled", "the event loop ended while the batch was sent", batch))
            raise
        finally:
            self._sending -= len(batch)

    async def flush(self) -> None:
        """Sends every queued event now, then waits for the batches already being sent."""
        loop = asyncio.get_running_loop()
        self._on(loop)
        while self._queue:
            self._spawn(loop)
        if self._tasks:
            await asyncio.gather(*list(self._tasks), return_exceptions=True)

    def at_exit(self) -> None:
        if not self._queue:
            return
        try:
            asyncio.run(self.flush())
        except Exception as err:
            _report(None, _failed(list(self._queue), err))


# --- client.usage ---------------------------------------------------------------


class _UsageBase:
    def __init__(self, on_error: UsageErrorHandler | None) -> None:
        self._on_error = on_error

    def _report(self, error: UsageDeliveryError) -> None:
        _report(self._on_error, error)

    def _reported(self, batch: list[SentUsageEventInput], result: IngestResult | None) -> None:
        for error in _rejections(batch, result):
            self._report(error)


class Usage(_UsageBase):
    """
    ``client.usage``: usage events, batched (pontive-spec 33, *SDK*).

    - :meth:`from_token` attributes them to a verified principal and finds who
      pays; its key holds the ``decision`` role.
    - :meth:`track` sends one for a Customer you name; ``usage_ingest`` is
      enough.

    Events go in batches of up to 500, at most a second after they are
    tracked; a batch is retried on a 429, a 5xx or no answer, with its
    transaction ids unchanged and ``Retry-After`` honoured. Events ingest
    rejects, or a batch still failing after its retries, go to the client's
    ``on_usage_error`` (else they are logged). :meth:`flush` sends what is
    queued now, as the client's ``close`` and interpreter exit do.
    """

    def __init__(self, ingest: BillingUsage, payer: _SyncPayer, on_error: UsageErrorHandler | None) -> None:
        super().__init__(on_error)
        self._ingest = ingest
        self._payer = payer
        self._batcher = _SyncBatcher(self._deliver, self._report)

    def from_token(self, principal: Principal, *, customer_id: str | None = None) -> TokenUsage:
        """
        Usage of the caller ``principal`` names: the :class:`~pontive.Principal`
        the resource-server middleware verified. ``customer_id`` (``cus_…``)
        names who pays, over the token's organization, for an organization
        billed through another Customer or a token outside any organization.
        """
        return TokenUsage(self, _principal(principal), customer_id)

    def track(
        self,
        *,
        transaction_id: str,
        customer_id: str,
        event_type: str,
        timestamp: datetime | str | None = None,
        properties: Mapping[str, PropertyValue] | None = None,
    ) -> None:
        """
        Queues one usage event for ``customer_id``, unattributed.

        :param transaction_id: Your id for the usage, fixed when it happened: ingest drops a repeat.
        :param timestamp: When it happened. Default: now.
        """
        _need_event(transaction_id, event_type)
        if not customer_id:
            raise ValueError("pontive: track needs the customer_id that pays; from_token finds it from a token")
        self._batcher.add(
            _event(
                transaction_id=transaction_id,
                customer_id=customer_id,
                event_type=event_type,
                timestamp=timestamp,
                properties=properties,
                attribution={},
            )
        )

    def flush(self) -> None:
        """Sends every queued event now, and returns once they and the batches already in flight are answered."""
        self._batcher.flush()

    def _deliver(self, batch: list[SentUsageEventInput]) -> None:
        try:
            result = self._ingest.create_events(batch, request_options=_INGEST_OPTIONS)
        except Exception as err:
            self._report(_failed(batch, err))
            return
        self._reported(batch, result)


class AsyncUsage(_UsageBase):
    """:class:`Usage` for asyncio: ``track``, ``flush`` and ``close`` are awaited."""

    def __init__(self, ingest: AsyncBillingUsage, payer: _AsyncPayer, on_error: UsageErrorHandler | None) -> None:
        super().__init__(on_error)
        self._ingest = ingest
        self._payer = payer
        self._batcher = _AsyncBatcher(self._deliver, self._report)

    def from_token(self, principal: Principal, *, customer_id: str | None = None) -> AsyncTokenUsage:
        """As :meth:`Usage.from_token`."""
        return AsyncTokenUsage(self, _principal(principal), customer_id)

    async def track(
        self,
        *,
        transaction_id: str,
        customer_id: str,
        event_type: str,
        timestamp: datetime | str | None = None,
        properties: Mapping[str, PropertyValue] | None = None,
    ) -> None:
        """As :meth:`Usage.track`."""
        _need_event(transaction_id, event_type)
        if not customer_id:
            raise ValueError("pontive: track needs the customer_id that pays; from_token finds it from a token")
        self._batcher.add(
            _event(
                transaction_id=transaction_id,
                customer_id=customer_id,
                event_type=event_type,
                timestamp=timestamp,
                properties=properties,
                attribution={},
            )
        )

    async def flush(self) -> None:
        """As :meth:`Usage.flush`."""
        await self._batcher.flush()

    async def _deliver(self, batch: list[SentUsageEventInput]) -> None:
        try:
            result = await self._ingest.create_events(batch, request_options=_INGEST_OPTIONS)
        except Exception as err:
            self._report(_failed(batch, err))
            return
        self._reported(batch, result)


class _FromToken:
    def __init__(self, principal: Principal, customer_id: str | None) -> None:
        self._principal = principal
        self._customer_id = customer_id or None
        #: Who used, from the token: sent on every event, check and consume.
        self.attribution: Attribution = token_attribution(principal)


class TokenUsage(_FromToken):
    """``client.usage.from_token(principal)``: usage attributed to a verified token."""

    def __init__(self, usage: Usage, principal: Principal, customer_id: str | None) -> None:
        super().__init__(principal, customer_id)
        self._usage = usage

    def resolve_customer(self) -> str:
        """
        The ``cus_…`` id that pays: the ``customer_id`` passed to
        ``from_token``, else the token's organization's Customer (looked up
        and cached). Raises :class:`CustomerUnresolvedError` when there is none.
        """
        return self._usage._payer.resolve(self._principal, self._customer_id)

    def track(
        self,
        *,
        transaction_id: str,
        event_type: str,
        timestamp: datetime | str | None = None,
        properties: Mapping[str, PropertyValue] | None = None,
    ) -> None:
        """
        Queues one usage event, billed to :meth:`resolve_customer` and
        attributed to the token. With no Customer it raises
        :class:`CustomerUnresolvedError` and nothing is sent.

        :param transaction_id: Your id for the usage, fixed when it happened: ingest drops a repeat.
        :param timestamp: When it happened. Default: now.
        """
        _need_event(transaction_id, event_type)
        self._usage._batcher.add(
            _event(
                transaction_id=transaction_id,
                customer_id=self.resolve_customer(),
                event_type=event_type,
                timestamp=timestamp,
                properties=properties,
                attribution=self.attribution,
            )
        )


class AsyncTokenUsage(_FromToken):
    """:class:`TokenUsage` for asyncio."""

    def __init__(self, usage: AsyncUsage, principal: Principal, customer_id: str | None) -> None:
        super().__init__(principal, customer_id)
        self._usage = usage

    async def resolve_customer(self) -> str:
        """As :meth:`TokenUsage.resolve_customer`."""
        return await self._usage._payer.resolve(self._principal, self._customer_id)

    async def track(
        self,
        *,
        transaction_id: str,
        event_type: str,
        timestamp: datetime | str | None = None,
        properties: Mapping[str, PropertyValue] | None = None,
    ) -> None:
        """As :meth:`TokenUsage.track`."""
        _need_event(transaction_id, event_type)
        self._usage._batcher.add(
            _event(
                transaction_id=transaction_id,
                customer_id=await self.resolve_customer(),
                event_type=event_type,
                timestamp=timestamp,
                properties=properties,
                attribution=self.attribution,
            )
        )


# --- client.entitlements ------------------------------------------------------------


def _check_body(
    payer: Mapping[str, Any], feature: str, quantity: Quantity | None, attribution: Attribution
) -> CheckEntitlementRequest:
    body = cast("CheckEntitlementRequest", {**payer, "feature": feature})
    if quantity is not None:
        body["quantity"] = _decimal(quantity)
    _attribute(body, attribution)
    return body


def _consume_body(
    payer: Mapping[str, Any],
    feature: str,
    transaction_id: str,
    quantity: Quantity | None,
    event_type: str | None,
    properties: Mapping[str, PropertyValue] | None,
    attribution: Attribution,
) -> ConsumeEntitlementRequest:
    body = cast("ConsumeEntitlementRequest", {**payer, "feature": feature, "transaction_id": transaction_id})
    if quantity is not None:
        body["quantity"] = _decimal(quantity)
    if event_type:
        body["event_type"] = event_type
    if properties:
        body["properties"] = dict(properties)
    _attribute(body, attribution)
    return body


def _need_transaction_id(transaction_id: str) -> None:
    if not isinstance(transaction_id, str) or not transaction_id:
        raise TransactionIdRequiredError(
            "pontive: consume needs the usage's transaction_id: a retry with it consumes once"
        )


# --- decisions ------------------------------------------------------------------------

#: Why a check or consume was denied (pontive-spec 39, *Check, list, consume*).
EntitlementDenialReason = Literal[
    "not_entitled",
    "allowance_exhausted",
    "balance_exhausted",
    "access_restricted",
    "budget_reached",
    "actor_limit_reached",
]


def actor_limit_reached(decision: Mapping[str, object]) -> ActorLimitReached | None:
    """
    The actor limit that refused a check or consume, on ``reason``
    ``actor_limit_reached``: the first in the order plan, manual, customer, as
    ``{actor_limit_id, source, target, counts, measure, allowance, used}``,
    ``used`` being its target's usage before the request. ``None`` for any
    other answer. It reads any decision: ``from_token``'s,
    ``billing.entitlements``' ``check`` and ``consume``, and the end user's
    ``me.billing.check_entitlement``::

        result = credits.consume("ai_credits", quantity=12, transaction_id=request_id)
        if (refused := pontive.management.actor_limit_reached(result)) is not None:
            ...  # refused["actor_limit_id"], refused["source"], refused["used"]
    """
    limit = decision.get("limit")
    if decision.get("reason") == "actor_limit_reached" and isinstance(limit, dict):
        return cast("ActorLimitReached", limit)
    return None


def metered_limit(decision: Mapping[str, object]) -> MeteredEntitlement | None:
    """
    A metered feature's limit as a check or consume read it: allowance, used,
    remaining and the period. ``None`` for a boolean or numeric feature, and on
    an actor limit's denial, whose ``limit`` is the actor limit
    (:func:`actor_limit_reached`).
    """
    limit = decision.get("limit")
    if decision.get("reason") != "actor_limit_reached" and isinstance(limit, dict):
        return cast("MeteredEntitlement", limit)
    return None


class Entitlements:
    """
    ``client.entitlements``: checks and consumes for a verified token
    (pontive-spec 39, 53 §8). The generated ``client.billing.entitlements``
    takes the same bodies with the attribution yours to fill.
    """

    def __init__(self, api: BillingEntitlements, payer: _SyncPayer, on_unavailable: OnUnavailable) -> None:
        self._api = api
        self._payer = payer
        self._on_unavailable = on_unavailable

    def from_token(self, principal: Principal, *, customer_id: str | None = None) -> TokenEntitlements:
        """As :meth:`Usage.from_token`: who used from the token, who pays from ``customer_id`` or its organization."""
        return TokenEntitlements(self, _principal(principal), customer_id)


class AsyncEntitlements:
    """:class:`Entitlements` for asyncio."""

    def __init__(self, api: AsyncBillingEntitlements, payer: _AsyncPayer, on_unavailable: OnUnavailable) -> None:
        self._api = api
        self._payer = payer
        self._on_unavailable = on_unavailable

    def from_token(self, principal: Principal, *, customer_id: str | None = None) -> AsyncTokenEntitlements:
        """As :meth:`Entitlements.from_token`."""
        return AsyncTokenEntitlements(self, _principal(principal), customer_id)


class TokenEntitlements(_FromToken):
    """
    ``client.entitlements.from_token(principal)``: checks and consumes billed
    to the token's Customer and attributed to it. Each names the ``customer_id``
    passed to ``from_token``, else the token's organization as its ``subject``,
    which billing resolves to its Customer inside the call, with no lookup of
    the SDK's (pontive-spec 56 §5.7). With neither, or an organization that has
    no Customer, each raises :class:`CustomerUnresolvedError`.
    """

    def __init__(self, entitlements: Entitlements, principal: Principal, customer_id: str | None) -> None:
        super().__init__(principal, customer_id)
        self._entitlements = entitlements

    def resolve_customer(self) -> str:
        """As :meth:`TokenUsage.resolve_customer`: looked up and cached. A check or consume needs no lookup."""
        return self._entitlements._payer.resolve(self._principal, self._customer_id)

    def _learn(self, feature: str, answer: object) -> None:
        self._entitlements._on_unavailable.learn(payer_key(self._principal, self._customer_id), feature, answer)

    def check(
        self, feature: str, *, quantity: Quantity | None = None, request_options: RequestOptions | None = None
    ) -> CheckEntitlementResponse:
        """
        Whether the Customer may use ``quantity`` (default 1) of ``feature``,
        recording nothing. A denial is ``allowed: False`` with a ``reason``,
        never an exception; on ``actor_limit_reached`` its ``limit`` is the
        actor limit that refused (:func:`actor_limit_reached`). ``warnings``
        lists attribution billing dropped (``invalid_actor``).
        """
        body = _check_body(payer_fields(self._principal, self._customer_id), feature, quantity, self.attribution)
        try:
            answer = self._entitlements._api.check(body, request_options=request_options)
        except APIError as err:
            refused = unresolved(err, self._principal, self._customer_id)
            if refused is None:
                raise
            raise refused from err
        self._learn(feature, answer)
        return answer

    def consume(
        self,
        feature: str,
        *,
        transaction_id: str,
        quantity: Quantity | None = None,
        event_type: str | None = None,
        properties: Mapping[str, PropertyValue] | None = None,
        request_options: RequestOptions | None = None,
    ) -> ConsumeEntitlementResponse:
        """
        Decides as :meth:`check` does and, when allowed, records the usage
        event, in one step. Idempotent on ``transaction_id``: a retry answers
        the first decision with ``replayed: True``. ``warnings`` lists
        attribution dropped and the event's schema warnings. A ``429
        consume_busy`` is retried after its ``Retry-After``; one still busy
        after the retries raises :class:`ConsumeBusyError`.
        """
        _need_transaction_id(transaction_id)
        payer = payer_fields(self._principal, self._customer_id)
        body = _consume_body(payer, feature, transaction_id, quantity, event_type, properties, self.attribution)
        try:
            answer = self._entitlements._api.consume(body, request_options=request_options)
        except APIError as err:
            refused = unresolved(err, self._principal, self._customer_id)
            if refused is None:
                raise
            raise refused from err
        self._learn(feature, answer)
        return answer


class AsyncTokenEntitlements(_FromToken):
    """:class:`TokenEntitlements` for asyncio."""

    def __init__(self, entitlements: AsyncEntitlements, principal: Principal, customer_id: str | None) -> None:
        super().__init__(principal, customer_id)
        self._entitlements = entitlements

    async def resolve_customer(self) -> str:
        """As :meth:`TokenUsage.resolve_customer`."""
        return await self._entitlements._payer.resolve(self._principal, self._customer_id)

    def _learn(self, feature: str, answer: object) -> None:
        self._entitlements._on_unavailable.learn(payer_key(self._principal, self._customer_id), feature, answer)

    async def check(
        self, feature: str, *, quantity: Quantity | None = None, request_options: RequestOptions | None = None
    ) -> CheckEntitlementResponse:
        """As :meth:`TokenEntitlements.check`."""
        body = _check_body(payer_fields(self._principal, self._customer_id), feature, quantity, self.attribution)
        try:
            answer = await self._entitlements._api.check(body, request_options=request_options)
        except APIError as err:
            refused = unresolved(err, self._principal, self._customer_id)
            if refused is None:
                raise
            raise refused from err
        self._learn(feature, answer)
        return answer

    async def consume(
        self,
        feature: str,
        *,
        transaction_id: str,
        quantity: Quantity | None = None,
        event_type: str | None = None,
        properties: Mapping[str, PropertyValue] | None = None,
        request_options: RequestOptions | None = None,
    ) -> ConsumeEntitlementResponse:
        """As :meth:`TokenEntitlements.consume`."""
        _need_transaction_id(transaction_id)
        payer = payer_fields(self._principal, self._customer_id)
        body = _consume_body(payer, feature, transaction_id, quantity, event_type, properties, self.attribution)
        try:
            answer = await self._entitlements._api.consume(body, request_options=request_options)
        except APIError as err:
            refused = unresolved(err, self._principal, self._customer_id)
            if refused is None:
                raise
            raise refused from err
        self._learn(feature, answer)
        return answer
