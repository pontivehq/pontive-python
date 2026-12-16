"""
Decisions for a paid call: ``client.decisions``, the generated namespace with
``require_and_consume`` and ``require_and_hold`` written by hand beside its
``decide`` (pontive-spec 56 §5, §6.1; 33, *SDK*).

One request to ``POST /v1/decisions`` answers both halves: may this principal
do it, and is it paid for. A refusal raises a typed error with the coarse
decision attached. ``require_and_hold`` returns a handle whose settle or
release is sent off the response path, in the background, retried, keyed by
the hold id, until billing answers or the hold expires.

- **Scopes first** (56 D7): ``scopes`` are tested against the verified
  principal before the request; a missing one asks nothing.
- **No local fast path** (56 D8): a paid call always asks.
- **``consume_busy``** and any other ``429`` are retried after their
  ``Retry-After``, with the same ``transaction_id``, up to the call's deadline.
- **A refusal by authorization in hold mode** releases that
  ``transaction_id``'s hold in the background, which a retry after a lost
  answer may have left held (56 §5.5).
- **Billing down** (56 §5.8, the plan's U2): ``503 entitlement_unavailable``
  after authorization allowed applies the feature's ``on_unavailable``, the
  last value billing answered for the Customer and feature in this process. A
  feature never seen is refused. When it allows, the call proceeds and its
  usage is sent by ingest under the same transaction id, which dedupes against
  a consume or a hold that did land.
"""

from __future__ import annotations

import asyncio
import atexit
import contextlib
import heapq
import itertools
import json
import logging
import math
import threading
import time
import weakref
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from types import TracebackType
from typing import TYPE_CHECKING, Any, Literal, TypedDict, cast

from .. import _util
from ..approval import approval_request_of, details_digest
from ..authorization import ResourceRef
from ..errors import ApprovalRequiredError, AuthorizationRefusedError, BearerError, EntitlementRefusedError
from ..http import AuthResponse
from ..resource_server import Principal
from ._core import RequestOptions, backoff
from ._errors import (
    APIConnectionError,
    APIError,
    AuthorizationUnavailableError,
    CustomerUnresolvedError,
    EntitlementUnavailableError,
    RateLimitError,
    SettleDeliveryError,
    UsageDeliveryError,
    retry_after_seconds,
)
from ._generated.namespaces import AsyncDecisions as _GeneratedAsyncDecisions
from ._generated.namespaces import Decisions as _GeneratedDecisions
from ._usage import (
    AsyncUsage,
    OnUnavailable,
    PropertyValue,
    Quantity,
    Usage,
    _decimal,
    _event,
    payer_fields,
    payer_key,
    token_attribution,
)

if TYPE_CHECKING:
    from ._core import AsyncCore, SyncCore
    from ._generated.namespaces import AsyncBillingEntitlementsHolds, BillingEntitlementsHolds
    from ._generated.types import (
        Decision,
        DecisionLine,
        DecisionRequest,
        DecisionResource,
        ReleaseHoldByTransactionRequest,
        SentUsageEventInput,
        SettleHoldRequest,
        SettleLineInput,
    )

#: Seconds a decision may take in all, ``consume_busy`` retries included, unless the call says.
DECISION_DEADLINE = 10.0
#: Seconds a settle or release is retried when the hold's expiry is not known: the default hold TTL.
HOLD_RETRY_WINDOW = 600.0
#: The longest pause between two tries of a settle or a release.
MAX_BACKGROUND_WAIT = 30.0
#: Threads that send settles and releases for a sync client.
BACKGROUND_WORKERS = 4

#: Receives the settles and releases billing never took.
SettleErrorHandler = Callable[[SettleDeliveryError], None]

_logger = logging.getLogger("pontive")
_NO_DETAILS: Any = object()


class DecisionHoldLine(TypedDict, total=False):
    """One line of ``require_and_hold``: a feature and the most the call can use of it (pontive-spec 57 §7.5)."""

    feature: str
    quantity: Quantity
    event_type: str
    properties: Mapping[str, Any]
    #: The quantity is an estimate, which ``near_limit`` weighs at ``estimate_margin``.
    estimated: bool


class SettleLine(TypedDict, total=False):
    """One line of a hold's settle: the actual usage of a feature the hold has."""

    feature: str
    quantity: Quantity
    #: Merged over the held line's properties.
    properties: Mapping[str, Any]


# --- the call ---------------------------------------------------------------------


def _need(value: object, what: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError(f"pontive: a decision needs {what}")
    return value


def _resource(resource: ResourceRef | Mapping[str, str]) -> DecisionResource:
    if isinstance(resource, ResourceRef):
        return {"type": _need(resource.type, "the resource's type"), "id": _need(resource.id, "the resource's id")}
    return {
        "type": _need(resource.get("type"), "the resource's type"),
        "id": _need(resource.get("id"), "the resource's id"),
    }


def _principal(principal: object) -> Principal:
    if not isinstance(principal, Principal):
        raise TypeError(
            "pontive: a decision takes the Principal the resource-server middleware verified, never a raw token"
        )
    return principal


def _scope_error(principal: Principal, scopes: Sequence[str] | None) -> BearerError | None:
    """56 D7: the caller's scope conjunct, tested before anything is asked."""
    missing = [s for s in scopes or () if s not in principal.scopes]
    if not missing:
        return None
    wanted = " ".join(scopes or ())
    return BearerError(
        403,
        "insufficient_scope",
        f'Bearer error="insufficient_scope", scope="{wanted}"',
        f"the token lacks the scope {missing[0]}",
    )


def _line(line: DecisionHoldLine) -> DecisionLine:
    out: DecisionLine = {
        "feature": _need(line.get("feature"), "each line's feature"),
        "quantity": _decimal(line.get("quantity", 1)),
    }
    if line.get("event_type"):
        out["event_type"] = line["event_type"]
    if line.get("properties"):
        out["properties"] = dict(line["properties"])
    if line.get("estimated"):
        out["estimated"] = True
    return out


@dataclass
class _Call:
    """One decision's request, and what the SDK needs around it."""

    principal: Principal
    mode: Literal["consume", "hold"]
    body: DecisionRequest
    permission: str
    resource: ResourceRef
    customer_id: str | None
    #: Seconds the call may take in all.
    deadline: float
    #: The features the call pays for, in the order of its lines.
    lines: list[DecisionLine] = field(default_factory=list)
    started: float = field(default_factory=time.monotonic)
    #: Seconds waited after a 429, counted even when the client's sleep does not block.
    slept: float = 0.0

    @property
    def transaction_id(self) -> str:
        return self.body["transaction_id"]

    @property
    def payer(self) -> str | None:
        return payer_key(self.principal, self.customer_id)


def _call(
    principal: object,
    *,
    mode: Literal["consume", "hold"],
    permission: str,
    resource: ResourceRef | Mapping[str, str],
    transaction_id: str,
    customer_id: str | None,
    scopes: Sequence[str] | None,
    summary: str | None,
    details: Any,
    explain: bool,
    deadline: float | None,
    feature: str | None = None,
    quantity: Quantity | None = None,
    event_type: str | None = None,
    properties: Mapping[str, PropertyValue] | None = None,
    lines: Sequence[DecisionHoldLine] | None = None,
    hold_ttl: int | None = None,
    estimate_margin: Quantity | None = None,
) -> _Call:
    who = _principal(principal)
    if not isinstance(transaction_id, str) or not transaction_id:
        raise ValueError(
            "pontive: a decision needs the call's transaction_id, fixed for the call and resent unchanged on a retry"
        )
    refused = _scope_error(who, scopes)
    if refused is not None:
        raise refused
    target = _resource(resource)
    body: DecisionRequest = {
        "token": who.token,
        "permission": _need(permission, "a permission"),
        "resource": target,
        "mode": mode,
        "transaction_id": transaction_id,
    }
    held: list[DecisionLine] = []
    if mode == "hold" and lines:
        if feature is not None or quantity is not None:
            raise ValueError("pontive: a hold takes lines, or feature and quantity for one line, not both")
        held = [_line(line) for line in lines]
        body["lines"] = held
    else:
        body["feature"] = _need(feature, "a feature")
        if quantity is not None:
            body["quantity"] = _decimal(quantity)
        one: DecisionLine = {"feature": body["feature"], "quantity": body.get("quantity", "1")}
        if event_type:
            body["event_type"] = event_type
            one["event_type"] = event_type
        if properties:
            body["properties"] = dict(properties)
            one["properties"] = dict(properties)
        held = [one]
    if mode == "hold":
        if hold_ttl is not None:
            body["hold_ttl"] = hold_ttl
        if estimate_margin is not None:
            body["estimate_margin"] = _decimal(estimate_margin)
    if summary or details is not _NO_DETAILS:
        approval: dict[str, str] = {}
        if summary:
            approval["summary"] = summary
        if details is not _NO_DETAILS:
            approval["details_digest"] = details_digest(details)
        body["approval"] = cast("Any", approval)
    if customer_id:
        body["customer_id"] = customer_id
    if explain:
        body["explain"] = True
    return _Call(
        principal=who,
        mode=mode,
        body=body,
        permission=body["permission"],
        resource=ResourceRef(target["type"], target["id"]),
        customer_id=customer_id or None,
        deadline=DECISION_DEADLINE if deadline is None else deadline,
        lines=held,
    )


# --- the answer -------------------------------------------------------------------


def _refusal(decision: Decision, call: _Call) -> Exception:
    """The error a refused decision raises, the coarse decision attached; authorization when unsure."""
    by = decision.get("refused_by")
    if by == "entitlement":
        return EntitlementRefusedError(cast("Mapping[str, Any]", decision))
    if by == "approval":
        authorization = cast("Mapping[str, Any]", decision.get("authorization") or {})
        retry_after = authorization.get("retry_after")
        reason = decision.get("reason") or authorization.get("reason") or "approval_required"
        err = ApprovalRequiredError(
            reason,
            approval_request_of(authorization.get("approval_request")),
            retry_after=retry_after if isinstance(retry_after, int) else None,
            permission=call.permission,
            resource=call.resource,
        )
        err.decision = {k: v for k, v in decision.items() if k != "explanation"}
        return err
    return AuthorizationRefusedError(cast("Mapping[str, Any]", decision))


def _wait(err: RateLimitError, attempt: int, call: _Call) -> float | None:
    """How long to wait before asking again after a 429, or None when the deadline does not allow it."""
    if err.code == "hold_limit_reached":
        return None
    wait = err.retry_after if err.retry_after is not None else backoff(attempt)
    spent = max(time.monotonic() - call.started, call.slept)
    if spent + wait > call.deadline:
        return None
    call.slept += wait
    return wait


def _authorization_half(err: APIError) -> dict[str, str]:
    """``entitlement_unavailable``'s details: the authorization half, ``authorization.allowed`` and the rest."""
    half: dict[str, str] = {}
    for item in err.details:
        name, value = item.get("field"), item.get("message")
        if isinstance(name, str) and isinstance(value, str):
            half[name] = value
    return half


def _proceeds(err: EntitlementUnavailableError, call: _Call, memory: OnUnavailable) -> bool:
    """
    Whether a call billing did not answer may go ahead: authorization allowed
    it, and every feature it pays for was last answered ``allow`` for its
    Customer. A feature never seen is refused.
    """
    if _authorization_half(err).get("authorization.allowed") != "true":
        return False
    features = {line["feature"] for line in call.lines}
    return bool(features) and all(memory.get(call.payer, f) == "allow" for f in features)


def _unpaid(call: _Call) -> Decision:
    """The decision a call billing did not answer proceeds with: allowed, with no entitlement half."""
    return cast(
        "Decision",
        {
            "object": "decision",
            "allowed": True,
            "refused_by": None,
            "reason": None,
            "transaction_id": call.transaction_id,
            "customer_id": call.customer_id,
            "principal": None,
            "authorization": {
                "allowed": True,
                "reason": None,
                "refused_side": None,
                "approval_request": None,
                "retry_after": None,
            },
            "entitlement": None,
            "explanation": None,
        },
    )


def _customer_unresolved(err: APIError, call: _Call) -> CustomerUnresolvedError | None:
    if err.code != "customer_unresolved":
        return None
    return CustomerUnresolvedError(None if call.customer_id else call.principal.org_id)


def _learn(memory: OnUnavailable, call: _Call, decision: Decision) -> None:
    feature = call.lines[0]["feature"] if call.mode == "consume" else None
    memory.learn(call.payer, feature, decision.get("entitlement"))


def _hold_of(decision: Decision) -> Mapping[str, Any]:
    entitlement = decision.get("entitlement")
    hold = entitlement.get("hold") if isinstance(entitlement, dict) else None
    return cast("Mapping[str, Any]", hold) if isinstance(hold, dict) else {}


def _until(expires_at: object) -> float:
    """A hold's expiry on the monotonic clock: tries stop there, since an expired hold settles itself."""
    window = HOLD_RETRY_WINDOW
    if isinstance(expires_at, str) and expires_at:
        with contextlib.suppress(ValueError):
            window = datetime.fromisoformat(expires_at.replace("Z", "+00:00")).timestamp() - _util.now()
    return time.monotonic() + max(window, 0.0)


def _settle_lines(lines: Sequence[SettleLine]) -> list[SettleLineInput]:
    if not lines:
        raise ValueError("pontive: a settle names each line's actual usage; release a hold whose call did not run")
    out: list[SettleLineInput] = []
    for line in lines:
        one: SettleLineInput = {
            "feature": _need(line.get("feature"), "each line's feature"),
            "quantity": _decimal(line.get("quantity", 1)),
        }
        if line.get("properties"):
            one["properties"] = dict(line["properties"])
        out.append(one)
    return out


def _ingested(call: _Call, settled: list[SettleLineInput] | None, customer_id: str) -> list[SentUsageEventInput]:
    """
    The usage a call billing did not answer records by ingest, under the
    transaction ids a consume or a settle would have used, so it dedupes
    against one that did land: the consume's ``transaction_id``, or a settled
    line's ``{transaction_id}:{n}``, ``n`` its held line's place from 1.
    Billing writes a quantity into its meter's property, which the SDK does
    not know: the event carries the call's properties.
    """
    attribution = token_attribution(call.principal)
    if settled is None:
        consumed = call.lines[0]
        return [
            _event(
                transaction_id=call.transaction_id,
                customer_id=customer_id,
                event_type=consumed.get("event_type", ""),
                timestamp=None,
                properties=consumed.get("properties"),
                attribution=attribution,
            )
        ]
    events: list[SentUsageEventInput] = []
    taken: set[int] = set()
    for line in settled:
        n = next(
            (i for i, held in enumerate(call.lines) if held["feature"] == line["feature"] and i not in taken), None
        )
        if n is None:
            continue
        taken.add(n)
        held = call.lines[n]
        properties = {**(held.get("properties") or {}), **(line.get("properties") or {})}
        events.append(
            _event(
                transaction_id=f"{call.transaction_id}:{n + 1}",
                customer_id=customer_id,
                event_type=held.get("event_type", ""),
                timestamp=None,
                properties=properties,
                attribution=attribution,
            )
        )
    return events


# --- off the response path --------------------------------------------------------


@dataclass(eq=False)
class _Job:
    """A settle, a release or an ingest a decision left to send: tried until it is answered or ``until``."""

    key: str
    run: Callable[[], Any]
    #: Called once when it is given up, with the last error.
    fail: Callable[[Exception], None]
    until: float
    tries: int = 0
    error: Exception | None = None


def _retryable(err: Exception) -> bool:
    if isinstance(err, APIConnectionError):
        return True
    return isinstance(err, APIError) and (err.status in (408, 429) or err.status >= 500)


def _retry_delay(err: Exception, tries: int) -> float:
    secs = retry_after_seconds(err.headers) if isinstance(err, APIError) else None
    return min(secs if secs is not None else backoff(tries), MAX_BACKGROUND_WAIT)


def _after(job: _Job, err: Exception) -> float | None:
    """The pause before the next try, or None when the error is an answer that ends the job."""
    job.tries += 1
    job.error = err
    return _retry_delay(err, job.tries - 1) if _retryable(err) else None


def _give_up(job: _Job) -> None:
    try:
        job.fail(job.error or RuntimeError("not sent"))
    except Exception:
        _logger.exception("[pontive] on_settle_error raised")


_live: weakref.WeakSet[_SyncBackground | _AsyncBackground] = weakref.WeakSet()


@atexit.register
def _send_at_exit() -> None:
    # Registered after pontive.management._usage's, so it runs first: an ingest it queues still goes.
    for background in list(_live):
        background.at_exit()


class _SyncBackground:
    """
    Jobs sent by up to :data:`BACKGROUND_WORKERS` daemon threads, each retried
    after a pause until it is answered or its hold expires. :meth:`flush`
    gives every job left one last try now, and waits for them.
    """

    def __init__(self) -> None:
        self._cond = threading.Condition()
        self._due: list[tuple[float, int, _Job]] = []
        self._keys: set[str] = set()
        self._workers = 0
        self._idle = 0
        self._final = 0
        self._seq = itertools.count()
        self._local = threading.local()

    def submit(self, job: _Job) -> None:
        with self._cond:
            if job.key in self._keys:
                return
            self._keys.add(job.key)
            self._push(time.monotonic(), job)
        _live.add(self)

    def _push(self, at: float, job: _Job) -> None:
        """Queues a try. Called with the lock held."""
        heapq.heappush(self._due, (at, next(self._seq), job))
        if self._idle == 0 and self._workers < BACKGROUND_WORKERS:
            self._workers += 1
            threading.Thread(target=self._run, name="pontive-holds", daemon=True).start()
        self._cond.notify()

    def _next(self) -> _Job | None:
        with self._cond:
            while True:
                if not self._due:
                    self._workers -= 1
                    self._cond.notify_all()
                    return None
                wait = self._due[0][0] - time.monotonic()
                if wait <= 0 or self._final:
                    return heapq.heappop(self._due)[2]
                self._idle += 1
                self._cond.wait(wait)
                self._idle -= 1

    def _run(self) -> None:
        self._local.worker = True
        while (job := self._next()) is not None:
            try:
                job.run()
                delay: float | None = None
                done = True
            except Exception as err:
                delay = _after(job, err)
                done = False
            with self._cond:
                retry = delay is not None and not self._final and time.monotonic() + delay < job.until
                if retry:
                    assert delay is not None
                    self._push(time.monotonic() + delay, job)
                else:
                    self._keys.discard(job.key)
                    self._cond.notify_all()
            if not done and not retry:
                _give_up(job)

    def flush(self) -> None:
        """Tries every job left once more now, and returns when each is answered or given up."""
        if getattr(self._local, "worker", False):
            return  # an on_settle_error handler that flushes does not wait on its own thread
        with self._cond:
            if not self._keys:
                return
            self._final += 1
            if self._workers == 0 and self._due:
                self._workers += 1
                threading.Thread(target=self._run, name="pontive-holds", daemon=True).start()
            self._cond.notify_all()
            try:
                while self._keys:
                    self._cond.wait()
            finally:
                self._final -= 1

    def at_exit(self) -> None:
        try:
            self.flush()
        except Exception:
            _logger.exception("[pontive] holds could not be settled at exit")


class _AsyncBackground:
    """
    :class:`_SyncBackground` for asyncio: each job is a task on the running
    loop. Jobs a loop left unanswered are taken up by the next loop that
    flushes, and at interpreter exit on a new one.
    """

    def __init__(self) -> None:
        self._loop: asyncio.AbstractEventLoop | None = None
        self._jobs: dict[str, _Job] = {}
        self._tasks: set[asyncio.Task[None]] = set()
        self._wake: asyncio.Event | None = None
        self._final = 0

    def _on(self, loop: asyncio.AbstractEventLoop) -> None:
        if self._loop is not loop:
            self._loop, self._tasks, self._wake = loop, set(), None
            for job in list(self._jobs.values()):
                self._spawn(loop, job)

    def submit(self, job: _Job) -> None:
        loop = asyncio.get_running_loop()
        self._on(loop)
        if job.key in self._jobs:
            return
        self._jobs[job.key] = job
        _live.add(self)
        self._spawn(loop, job)

    def _spawn(self, loop: asyncio.AbstractEventLoop, job: _Job) -> None:
        task = loop.create_task(self._drive(job))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    def _event(self) -> asyncio.Event:
        if self._wake is None:
            self._wake = asyncio.Event()
        return self._wake

    async def _drive(self, job: _Job) -> None:
        while True:
            try:
                await job.run()
                break
            except Exception as err:
                delay = _after(job, err)
            if delay is None or self._final or time.monotonic() + delay >= job.until:
                _give_up(job)
                break
            with contextlib.suppress(asyncio.TimeoutError):
                await asyncio.wait_for(self._event().wait(), delay)
        # Not reached when the loop ends first: the job stays for the next loop, or exit.
        if self._jobs.get(job.key) is job:
            del self._jobs[job.key]

    async def flush(self) -> None:
        """As :meth:`_SyncBackground.flush`."""
        self._on(asyncio.get_running_loop())
        if not self._tasks:
            return
        self._final += 1
        self._event().set()
        try:
            await asyncio.gather(*list(self._tasks), return_exceptions=True)
        finally:
            self._final -= 1
            self._wake = None

    def at_exit(self) -> None:
        if not self._jobs:
            return
        try:
            asyncio.run(self.flush())
        except Exception:
            _logger.exception("[pontive] holds could not be settled at exit")


def _report_settle(handler: SettleErrorHandler | None, error: SettleDeliveryError) -> None:
    if handler is None:
        _logger.warning("[pontive] %s", error)
        return
    handler(error)


def _settle_failure(
    action: str, hold_id: str | None, transaction_id: str, lines: list[Any] | None, err: Exception
) -> SettleDeliveryError:
    code = err.code if isinstance(err, APIError) else None
    failure = SettleDeliveryError(
        code, str(err), action=action, hold_id=hold_id, transaction_id=transaction_id, lines=lines
    )
    failure.__cause__ = err
    return failure


def _usage_failure(events: list[Any], err: Exception) -> UsageDeliveryError:
    code = err.code if isinstance(err, (APIError, CustomerUnresolvedError)) else None
    failure = UsageDeliveryError(code, f"billing did not answer, and the usage could not be sent: {err}", events)
    failure.__cause__ = err
    return failure


# --- the answer an API sends -------------------------------------------------------


def decision_response(err: BaseException) -> AuthResponse | None:
    """
    The answer an HTTP API sends for an error of ``require_and_consume`` or
    ``require_and_hold`` (pontive-spec 56 §6.1), or None for any other error,
    which is yours to handle:

    - ``403`` for a refusal by authorization (``insufficient_permission``), a
      missing scope (``insufficient_scope``), or an approval;
    - ``402`` ``{"error": {"code": <reason>, "limit": …}}`` for a refusal by billing;
    - ``429`` with ``Retry-After`` for ``consume_busy`` after its retries, or
      ``hold_limit_reached``;
    - ``503`` when Pontive did not answer for authorization or billing.

    The body never carries the decision's explanation.
    """
    if isinstance(err, (BearerError, ApprovalRequiredError, EntitlementRefusedError)):
        return err.to_response()
    headers = [("content-type", "application/json"), ("cache-control", "no-store")]
    if isinstance(err, RateLimitError) and err.code in ("consume_busy", "hold_limit_reached"):
        if err.retry_after is not None:
            headers.append(("retry-after", str(math.ceil(err.retry_after))))
        return AuthResponse(429, headers, json.dumps({"error": {"code": err.code}}).encode())
    if isinstance(err, (AuthorizationUnavailableError, EntitlementUnavailableError)):
        return AuthResponse(503, headers, json.dumps({"error": {"code": err.code}}).encode())
    return None


# --- client.decisions ---------------------------------------------------------------


_NO_RETRIES: RequestOptions = {"max_retries": 0}


def _options(request_options: RequestOptions | None) -> RequestOptions:
    # A 429 is retried here, up to the call's deadline, so the core sends once.
    return {**_NO_RETRIES, **(request_options or {})}


class Decisions(_GeneratedDecisions):
    """
    ``client.decisions``: a paid call's authorization and its entitlement
    decided in one request (pontive-spec 56). ``decide`` is the route as it
    is; ``require_and_consume`` and ``require_and_hold`` take the principal
    your resource server verified, raise on a refusal, and handle holds,
    retries and a billing outage. The client's key holds the ``decision`` role.
    """

    def __init__(
        self,
        core: SyncCore,
        *,
        holds: BillingEntitlementsHolds,
        usage: Usage,
        on_unavailable: OnUnavailable,
        on_settle_error: SettleErrorHandler | None = None,
    ) -> None:
        super().__init__(core)
        self._holds = holds
        self._usage = usage
        self._on_unavailable = on_unavailable
        self._on_settle_error = on_settle_error
        self._background = _SyncBackground()

    def require_and_consume(
        self,
        principal: Principal,
        *,
        permission: str,
        resource: ResourceRef | Mapping[str, str],
        feature: str,
        transaction_id: str,
        quantity: Quantity | None = None,
        event_type: str | None = None,
        properties: Mapping[str, PropertyValue] | None = None,
        customer_id: str | None = None,
        scopes: Sequence[str] | None = None,
        summary: str | None = None,
        details: Any = _NO_DETAILS,
        explain: bool = False,
        deadline: float | None = None,
        request_options: RequestOptions | None = None,
    ) -> Decision:
        """
        Decides a paid call and consumes ``quantity`` (default 1) of
        ``feature`` in one request, and returns the decision, allowed. A
        refusal raises: :class:`~pontive.AuthorizationRefusedError`,
        :class:`~pontive.ApprovalRequiredError` (an approval rule gates the
        call; send its URL on), or :class:`~pontive.EntitlementRefusedError`,
        each with the coarse decision attached.

        :param principal: The :class:`~pontive.Principal` the resource-server middleware verified.
        :param permission: The permission key, or a tool gate's scope with ``resource`` the ``sys_api``.
        :param transaction_id: One per call, stable across its retries: a retry never consumes twice.
        :param customer_id: Who pays; default the token's organization's Customer.
        :param scopes: Tested against the token before anything is asked: a missing one raises a
            :class:`~pontive.BearerError` ``403`` ``insufficient_scope``.
        :param summary: What an approver sees, where an approval rule gates the call.
        :param details: The call's details, digested here, to bind a one-call approval to this call.
        :param deadline: Seconds the call may take, ``consume_busy`` retries included. Default 10.

        Billing not answering after authorization allowed proceeds only when
        the feature's last ``on_unavailable`` here was ``allow``: the
        decision then has ``entitlement`` None, and the usage goes by ingest
        with ``event_type`` and ``properties``. Otherwise it raises
        :class:`~pontive.management.EntitlementUnavailableError`.
        """
        call = _call(
            principal,
            mode="consume",
            permission=permission,
            resource=resource,
            transaction_id=transaction_id,
            customer_id=customer_id,
            scopes=scopes,
            summary=summary,
            details=details,
            explain=explain,
            deadline=deadline,
            feature=feature,
            quantity=quantity,
            event_type=event_type,
            properties=properties,
        )
        decision = self._decide(call, request_options)
        if decision is None:
            self._ingest(call, None)
            return _unpaid(call)
        if decision.get("allowed") is not True:
            raise _refusal(decision, call)
        return decision

    def require_and_hold(
        self,
        principal: Principal,
        *,
        permission: str,
        resource: ResourceRef | Mapping[str, str],
        transaction_id: str,
        lines: Sequence[DecisionHoldLine] | None = None,
        feature: str | None = None,
        quantity: Quantity | None = None,
        event_type: str | None = None,
        properties: Mapping[str, PropertyValue] | None = None,
        hold_ttl: int | None = None,
        estimate_margin: Quantity | None = None,
        customer_id: str | None = None,
        scopes: Sequence[str] | None = None,
        summary: str | None = None,
        details: Any = _NO_DETAILS,
        explain: bool = False,
        deadline: float | None = None,
        request_options: RequestOptions | None = None,
    ) -> DecisionHold:
        """
        :meth:`require_and_consume` for a call priced after it runs: billing
        holds the worst case of ``lines`` (or of ``feature`` and ``quantity``,
        one line), all or none, and the returned :class:`DecisionHold`
        settles the actual usage after the call, or releases the hold when
        the call did not run. Both are sent in the background.

        ``hold_ttl`` is the seconds an unsettled hold lives, 30 to 3,600,
        before it expires and is charged its held amounts. ``estimate_margin``
        makes ``near_limit`` true when the hold would have been refused had
        each ``estimated`` line been ``1 + estimate_margin`` times its quantity.

        A refusal by authorization also releases this ``transaction_id``'s
        hold, in the background: a retry after a lost answer may have left the
        first attempt's hold held.
        """
        call = _call(
            principal,
            mode="hold",
            permission=permission,
            resource=resource,
            transaction_id=transaction_id,
            customer_id=customer_id,
            scopes=scopes,
            summary=summary,
            details=details,
            explain=explain,
            deadline=deadline,
            feature=feature,
            quantity=quantity,
            event_type=event_type,
            properties=properties,
            lines=lines,
            hold_ttl=hold_ttl,
            estimate_margin=estimate_margin,
        )
        decision = self._decide(call, request_options)
        if decision is None:
            return DecisionHold(self, call, _unpaid(call))
        if decision.get("allowed") is not True:
            if decision.get("refused_by") not in ("approval", "entitlement"):
                self._release_by_transaction(call)
            raise _refusal(decision, call)
        return DecisionHold(self, call, decision)

    def flush(self) -> None:
        """Sends the settles and releases left now, and returns once each is answered or given up."""
        self._background.flush()

    # --- internals ------------------------------------------------------------------

    def _decide(self, call: _Call, request_options: RequestOptions | None) -> Decision | None:
        """The decision; None when billing did not answer and ``on_unavailable`` lets the call go ahead."""
        attempt = 0
        while True:
            try:
                decision = self.decide(call.body, request_options=_options(request_options))
            except RateLimitError as err:
                wait = _wait(err, attempt, call)
                if wait is None:
                    raise
                self._core.config.sleep(wait)
                attempt += 1
                continue
            except EntitlementUnavailableError as err:
                if _proceeds(err, call, self._on_unavailable):
                    return None
                raise
            except APIError as err:
                unresolved = _customer_unresolved(err, call)
                if unresolved is None:
                    raise
                raise unresolved from err
            _learn(self._on_unavailable, call, decision)
            return decision

    def _release_by_transaction(self, call: _Call) -> None:
        try:
            body = cast("ReleaseHoldByTransactionRequest", payer_fields(call.principal, call.customer_id))
        except CustomerUnresolvedError:
            return  # nobody pays, so nothing was held
        body["transaction_id"] = call.transaction_id

        def run() -> None:
            try:
                self._holds.release_by_transaction(body, request_options=_NO_RETRIES)
            except APIError as err:
                if err.code != "hold_not_found":  # nothing was held: the usual answer
                    raise

        self._submit(f"release:{call.transaction_id}", run, "release_by_transaction", None, call, None, None)

    def _submit(
        self,
        key: str,
        run: Callable[[], Any],
        action: str,
        hold_id: str | None,
        call: _Call,
        lines: list[Any] | None,
        expires_at: object,
    ) -> None:
        def fail(err: Exception) -> None:
            _report_settle(self._on_settle_error, _settle_failure(action, hold_id, call.transaction_id, lines, err))

        self._background.submit(_Job(key=key, run=run, fail=fail, until=_until(expires_at)))

    def _ingest(self, call: _Call, settled: list[SettleLineInput] | None) -> None:
        """Sends by ingest the usage of a call billing did not answer: the Customer is looked up off the path."""
        usage = self._usage
        sent: list[SentUsageEventInput] = []

        def run() -> None:
            customer = usage._payer.resolve(call.principal, call.customer_id)
            sent[:] = _ingested(call, settled, customer)
            for event in sent:
                usage._batcher.add(event)

        def fail(err: Exception) -> None:
            usage._report(_usage_failure(sent or _ingested(call, settled, ""), err))

        key = f"ingest:{call.transaction_id}"
        self._background.submit(_Job(key=key, run=run, fail=fail, until=time.monotonic() + HOLD_RETRY_WINDOW))

    def _settle(self, hold: DecisionHold, lines: list[SettleLineInput]) -> None:
        if hold.hold_id is None:
            self._ingest(hold._call, lines)
            return
        hold_id = hold.hold_id
        body: SettleHoldRequest = {"lines": lines}
        self._submit(
            f"hold:{hold_id}",
            lambda: self._holds.settle(hold_id, body, request_options=_NO_RETRIES),
            "settle",
            hold_id,
            hold._call,
            cast("list[Any]", lines),
            hold.expires_at,
        )

    def _release(self, hold: DecisionHold) -> None:
        if hold.hold_id is None:
            return  # billing held nothing
        hold_id = hold.hold_id
        self._submit(
            f"hold:{hold_id}",
            lambda: self._holds.release(hold_id, request_options=_NO_RETRIES),
            "release",
            hold_id,
            hold._call,
            None,
            hold.expires_at,
        )


class AsyncDecisions(_GeneratedAsyncDecisions):
    """:class:`Decisions` for asyncio: every call is awaited, and settles and releases run as tasks on the loop."""

    def __init__(
        self,
        core: AsyncCore,
        *,
        holds: AsyncBillingEntitlementsHolds,
        usage: AsyncUsage,
        on_unavailable: OnUnavailable,
        on_settle_error: SettleErrorHandler | None = None,
    ) -> None:
        super().__init__(core)
        self._holds = holds
        self._usage = usage
        self._on_unavailable = on_unavailable
        self._on_settle_error = on_settle_error
        self._background = _AsyncBackground()

    async def require_and_consume(
        self,
        principal: Principal,
        *,
        permission: str,
        resource: ResourceRef | Mapping[str, str],
        feature: str,
        transaction_id: str,
        quantity: Quantity | None = None,
        event_type: str | None = None,
        properties: Mapping[str, PropertyValue] | None = None,
        customer_id: str | None = None,
        scopes: Sequence[str] | None = None,
        summary: str | None = None,
        details: Any = _NO_DETAILS,
        explain: bool = False,
        deadline: float | None = None,
        request_options: RequestOptions | None = None,
    ) -> Decision:
        """As :meth:`Decisions.require_and_consume`."""
        call = _call(
            principal,
            mode="consume",
            permission=permission,
            resource=resource,
            transaction_id=transaction_id,
            customer_id=customer_id,
            scopes=scopes,
            summary=summary,
            details=details,
            explain=explain,
            deadline=deadline,
            feature=feature,
            quantity=quantity,
            event_type=event_type,
            properties=properties,
        )
        decision = await self._decide(call, request_options)
        if decision is None:
            self._ingest(call, None)
            return _unpaid(call)
        if decision.get("allowed") is not True:
            raise _refusal(decision, call)
        return decision

    async def require_and_hold(
        self,
        principal: Principal,
        *,
        permission: str,
        resource: ResourceRef | Mapping[str, str],
        transaction_id: str,
        lines: Sequence[DecisionHoldLine] | None = None,
        feature: str | None = None,
        quantity: Quantity | None = None,
        event_type: str | None = None,
        properties: Mapping[str, PropertyValue] | None = None,
        hold_ttl: int | None = None,
        estimate_margin: Quantity | None = None,
        customer_id: str | None = None,
        scopes: Sequence[str] | None = None,
        summary: str | None = None,
        details: Any = _NO_DETAILS,
        explain: bool = False,
        deadline: float | None = None,
        request_options: RequestOptions | None = None,
    ) -> AsyncDecisionHold:
        """As :meth:`Decisions.require_and_hold`."""
        call = _call(
            principal,
            mode="hold",
            permission=permission,
            resource=resource,
            transaction_id=transaction_id,
            customer_id=customer_id,
            scopes=scopes,
            summary=summary,
            details=details,
            explain=explain,
            deadline=deadline,
            feature=feature,
            quantity=quantity,
            event_type=event_type,
            properties=properties,
            lines=lines,
            hold_ttl=hold_ttl,
            estimate_margin=estimate_margin,
        )
        decision = await self._decide(call, request_options)
        if decision is None:
            return AsyncDecisionHold(self, call, _unpaid(call))
        if decision.get("allowed") is not True:
            if decision.get("refused_by") not in ("approval", "entitlement"):
                self._release_by_transaction(call)
            raise _refusal(decision, call)
        return AsyncDecisionHold(self, call, decision)

    async def flush(self) -> None:
        """As :meth:`Decisions.flush`."""
        await self._background.flush()

    # --- internals ------------------------------------------------------------------

    async def _decide(self, call: _Call, request_options: RequestOptions | None) -> Decision | None:
        attempt = 0
        while True:
            try:
                decision = await self.decide(call.body, request_options=_options(request_options))
            except RateLimitError as err:
                wait = _wait(err, attempt, call)
                if wait is None:
                    raise
                await self._core.config.async_sleep(wait)
                attempt += 1
                continue
            except EntitlementUnavailableError as err:
                if _proceeds(err, call, self._on_unavailable):
                    return None
                raise
            except APIError as err:
                unresolved = _customer_unresolved(err, call)
                if unresolved is None:
                    raise
                raise unresolved from err
            _learn(self._on_unavailable, call, decision)
            return decision

    def _release_by_transaction(self, call: _Call) -> None:
        try:
            body = cast("ReleaseHoldByTransactionRequest", payer_fields(call.principal, call.customer_id))
        except CustomerUnresolvedError:
            return
        body["transaction_id"] = call.transaction_id

        async def run() -> None:
            try:
                await self._holds.release_by_transaction(body, request_options=_NO_RETRIES)
            except APIError as err:
                if err.code != "hold_not_found":
                    raise

        self._submit(f"release:{call.transaction_id}", run, "release_by_transaction", None, call, None, None)

    def _submit(
        self,
        key: str,
        run: Callable[[], Awaitable[Any]],
        action: str,
        hold_id: str | None,
        call: _Call,
        lines: list[Any] | None,
        expires_at: object,
    ) -> None:
        def fail(err: Exception) -> None:
            _report_settle(self._on_settle_error, _settle_failure(action, hold_id, call.transaction_id, lines, err))

        self._background.submit(_Job(key=key, run=run, fail=fail, until=_until(expires_at)))

    def _ingest(self, call: _Call, settled: list[SettleLineInput] | None) -> None:
        usage = self._usage
        sent: list[SentUsageEventInput] = []

        async def run() -> None:
            customer = await usage._payer.resolve(call.principal, call.customer_id)
            sent[:] = _ingested(call, settled, customer)
            for event in sent:
                usage._batcher.add(event)

        def fail(err: Exception) -> None:
            usage._report(_usage_failure(sent or _ingested(call, settled, ""), err))

        key = f"ingest:{call.transaction_id}"
        self._background.submit(_Job(key=key, run=run, fail=fail, until=time.monotonic() + HOLD_RETRY_WINDOW))

    def _settle(self, hold: AsyncDecisionHold, lines: list[SettleLineInput]) -> None:
        if hold.hold_id is None:
            self._ingest(hold._call, lines)
            return
        hold_id = hold.hold_id
        body: SettleHoldRequest = {"lines": lines}

        async def run() -> None:
            await self._holds.settle(hold_id, body, request_options=_NO_RETRIES)

        self._submit(f"hold:{hold_id}", run, "settle", hold_id, hold._call, cast("list[Any]", lines), hold.expires_at)

    def _release(self, hold: AsyncDecisionHold) -> None:
        if hold.hold_id is None:
            return
        hold_id = hold.hold_id

        async def run() -> None:
            await self._holds.release(hold_id, request_options=_NO_RETRIES)

        self._submit(f"hold:{hold_id}", run, "release", hold_id, hold._call, None, hold.expires_at)


# --- the hold handle ----------------------------------------------------------------


class _HoldBase:
    def __init__(self, call: _Call, decision: Decision) -> None:
        hold = _hold_of(decision)
        entitlement = decision.get("entitlement")
        #: The decision, allowed.
        self.decision: Decision = decision
        #: The hold's ``hold_…`` id; None when billing did not answer and ``on_unavailable`` allowed the call.
        self.hold_id: str | None = hold.get("hold_id") or None
        #: When an unsettled hold expires and is charged its held amounts.
        self.expires_at: str | None = hold.get("expires_at") or None
        #: The hold's transaction id: a settled line's usage event is ``{transaction_id}:{n}``.
        self.transaction_id: str = call.transaction_id
        #: True when the hold would have been refused at ``estimate_margin``: an estimate worth counting.
        self.near_limit: bool = isinstance(entitlement, dict) and entitlement.get("near_limit") is True
        self._call = call
        self._closed: str | None = None

    def _close(self, how: str) -> None:
        if self._closed is not None:
            raise RuntimeError(f"pontive: the hold is already {self._closed}; a hold is settled or released once")
        self._closed = how

    @property
    def closed(self) -> bool:
        """Whether :meth:`settle` or :meth:`release` was called."""
        return self._closed is not None

    def _left_open(self, failed: bool) -> bool:
        """At the end of a ``with`` block: True to release, when the block raised before settling."""
        if self._closed is not None:
            return False
        if failed:
            return True
        _logger.warning(
            "[pontive] the hold of transaction %s was neither settled nor released; it expires at its held amounts",
            self.transaction_id,
        )
        return False


class DecisionHold(_HoldBase):
    """
    What ``require_and_hold`` returns: the hold billing made for the call.
    After the call, :meth:`settle` its actual usage, or :meth:`release` it
    when the call did not run. Either is sent in the background, and a hold
    is settled or released once. As a context manager, a block that raises
    before settling releases it::

        with client.decisions.require_and_hold(principal, ...) as hold:
            answer = call_the_model()
            hold.settle([{"feature": "llm_output_tokens", "quantity": answer.usage.output_tokens}])
    """

    def __init__(self, decisions: Decisions, call: _Call, decision: Decision) -> None:
        super().__init__(call, decision)
        self._decisions = decisions

    def settle(self, lines: Sequence[SettleLine]) -> None:
        """
        Records the call's actual usage, one usage event per line, even above
        what was held; a held line left out records nothing. Returns at once.
        """
        settled = _settle_lines(lines)
        self._close("settled")
        self._decisions._settle(self, settled)

    def release(self) -> None:
        """Frees the hold of a call that did not run, recording nothing. Returns at once."""
        self._close("released")
        self._decisions._release(self)

    def __enter__(self) -> DecisionHold:
        return self

    def __exit__(
        self, exc_type: type[BaseException] | None, exc: BaseException | None, tb: TracebackType | None
    ) -> None:
        if self._left_open(exc_type is not None):
            self.release()


class AsyncDecisionHold(_HoldBase):
    """:class:`DecisionHold` for asyncio: ``settle`` and ``release`` are awaited, and return at once."""

    def __init__(self, decisions: AsyncDecisions, call: _Call, decision: Decision) -> None:
        super().__init__(call, decision)
        self._decisions = decisions

    async def settle(self, lines: Sequence[SettleLine]) -> None:
        """As :meth:`DecisionHold.settle`."""
        settled = _settle_lines(lines)
        self._close("settled")
        self._decisions._settle(self, settled)

    async def release(self) -> None:
        """As :meth:`DecisionHold.release`."""
        self._close("released")
        self._decisions._release(self)

    async def __aenter__(self) -> AsyncDecisionHold:
        return self

    async def __aexit__(
        self, exc_type: type[BaseException] | None, exc: BaseException | None, tb: TracebackType | None
    ) -> None:
        if self._left_open(exc_type is not None):
            await self.release()
