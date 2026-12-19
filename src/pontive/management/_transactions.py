"""
A paid call's transaction: ``client.transactions``, the generated namespace with
``require_and_consume`` and ``require_and_hold`` written by hand beside its
``authorize`` (pontive-spec 56 §5, §6.1; 33, *SDK*).

One request to ``POST /v1/transactions/authorize`` answers both halves: may
this principal do it, and is it paid for. A refusal raises a typed error with the coarse
decision attached. ``require_and_hold`` returns a handle whose settle or
release is sent off the response path, in the background, retried, keyed by
the hold id, until billing answers or the hold expires.

- **Scopes first** (56 D7): ``scopes`` are tested against the verified
  principal before the request; a missing one asks nothing.
- **No local fast path** (56 D8): a paid call always asks.
- **The call and the API** (56 §5.1, §5.5; 58 §12 findings 1, 2): every
  decision sends the :class:`DecisionCall` it pays for as ``call_digest``, and
  the API the token was verified for as ``audience``. A replay of a
  transaction id must be the same call, within 24 hours and at most 3 times:
  another call is :class:`IdempotencyKeyReusedError`, a late or fourth replay
  :class:`IdempotencyKeyExhaustedError`, both ``422``, and the call must not
  run until it is sent with a new transaction id.
- **``consume_busy``** and any other ``429`` are retried after their
  ``Retry-After``, with the same ``transaction_id``, up to the call's deadline.
- **A refusal by authorization in hold mode** releases that
  ``transaction_id``'s hold in the background, which a retry after a lost
  answer may have left held (56 §5.5).
- **Billing down** (56 §5.8, the plan's U2): ``503 entitlement_unavailable``
  after authorization allowed applies the feature's ``on_unavailable``, the
  last value billing answered for the Customer and feature in this process. A
  feature never seen is refused. When it allows, the call proceeds with
  ``entitlement_unavailable`` true on its decision, and its usage is recorded
  in the background once billing answers, by billing's record-only consume:
  under the same transaction id in consume mode, and in hold mode one per
  settled line under ``{transaction_id}:{n}``, the ids a settle gives them,
  then a release of the hold that may have landed. Each carries the call's
  ``call_digest``, which billing compares with a write that landed.
"""

from __future__ import annotations

import asyncio
import atexit
import contextlib
import hashlib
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
from decimal import Decimal, InvalidOperation
from types import TracebackType
from typing import TYPE_CHECKING, Any, Literal, TypedDict, cast

from .. import _util
from ..approval import ApprovalContext, approval_request_of, call_digest, details_digest
from ..authorization import ResourceRef
from ..errors import (
    ApprovalRequiredError,
    AuthorizationRefusedError,
    BearerError,
    CallerError,
    EntitlementRefusedError,
    InsufficientScopeError,
    TransactionIdRequiredError,
    approval_error,
)
from ..http import AuthResponse
from ..resource_server import Principal
from ._core import RequestOptions, backoff
from ._errors import (
    APIConnectionError,
    APIError,
    AuthorizationUnavailableError,
    CustomerUnresolvedError,
    EntitlementUnavailableError,
    IdempotencyKeyExhaustedError,
    IdempotencyKeyReusedError,
    RateLimitError,
    SettleDeliveryError,
    retry_after_seconds,
)
from ._generated.namespaces import AsyncTransactions as _GeneratedAsyncTransactions
from ._generated.namespaces import Transactions as _GeneratedTransactions
from ._usage import (
    OnUnavailable,
    PropertyValue,
    Quantity,
    _attribute,
    _consume_body,
    _decimal,
    payer_fields,
    payer_key,
    token_attribution,
)

if TYPE_CHECKING:
    from ._core import AsyncCore, SyncCore
    from ._generated.namespaces import AsyncBillingEntitlements, BillingEntitlements
    from ._generated.types import (
        ConsumeEntitlementRequest,
        CreateHoldRequest,
        Decision,
        DecisionLine,
        DecisionRequest,
        DecisionResource,
        ReleaseHoldByTransactionRequest,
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

# The words of each CallerError the SDK raises, each written once and never with a value the caller
# sent: what cannot be decided, and where the caller can say, what to send instead. pontive-go's.
_TRANSACTION_ID_FORM = "1 to 128 printable ASCII characters"
_UNCANONICAL = "a member is named twice, a number is out of range, or a string is not UTF-8"
#: A transaction id the decision route would refuse, wherever the server read it from.
_CALLER_TRANSACTION_ID = f"the call's transaction id is not {_TRANSACTION_ID_FORM}"
#: A tool call's transaction id the decision route would refuse, read from its idempotency_key argument or
#: made from its session: one the caller fixes with a key of its own. Pontive Tollgate's words.
_CALLER_IDEMPOTENCY_KEY = (
    f"the call's transaction id is invalid; call again with an idempotency_key argument of {_TRANSACTION_ID_FORM}"
)
#: A call's arguments RFC 8785 refuses.
_CALLER_ARGUMENTS_CANONICAL = f"the call's arguments cannot be canonicalized: {_UNCANONICAL}"
#: An approval's details RFC 8785 refuses.
_CALLER_DETAILS_CANONICAL = f"the call's details cannot be canonicalized: {_UNCANONICAL}"
#: The longest transaction id billing records, and so the decision route takes.
_MAX_TRANSACTION_ID = 128


def _transaction_id_problem(transaction_id: str) -> str | None:
    """Why the decision route would refuse a transaction id that is not empty, for the log; None when it takes it."""
    if len(transaction_id) > _MAX_TRANSACTION_ID:
        return f"it is {len(transaction_id)} characters, more than {_MAX_TRANSACTION_ID}"
    for i, char in enumerate(transaction_id):
        if not " " <= char <= "~":
            return f"its character {i} is not printable ASCII"
    return None


def _details_digest(details: Any) -> str:
    """
    :func:`~pontive.details_digest` of a call's details: details RFC 8785
    refuses, a number out of range or a string UTF-8 cannot encode, are a
    :class:`~pontive.CallerError`; a value JSON cannot hold is the server's.
    """
    try:
        return details_digest(details)
    except TypeError:
        raise
    except ValueError as err:
        raise CallerError(_CALLER_DETAILS_CANONICAL, err) from err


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


#: The argument a paid MCP tool call carries its idempotency key in, read as the call's transaction id
#: when the tool's map gives none (pontive-spec 56 §6.2, 58 §12 finding 3). Declare it in a paid tool's
#: input schema, a string, so a client can repeat a call it lost the answer to without paying twice.
IDEMPOTENCY_KEY_ARGUMENT = "idempotency_key"


@dataclass(frozen=True)
class DecisionCall:
    """
    The call a decision pays for (pontive-spec 56 §5.1, 58 §12 finding 1).
    Every decision sends its :meth:`digest` as ``call_digest``: a replay of a
    transaction id must be the same call, or billing refuses it
    :class:`IdempotencyKeyReusedError`, and it replays a call at most 3 times
    within 24 hours, then :class:`IdempotencyKeyExhaustedError`.

    A ``{"name": …, "arguments": …}`` mapping is taken in its place.
    """

    #: A tool's name, ``"pay_invoice"``; or a route's method in uppercase, a space and its path template
    #: from the server's root, each path parameter written ``{name}``: ``"POST /v1/invoices/{id}/pay"``,
    #: as OpenAPI and Pontive Tollgate's map write it. :func:`pontive.fastapi.route_call` names a FastAPI route.
    name: str
    #: A tool's arguments, as sent; or a route's details, by default its path parameters and query,
    #: ``{"path": {name: value}, "query": {name: [values]}}``. None digests as ``{}``.
    arguments: Any = None

    def digest(self) -> str:
        """The call's ``call_digest``: :func:`pontive.call_digest` of its name and arguments."""
        return _call_digest(self)


def _call_digest(call: object) -> str:
    name: object = None
    arguments: Any = None
    if isinstance(call, DecisionCall):
        name, arguments = call.name, call.arguments
    elif isinstance(call, Mapping):
        name, arguments = call.get("name"), call.get("arguments")
    elif call is not None:
        raise TypeError("pontive: a decision's call is a DecisionCall, or a mapping with its name and arguments")
    if not isinstance(name, str) or not name:
        raise ValueError(
            "pontive: a decision needs its call, whose digest it sends: the tool's name, or the route's method and"
            " path template"
        )
    try:
        return call_digest(name, arguments)
    except TypeError as err:
        # A value JSON cannot hold, which no caller sends: the server's to fix.
        raise ValueError(f"pontive: the call {name} cannot be digested: {err}") from err
    except ValueError as err:
        # A number out of range or a string UTF-8 cannot encode: the arguments as the caller sent them.
        raise CallerError(_CALLER_ARGUMENTS_CANONICAL, err) from err


def tool_transaction_id(
    mapped: str | None,
    arguments: Mapping[str, Any] | None,
    session_id: str | None,
    request_id: str | int | None,
) -> str:
    """
    A paid MCP tool call's transaction id, in the order pontive-spec 56 §6.2
    and 58 D7 decide: ``mapped``, the tool map's, when it is not empty; else
    the call's ``idempotency_key`` argument when it is a string that is not
    empty, any other value read as none; else :func:`session_transaction_id`,
    from the MCP session id and the JSON-RPC request id, stable across the
    transport's retries of one call. A stateless server, as MCP 2026-07-28 is
    served, has no session id, so a call with neither of the first two raises
    :class:`~pontive.TransactionIdRequiredError`, and is not run.

    A transaction id read from the argument, or made from the session, that
    is not 1 to 128 printable ASCII characters, such as one a long JSON-RPC
    request id makes, raises :class:`~pontive.CallerError`, the caller's to
    fix with a key of its own. ``mapped`` is returned as it is: the decision
    refuses one out of bounds.
    """
    if isinstance(mapped, str) and mapped:
        return mapped
    key = arguments.get(IDEMPOTENCY_KEY_ARGUMENT) if isinstance(arguments, Mapping) else None
    transaction_id = key if isinstance(key, str) and key else None
    source = f"the {IDEMPOTENCY_KEY_ARGUMENT} argument"
    if transaction_id is None:
        try:
            transaction_id = session_transaction_id(session_id, request_id)
        except TransactionIdRequiredError:
            raise TransactionIdRequiredError(
                "pontive: the tool's map gives no transaction id, the call has no idempotency_key argument, and"
                " there is no MCP session id and JSON-RPC request id"
            ) from None
        source = "the transaction id made from the MCP session id and the JSON-RPC request id"
    problem = _transaction_id_problem(transaction_id)
    if problem is not None:
        raise CallerError(_CALLER_IDEMPOTENCY_KEY, ValueError(f"{source}: {problem}"))
    return transaction_id


def session_transaction_id(session_id: str | None, request_id: str | int | None) -> str:
    """
    A paid MCP tool call's transaction id when neither the tool's map nor the
    call's ``idempotency_key`` argument gives one (pontive-spec 56 §6.2, 58
    D7): ``"{h}:{id}"``, ``h`` the first 32 lowercase hex characters of the
    SHA-256 of the MCP session id's bytes, and ``id`` the JSON-RPC request id,
    a string's value or a number as sent. MCP bounds no session id,
    agentgateway's run to 228 characters, and a transaction id holds at most
    128, so the session id is hashed whatever its length. The same call on the
    same session is the same id on every retry, in every Pontive SDK and in
    Pontive Tollgate.

    No session id, as on a stateless server, or no request id, which a
    JSON-RPC ``null`` is too, raises :class:`~pontive.TransactionIdRequiredError`.
    """
    if not isinstance(session_id, str) or not session_id:
        raise TransactionIdRequiredError("pontive: there is no MCP session id")
    if request_id is None or isinstance(request_id, bool):
        raise TransactionIdRequiredError("pontive: the call has no JSON-RPC request id")
    return f"{hashlib.sha256(session_id.encode()).hexdigest()[:32]}:{request_id}"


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


def _scope_error(principal: Principal, scopes: Sequence[str] | None) -> InsufficientScopeError | None:
    """56 D7: the caller's scope conjunct, tested before anything is asked."""
    missing = [s for s in scopes or () if s not in principal.scopes]
    return InsufficientScopeError(scopes or (), missing) if missing else None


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
    #: The call's ``call_digest``, sent with the decision and with each late write.
    call_digest: str
    event_type: str | None = None
    properties: Mapping[str, PropertyValue] | None = None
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
    transaction_id: str | None,
    call: DecisionCall | Mapping[str, Any],
    customer_id: str | None,
    scopes: Sequence[str] | None,
    approval: ApprovalContext | None,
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
        raise TransactionIdRequiredError()
    problem = _transaction_id_problem(transaction_id)
    if problem is not None:
        # The server reads it from the call, so the caller's to fix: nothing is asked.
        raise CallerError(_CALLER_TRANSACTION_ID, ValueError(f"transaction_id: {problem}"))
    digest = _call_digest(call)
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
        "call_digest": digest,
    }
    if who.audience:
        # The API the token was verified for: Pontive refuses a token minted for another (58 §12 finding 2).
        body["audience"] = who.audience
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
    if approval is not None:
        if approval.request_id:
            raise ValueError("pontive: a decision finds its approval request itself; it takes no request_id")
        body["approval"] = cast("Any", approval.context()["approval"])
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
        call_digest=digest,
        event_type=event_type or None,
        properties=properties or None,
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
        err = approval_error(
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
    """
    The decision a call billing did not answer proceeds with: allowed, with
    no entitlement half, and ``entitlement_unavailable`` true.
    """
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
            "entitlement_unavailable": True,
        },
    )


def _learn(memory: OnUnavailable, call: _Call, answer: object) -> None:
    feature = call.lines[0]["feature"] if call.mode == "consume" else None
    memory.learn(call.payer, feature, answer)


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


class _NotPaid(Exception):
    """A late write billing refused once it answered: the call ran unpaid."""

    def __init__(self, answer: Mapping[str, Any]) -> None:
        reason = answer.get("reason")
        #: Why billing refused, ``not_entitled`` when it named nothing.
        self.code: str = reason if isinstance(reason, str) and reason else "not_entitled"
        self.answer = answer
        super().__init__(f"billing refused the usage of a call it did not answer for: {self.code}")


def _consume_later(call: _Call) -> ConsumeEntitlementRequest:
    """
    The usage a call billing did not answer records once it does: the same
    feature, quantity and transaction id, naming the payer as the decision
    did, with the token's attribution, so it dedupes against a consume that
    landed, and the call's digest, which billing compares with its. The late
    write sends it record-only.
    """
    body = _consume_body(
        payer_fields(call.principal, call.customer_id),
        call.body["feature"],
        call.transaction_id,
        call.body.get("quantity"),
        call.event_type,
        call.properties,
        token_attribution(call.principal),
    )
    body["call_digest"] = call.call_digest
    return body


def _hold_later(call: _Call) -> CreateHoldRequest:
    """
    The hold a call billing did not answer would have made: who pays, who
    used, the call's digest, and the decision's lines, which its settle's
    lines are recorded against.
    """
    body = cast(
        "CreateHoldRequest",
        {
            **payer_fields(call.principal, call.customer_id),
            "transaction_id": call.transaction_id,
            "call_digest": call.call_digest,
            "lines": call.body.get("lines") or call.lines,
        },
    )
    if "hold_ttl" in call.body:
        body["ttl"] = call.body["hold_ttl"]
    if "estimate_margin" in call.body:
        body["estimate_margin"] = call.body["estimate_margin"]
    _attribute(body, token_attribution(call.principal))
    return body


# --- off the response path --------------------------------------------------------


@dataclass(eq=False)
class _Job:
    """A settle, a release or a consume a decision left to send: tried until it is answered or ``until``."""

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
    code = getattr(err, "code", None)
    code = code if isinstance(code, str) else None
    failure = SettleDeliveryError(
        code, str(err), action=action, hold_id=hold_id, transaction_id=transaction_id, lines=lines
    )
    failure.__cause__ = err
    return failure


# --- the answer an API sends -------------------------------------------------------


#: What an API answers for a transaction id billing will not replay, the same words in every Pontive SDK.
_REPLAY_REFUSALS = {
    "idempotency_key_reused": "This idempotency key was already used for a different call. Send the call again with a"
    " new key.",
    "idempotency_key_exhausted": "This idempotency key can no longer be replayed. Send the call again with a new key.",
}


def decision_response(err: BaseException) -> AuthResponse | None:
    """
    The answer an HTTP API sends for an error of ``require_and_consume`` or
    ``require_and_hold`` (pontive-spec 56 §6.1), or None for any other error,
    which is yours to handle:

    - ``400`` ``transaction_id_required`` for a call without its transaction id;
    - ``400`` ``invalid_request`` for a :class:`~pontive.CallerError`, a call
      its caller can fix, with its message: a transaction id that is not 1 to
      128 printable ASCII characters, or arguments RFC 8785 cannot
      canonicalize;
    - ``401`` ``invalid_token`` for a token the route did not verify;
    - ``403`` for a refusal by authorization (``insufficient_permission``), a
      missing scope (``insufficient_scope``), or an approval;
    - ``402`` ``{"error": {"code": <reason>, "limit": …}}`` for a refusal by billing;
    - ``422`` ``idempotency_key_reused`` or ``idempotency_key_exhausted`` for a
      transaction id billing will not replay: the call was not run, and needs
      a new key;
    - ``429`` with ``Retry-After`` for ``consume_busy`` after its retries, or
      ``hold_limit_reached``;
    - ``503`` when Pontive did not answer for authorization or billing.

    The body never carries the decision's explanation, nor any error's own
    text.
    """
    if isinstance(
        err, (BearerError, ApprovalRequiredError, EntitlementRefusedError, TransactionIdRequiredError, CallerError)
    ):
        return err.to_response()
    if isinstance(err, APIError) and err.code == "invalid_token":
        # The token the route did not verify: the caller gets a new one.
        return BearerError(
            401, "invalid_token", 'Bearer error="invalid_token"', "Pontive did not accept the token"
        ).to_response()
    headers = [("content-type", "application/json"), ("cache-control", "no-store")]
    if isinstance(err, (IdempotencyKeyReusedError, IdempotencyKeyExhaustedError)):
        code = "idempotency_key_reused" if isinstance(err, IdempotencyKeyReusedError) else "idempotency_key_exhausted"
        return AuthResponse(
            422, headers, json.dumps({"error": {"code": code, "message": _REPLAY_REFUSALS[code]}}).encode()
        )
    if isinstance(err, RateLimitError) and err.code in ("consume_busy", "hold_limit_reached"):
        if err.retry_after is not None:
            headers.append(("retry-after", str(math.ceil(err.retry_after))))
        return AuthResponse(429, headers, json.dumps({"error": {"code": err.code}}).encode())
    if isinstance(err, (AuthorizationUnavailableError, EntitlementUnavailableError)):
        return AuthResponse(503, headers, json.dumps({"error": {"code": err.code}}).encode())
    return None


def undecided_response(err: BaseException) -> AuthResponse:
    """
    The answer to a paid call that cannot be decided as sent, as the HTTP
    middleware gives it for an error from the functions that read the
    request: ``400`` ``invalid_request`` with the message of the
    :class:`~pontive.CallerError` it is, or in the same words whatever else
    it says, ``"The call could not be decided as sent."``. ``err`` is
    logged, and its text never answered.
    """
    _logger.warning("[pontive] a paid call could not be decided as sent; it is refused invalid_request", exc_info=err)
    return err.to_response() if isinstance(err, CallerError) else CallerError().to_response()


# --- client.transactions ---------------------------------------------------------------


_NO_RETRIES: RequestOptions = {"max_retries": 0}


def _options(request_options: RequestOptions | None) -> RequestOptions:
    # A 429 is retried here, up to the call's deadline, so the core sends once.
    return {**_NO_RETRIES, **(request_options or {})}


# --- the late write: RECORD-ONLY CONSUME SWITCH ------------------------------------------
#
# The one place a paid call's usage is written after a billing outage (56 §5.8, the plan's
# U2): the call went ahead on ``on_unavailable``, so nothing was consumed or held, and its
# usage is sent here, in the background, once billing answers. ``require_and_consume``,
# ``require_and_hold`` and ``pontive.ai`` all write through these four functions.
#
# Each write is billing's record-only consume, ``POST /v1/entitlements/consume`` with
# ``record_only`` true (39, Check, list, consume, Record-only; billing-svc P162): it records
# the usage event without deciding, so allowance, balance, budget and actor limits never
# refuse it, and it is idempotent on its transaction id. Its ids are those a write that
# landed recorded, so the usage is never counted twice:
#
# - Consume mode: one record-only consume under the plain transaction id, the id of the
#   event a consume that landed recorded. Billing answers that event, replayed.
# - Hold mode and pontive.ai: :class:`LateHold`, one record-only consume per settled line
#   above zero, under ``{transaction_id}:{n}``, n the place from 1 of the held line it
#   settles, as billing's settle and expiry number a line's event: each settle line takes the
#   first held line of its feature not yet taken. A hold that landed with its answer lost,
#   settled or expired later, records nothing again for such a line and answers the event
#   recorded here (billing-svc 78ebb19d, ``holds_settle.go`` and the settle statement). Each
#   event carries the held line's event type, and its properties with the settle line's set
#   over them, the call marker included, as a settle records them, and the hold's
#   attribution and ``call_digest``: a paid call's, which billing compares with the digest a
#   write that landed kept, though a record-only consume is exempt from the replay window
#   and count; none for a metered LLM call's hold, which has none. Once every line is
#   recorded, a hold that may have landed is released by its transaction id,
#   ``hold_not_found`` or ``hold_closed`` being nothing to release: left to expire, it would
#   record its unrecorded held lines at their held amounts, a line of zero held at its
#   estimate with the call marker among them. A line refused leaves the hold to
#   expire, the backstop.
#
# The lines go in order in one background job; a retry resumes at the first line billing has
# not answered, so a line recorded is not sent again. A line billing refuses, which it does
# only on validation and while billing is off, is reported to on_settle_error, and the rest
# are still recorded. A line the hold lacks is refused as billing's settle refuses it,
# ``hold_lines_invalid``, and nothing is recorded. The client's key needs
# ``sys:meter:ingest``, in the decision role.


class _LinesInvalid(Exception):
    """A settle naming a feature its hold has not, or more lines of one than it holds."""

    #: As billing's settle refuses it.
    code = "hold_lines_invalid"


#: Receives a late write's refusal: ``record_only`` and the lines not recorded, or ``release_by_transaction``.
LateReport = Callable[[str, Exception, "list[SettleLineInput] | None"], None]

#: A release by transaction id that finds nothing held: no hold landed, or it closed already.
_NOTHING_HELD = ("hold_not_found", "hold_closed")


def _is_zero(quantity: object) -> bool:
    try:
        return isinstance(quantity, str) and Decimal(quantity) == 0
    except InvalidOperation:
        return False  # billing refuses it, with its own reason


#: Who used, as a hold names it: a line's record-only consume names it alike.
_ATTRIBUTION = ("actor", "on_behalf_of", "third_party_client_id", "via")


def _recorded_lines(
    hold: CreateHoldRequest, lines: list[SettleLineInput]
) -> list[tuple[SettleLineInput, ConsumeEntitlementRequest]]:
    """The record-only consumes of a hold's settle: one per line above zero, under its held line's id."""
    sent = cast("Mapping[str, Any]", hold)
    tid = sent["transaction_id"]
    held: list[Mapping[str, Any]] = list(sent.get("lines") or [])
    who = {k: sent[k] for k in ("customer_id", "subject", "call_digest", *_ATTRIBUTION) if k in sent}
    taken = [False] * len(held)
    out: list[tuple[SettleLineInput, ConsumeEntitlementRequest]] = []
    for line in lines:
        feature = line["feature"]
        n = next((i for i, h in enumerate(held) if not taken[i] and h.get("feature") == feature), None)
        if n is None:
            raise _LinesInvalid(f"the hold of transaction {tid} holds no line of feature {feature} to settle")
        taken[n] = True
        quantity = line.get("quantity")
        if _is_zero(quantity):
            continue
        body: dict[str, Any] = {**who, "feature": feature, "transaction_id": f"{tid}:{n + 1}", "record_only": True}
        if quantity is not None:
            body["quantity"] = quantity
        if held[n].get("event_type"):
            body["event_type"] = held[n]["event_type"]
        properties = {**(held[n].get("properties") or {}), **(line.get("properties") or {})}
        if properties:
            body["properties"] = properties
        out.append((line, cast("ConsumeEntitlementRequest", body)))
    return out


def _recorded(body: ConsumeEntitlementRequest, answer: object, learn: Callable[[object], None]) -> None:
    """A record-only consume's answer: its feature's ``on_unavailable`` learned, and a refusal raised."""
    found = cast("Mapping[str, Any]", answer) if isinstance(answer, dict) else {}
    value = found.get("on_unavailable")
    learn({"on_unavailable": {body["feature"]: value}} if isinstance(value, str) else found)
    if found.get("allowed") is not True:
        raise _NotPaid(found)


def late_consume(
    entitlements: BillingEntitlements, body: ConsumeEntitlementRequest, learn: Callable[[object], None]
) -> None:
    """Consume mode's usage, once billing answers: one record-only consume under the call's transaction id."""
    answer = entitlements.consume({**body, "record_only": True}, request_options=_NO_RETRIES)
    learn(answer)
    if answer.get("allowed") is not True:
        raise _NotPaid(cast("Mapping[str, Any]", answer))


async def late_consume_async(
    entitlements: AsyncBillingEntitlements, body: ConsumeEntitlementRequest, learn: Callable[[object], None]
) -> None:
    """:func:`late_consume` for asyncio."""
    answer = await entitlements.consume({**body, "record_only": True}, request_options=_NO_RETRIES)
    learn(answer)
    if answer.get("allowed") is not True:
        raise _NotPaid(cast("Mapping[str, Any]", answer))


class LateHold:
    """
    Hold mode's usage, and a metered LLM call's, once billing answers: ``hold``
    is the hold the call would have made and ``lines`` its settle. Each line
    above zero is recorded by a record-only consume under
    ``{transaction_id}:{n}``, then the hold that may have landed is released
    by its transaction id. :meth:`send` is the background job's one try: a
    billing that does not answer raises, and the next try resumes at the line
    it stopped at. Raises :class:`_LinesInvalid` when built for a line the
    hold lacks.
    """

    def __init__(
        self,
        hold: CreateHoldRequest,
        lines: list[SettleLineInput],
        learn: Callable[[object], None],
        report: LateReport,
    ) -> None:
        sent = cast("Mapping[str, Any]", hold)
        self._records = _recorded_lines(hold, lines)
        self._release = cast(
            "ReleaseHoldByTransactionRequest",
            {**{k: sent[k] for k in ("customer_id", "subject") if k in sent}, "transaction_id": sent["transaction_id"]},
        )
        self._learn = learn
        self._report = report
        self._next = 0
        self._failed = False
        #: What the job is sending now: ``record_only``, then ``release_by_transaction``.
        self.action = "record_only"

    def unrecorded(self) -> list[SettleLineInput]:
        """The settle lines not recorded yet: those a job given up leaves to the hold's expiry."""
        return [line for line, _ in self._records[self._next :]]

    def _refused(self, err: Exception) -> None:
        """A line billing answered with a refusal: told, and the hold left to expire."""
        if _retryable(err):
            raise err
        self._failed = True
        self._report("record_only", err, [self._records[self._next][0]])

    def _unreleased(self, err: APIError) -> None:
        if _retryable(err):
            raise err
        if err.code not in _NOTHING_HELD:
            self._report("release_by_transaction", err, None)

    def send(self, entitlements: BillingEntitlements) -> None:
        while self._next < len(self._records):
            body = self._records[self._next][1]
            try:
                _recorded(body, entitlements.consume(body, request_options=_NO_RETRIES), self._learn)
            except Exception as err:
                self._refused(err)
            self._next += 1
        if self._failed:
            return
        self.action = "release_by_transaction"
        try:
            entitlements.holds.release_by_transaction(self._release, request_options=_NO_RETRIES)
        except APIError as err:
            self._unreleased(err)

    async def send_async(self, entitlements: AsyncBillingEntitlements) -> None:
        """:meth:`send` for asyncio."""
        while self._next < len(self._records):
            body = self._records[self._next][1]
            try:
                _recorded(body, await entitlements.consume(body, request_options=_NO_RETRIES), self._learn)
            except Exception as err:
                self._refused(err)
            self._next += 1
        if self._failed:
            return
        self.action = "release_by_transaction"
        try:
            await entitlements.holds.release_by_transaction(self._release, request_options=_NO_RETRIES)
        except APIError as err:
            self._unreleased(err)


def late_hold_job(
    key: str,
    hold: CreateHoldRequest,
    lines: list[SettleLineInput],
    learn: Callable[[object], None],
    handler: SettleErrorHandler | None,
    send: Callable[[LateHold], Any],
) -> _Job | None:
    """
    The background job of a held call's late write, ``send`` its one try;
    None when a line the hold lacks refuses it, reported, and nothing is sent.
    """
    tid: str = cast("Mapping[str, Any]", hold)["transaction_id"]

    def report(action: str, err: Exception, unrecorded: list[SettleLineInput] | None) -> None:
        try:
            _report_settle(handler, _settle_failure(action, None, tid, cast("list[Any] | None", unrecorded), err))
        except Exception:
            _logger.exception("[pontive] on_settle_error raised")

    try:
        late = LateHold(hold, lines, learn, report)
    except _LinesInvalid as err:
        report("record_only", err, lines)
        return None

    def fail(err: Exception) -> None:
        report(late.action, err, late.unrecorded() if late.action == "record_only" else None)

    return _Job(key=key, run=lambda: send(late), fail=fail, until=_until(None))


# --- end of the record-only consume switch --------------------------------------------------


class Transactions(_GeneratedTransactions):
    """
    ``client.transactions``: a paid call's authorization and its entitlement
    decided in one request (pontive-spec 56). ``authorize`` is the route as it
    is; ``require_and_consume`` and ``require_and_hold`` take the principal
    your resource server verified, raise on a refusal, and handle holds,
    retries and a billing outage. The client's key holds the ``decision`` role.
    """

    def __init__(
        self,
        core: SyncCore,
        *,
        entitlements: BillingEntitlements,
        on_unavailable: OnUnavailable,
        on_settle_error: SettleErrorHandler | None = None,
    ) -> None:
        super().__init__(core)
        self._entitlements = entitlements
        self._holds = entitlements.holds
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
        transaction_id: str | None,
        call: DecisionCall | Mapping[str, Any],
        quantity: Quantity | None = None,
        event_type: str | None = None,
        properties: Mapping[str, PropertyValue] | None = None,
        customer_id: str | None = None,
        scopes: Sequence[str] | None = None,
        approval: ApprovalContext | None = None,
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
            Without one, :class:`~pontive.TransactionIdRequiredError` and nothing is asked.
        :param call: The :class:`DecisionCall` the decision pays for: a tool's name and arguments, or a
            route's method and path template and its details. Its digest is sent as ``call_digest``, with
            the API the principal was verified for as ``audience``. A replay of ``transaction_id`` for
            another call raises :class:`~pontive.management.IdempotencyKeyReusedError`, and one more than
            3 times or 24 hours after the first :class:`~pontive.management.IdempotencyKeyExhaustedError`,
            both ``422``: nothing was consumed, and the call must not run until it is sent with a new key.
        :param customer_id: Who pays; default the token's organization, whose Customer billing finds.
        :param scopes: Tested against the token before anything is asked: a missing one raises
            :class:`~pontive.InsufficientScopeError`, a ``403`` ``insufficient_scope``.
        :param approval: An :class:`~pontive.ApprovalContext`: what an approver sees, and the
            :func:`~pontive.details_digest` of the call's details that binds a one-call approval to it.
        :param deadline: Seconds the call may take, ``consume_busy`` retries included. Default 10.

        Billing not answering after authorization allowed proceeds only when
        the feature's last ``on_unavailable`` here was ``allow``: the
        decision then has ``entitlement`` None and ``entitlement_unavailable``
        true, and its usage is recorded in the background once billing
        answers, by a record-only consume with the same transaction id, which
        a consume that landed answers, and the call's ``call_digest``.
        Otherwise it raises
        :class:`~pontive.management.EntitlementUnavailableError`. Any other
        refusal of the route, ``customer_unresolved`` among them, raises the
        API's error as it is.
        """
        req = _call(
            principal,
            mode="consume",
            permission=permission,
            resource=resource,
            transaction_id=transaction_id,
            call=call,
            customer_id=customer_id,
            scopes=scopes,
            approval=approval,
            explain=explain,
            deadline=deadline,
            feature=feature,
            quantity=quantity,
            event_type=event_type,
            properties=properties,
        )
        decision = self._decide(req, request_options)
        if decision is None:
            self._send_consume(req)
            return _unpaid(req)
        if decision.get("allowed") is not True:
            raise _refusal(decision, req)
        return decision

    def require_and_hold(
        self,
        principal: Principal,
        *,
        permission: str,
        resource: ResourceRef | Mapping[str, str],
        transaction_id: str | None,
        call: DecisionCall | Mapping[str, Any],
        lines: Sequence[DecisionHoldLine] | None = None,
        feature: str | None = None,
        quantity: Quantity | None = None,
        event_type: str | None = None,
        properties: Mapping[str, PropertyValue] | None = None,
        hold_ttl: int | None = None,
        estimate_margin: Quantity | None = None,
        customer_id: str | None = None,
        scopes: Sequence[str] | None = None,
        approval: ApprovalContext | None = None,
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

        When billing did not answer and every line's feature was last
        ``allow``, the handle has no ``hold_id``: its settle records each line
        once billing answers, by a record-only consume under
        ``{transaction_id}:{n}``, the id a settle of the n-th held line gives
        its event, each with the call's ``call_digest``, then releases a hold
        that may have landed by its transaction id, as its release does.

        ``call`` is the call the hold pays for, as :meth:`require_and_consume`
        takes it; the hold keeps its digest.
        """
        req = _call(
            principal,
            mode="hold",
            permission=permission,
            resource=resource,
            transaction_id=transaction_id,
            call=call,
            customer_id=customer_id,
            scopes=scopes,
            approval=approval,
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
        decision = self._decide(req, request_options)
        if decision is None:
            return DecisionHold(self, req, _unpaid(req))
        if decision.get("allowed") is not True:
            if decision.get("refused_by") not in ("approval", "entitlement"):
                self._release_by_transaction(req)
            raise _refusal(decision, req)
        return DecisionHold(self, req, decision)

    def flush(self) -> None:
        """Sends the settles and releases left now, and returns once each is answered or given up."""
        self._background.flush()

    # --- internals ------------------------------------------------------------------

    def _decide(self, call: _Call, request_options: RequestOptions | None) -> Decision | None:
        """The decision; None when billing did not answer and ``on_unavailable`` lets the call go ahead."""
        attempt = 0
        while True:
            try:
                decision = self.authorize(call.body, request_options=_options(request_options))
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
            _learn(self._on_unavailable, call, decision.get("entitlement"))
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

    def _send_consume(self, call: _Call) -> None:
        """The usage of a call billing did not answer, recorded once it does."""

        def run() -> None:
            late_consume(
                self._entitlements, _consume_later(call), lambda answer: _learn(self._on_unavailable, call, answer)
            )

        self._submit(f"consume:{call.transaction_id}", run, "record_only", None, call, None, None)

    def _send_hold(self, call: _Call, lines: list[SettleLineInput]) -> None:
        """The settle of a hold billing did not make, recorded line by line once it answers."""
        job = late_hold_job(
            f"hold:{call.transaction_id}",
            _hold_later(call),
            lines,
            lambda answer: _learn(self._on_unavailable, call, answer),
            self._on_settle_error,
            lambda late: late.send(self._entitlements),
        )
        if job is not None:
            self._background.submit(job)

    def _settle(self, hold: DecisionHold, lines: list[SettleLineInput]) -> None:
        if hold.hold_id is None:
            self._send_hold(hold._call, lines)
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
            # Billing did not answer: a hold that may have landed with its answer lost is released.
            self._release_by_transaction(hold._call)
            return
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


class AsyncTransactions(_GeneratedAsyncTransactions):
    """:class:`Transactions` for asyncio: every call is awaited, and settles and releases run as tasks on the loop."""

    def __init__(
        self,
        core: AsyncCore,
        *,
        entitlements: AsyncBillingEntitlements,
        on_unavailable: OnUnavailable,
        on_settle_error: SettleErrorHandler | None = None,
    ) -> None:
        super().__init__(core)
        self._entitlements = entitlements
        self._holds = entitlements.holds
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
        transaction_id: str | None,
        call: DecisionCall | Mapping[str, Any],
        quantity: Quantity | None = None,
        event_type: str | None = None,
        properties: Mapping[str, PropertyValue] | None = None,
        customer_id: str | None = None,
        scopes: Sequence[str] | None = None,
        approval: ApprovalContext | None = None,
        explain: bool = False,
        deadline: float | None = None,
        request_options: RequestOptions | None = None,
    ) -> Decision:
        """As :meth:`Transactions.require_and_consume`."""
        req = _call(
            principal,
            mode="consume",
            permission=permission,
            resource=resource,
            transaction_id=transaction_id,
            call=call,
            customer_id=customer_id,
            scopes=scopes,
            approval=approval,
            explain=explain,
            deadline=deadline,
            feature=feature,
            quantity=quantity,
            event_type=event_type,
            properties=properties,
        )
        decision = await self._decide(req, request_options)
        if decision is None:
            self._send_consume(req)
            return _unpaid(req)
        if decision.get("allowed") is not True:
            raise _refusal(decision, req)
        return decision

    async def require_and_hold(
        self,
        principal: Principal,
        *,
        permission: str,
        resource: ResourceRef | Mapping[str, str],
        transaction_id: str | None,
        call: DecisionCall | Mapping[str, Any],
        lines: Sequence[DecisionHoldLine] | None = None,
        feature: str | None = None,
        quantity: Quantity | None = None,
        event_type: str | None = None,
        properties: Mapping[str, PropertyValue] | None = None,
        hold_ttl: int | None = None,
        estimate_margin: Quantity | None = None,
        customer_id: str | None = None,
        scopes: Sequence[str] | None = None,
        approval: ApprovalContext | None = None,
        explain: bool = False,
        deadline: float | None = None,
        request_options: RequestOptions | None = None,
    ) -> AsyncDecisionHold:
        """As :meth:`Transactions.require_and_hold`."""
        req = _call(
            principal,
            mode="hold",
            permission=permission,
            resource=resource,
            transaction_id=transaction_id,
            call=call,
            customer_id=customer_id,
            scopes=scopes,
            approval=approval,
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
        decision = await self._decide(req, request_options)
        if decision is None:
            return AsyncDecisionHold(self, req, _unpaid(req))
        if decision.get("allowed") is not True:
            if decision.get("refused_by") not in ("approval", "entitlement"):
                self._release_by_transaction(req)
            raise _refusal(decision, req)
        return AsyncDecisionHold(self, req, decision)

    async def flush(self) -> None:
        """As :meth:`Transactions.flush`."""
        await self._background.flush()

    # --- internals ------------------------------------------------------------------

    async def _decide(self, call: _Call, request_options: RequestOptions | None) -> Decision | None:
        attempt = 0
        while True:
            try:
                decision = await self.authorize(call.body, request_options=_options(request_options))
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
            _learn(self._on_unavailable, call, decision.get("entitlement"))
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

    def _send_consume(self, call: _Call) -> None:
        async def run() -> None:
            await late_consume_async(
                self._entitlements, _consume_later(call), lambda answer: _learn(self._on_unavailable, call, answer)
            )

        self._submit(f"consume:{call.transaction_id}", run, "record_only", None, call, None, None)

    def _send_hold(self, call: _Call, lines: list[SettleLineInput]) -> None:
        job = late_hold_job(
            f"hold:{call.transaction_id}",
            _hold_later(call),
            lines,
            lambda answer: _learn(self._on_unavailable, call, answer),
            self._on_settle_error,
            lambda late: late.send_async(self._entitlements),
        )
        if job is not None:
            self._background.submit(job)

    def _settle(self, hold: AsyncDecisionHold, lines: list[SettleLineInput]) -> None:
        if hold.hold_id is None:
            self._send_hold(hold._call, lines)
            return
        hold_id = hold.hold_id
        body: SettleHoldRequest = {"lines": lines}

        async def run() -> None:
            await self._holds.settle(hold_id, body, request_options=_NO_RETRIES)

        self._submit(f"hold:{hold_id}", run, "settle", hold_id, hold._call, cast("list[Any]", lines), hold.expires_at)

    def _release(self, hold: AsyncDecisionHold) -> None:
        if hold.hold_id is None:
            self._release_by_transaction(hold._call)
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

    def _held(self) -> list[SettleLine]:
        """The hold's lines as settle lines: the worst case, for a call that ran and reported no usage."""
        return [{"feature": line["feature"], "quantity": line["quantity"]} for line in self._call.lines]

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

        with client.transactions.require_and_hold(principal, ...) as hold:
            answer = call_the_model()
            hold.settle([{"feature": "llm_output_tokens", "quantity": answer.usage.output_tokens}])
    """

    def __init__(self, transactions: Transactions, call: _Call, decision: Decision) -> None:
        super().__init__(call, decision)
        self._transactions = transactions

    def settle(self, lines: Sequence[SettleLine]) -> None:
        """
        Records the call's actual usage, one usage event per line, even above
        what was held; a held line left out records nothing. Returns at once.
        """
        settled = _settle_lines(lines)
        self._close("settled")
        self._transactions._settle(self, settled)

    def release(self) -> None:
        """Frees the hold of a call that did not run, recording nothing. Returns at once."""
        self._close("released")
        self._transactions._release(self)

    def __enter__(self) -> DecisionHold:
        return self

    def __exit__(
        self, exc_type: type[BaseException] | None, exc: BaseException | None, tb: TracebackType | None
    ) -> None:
        if self._left_open(exc_type is not None):
            self.release()


class AsyncDecisionHold(_HoldBase):
    """:class:`DecisionHold` for asyncio: ``settle`` and ``release`` are awaited, and return at once."""

    def __init__(self, transactions: AsyncTransactions, call: _Call, decision: Decision) -> None:
        super().__init__(call, decision)
        self._transactions = transactions

    async def settle(self, lines: Sequence[SettleLine]) -> None:
        """As :meth:`DecisionHold.settle`."""
        settled = _settle_lines(lines)
        self._close("settled")
        self._transactions._settle(self, settled)

    async def release(self) -> None:
        """As :meth:`DecisionHold.release`."""
        self._close("released")
        self._transactions._release(self)

    async def __aenter__(self) -> AsyncDecisionHold:
        return self

    async def __aexit__(
        self, exc_type: type[BaseException] | None, exc: BaseException | None, tb: TracebackType | None
    ) -> None:
        if self._left_open(exc_type is not None):
            await self.release()
