"""
One metered call's decision and settle (pontive-spec 57 §7.4), written once
for the sync and async transports: :func:`decide` is a generator that yields
the billing and count requests it needs, which each transport sends its own
way and answers.

1. Hold a line for every feature the binding names: the input at its
   estimate, marked ``estimated``; cached input and cache writes at 1, marked
   ``estimated``, so a settle may name them; the output at ``max_tokens``;
   requests at 1. The hold carries ``estimate_margin``.
2. Count with the provider's free endpoint only when the hold is refused for
   an amount or allowed ``near_limit``, or always when the binding says;
   then hold again under the same transaction id with the count. A count at
   or above a refused estimate is not held again.
3. Refused in the end: release any hold still held, and raise before the
   provider is called.
4. Billing unanswered: the features' last ``on_unavailable``; denied, the
   hold whose answer was lost is released by its transaction id.

The settle is read from the answer's usage, one line per token type with a
feature and a quantity above zero, in the hold's order.
"""

from __future__ import annotations

import re
import sys
import threading
import time
from collections.abc import Callable, Generator, Mapping
from dataclasses import dataclass, field
from typing import Any, Literal, TypedDict
from urllib.parse import urlsplit, urlunsplit

from ..errors import MeteredCallRefusedError
from ..management._core import backoff
from ..management._errors import (
    APIConnectionError,
    APIError,
    EntitlementUnavailableError,
    InternalServerError,
    RateLimitError,
)
from ..management._usage import PropertyValue, _decimal
from . import wire

#: ``near_limit`` counts when a hold is refused for an amount or near the limit; ``always`` before
#: every hold it can; ``never`` keeps the estimate.
CountTokens = Literal["near_limit", "always", "never"]

#: The reasons a count can change: a refusal for an amount (57 §7.4).
AMOUNT_REASONS = frozenset({"allowance_exhausted", "balance_exhausted", "actor_limit_reached"})

#: Seconds a hold may take in all, ``consume_busy`` retries included.
HOLD_DEADLINE = 10.0

#: A transaction id: ``{transaction_id}:{n}`` must fit billing's 128 characters.
TRANSACTION_ID = re.compile(r"[\x21-\x7e]{1,120}")

#: Seconds a failed attempt is remembered for its retry, and the most remembered.
RETRY_WINDOW = 60.0
MAX_REMEMBERED = 256

#: The event type of every line, after any ``key_prefix``: the AI starter template's (57 §7.1).
EVENT_TYPE = "llm_call"

#: The property that marks one usage event per call, which the template's ``llm_calls`` meter counts:
#: a line of zero records no event, and input can be zero under caching, so no token line is always there.
CALL = "call"


class Features(TypedDict, total=False):
    """
    The feature each token type is held and settled on (57 §7.1, §7.4). A
    token type without a feature of its own is not a line: cached input and
    cache writes are settled as ``input``, and output or requests not named
    are not metered.
    """

    #: Input tokens: uncached, and cached and cache-write input when those have no feature of their own.
    input: str
    #: Output tokens, reasoning included, as the providers bill them.
    output: str
    #: Input read from the provider's prompt cache.
    cached_input: str
    #: Input written to the provider's prompt cache.
    cache_write: str
    #: One per call, on a ``count`` meter: the template's ``ai_requests``, of which Free allows 50 a month.
    requests: str


Role = Literal["input", "cached_input", "cache_write", "output", "requests"]

#: The token types, in the order a hold and a settle name their lines.
ROLES: tuple[Role, ...] = ("input", "cached_input", "cache_write", "output", "requests")

#: Named feature sets. ``ai_credits_starter`` is the AI starter template's four token features
#: (57 §7.1). Its ``ai_requests`` is left out, since a package without that feature would refuse
#: every call ``not_entitled``: add it with ``bind(preset="ai_credits_starter", feature={"requests": "ai_requests"})``.
PRESETS: dict[str, Features] = {
    "ai_credits_starter": {
        "input": "llm_input_tokens",
        "cached_input": "llm_cached_input_tokens",
        "cache_write": "llm_cache_write_tokens",
        "output": "llm_output_tokens",
    },
}


#: A catalog template's ``key_prefix``, as billing's parameter takes it.
KEY_PREFIX = re.compile(r"[a-z][a-z0-9_]{0,15}")


def join_key(prefix: str | None, name: str) -> str:
    """
    A key under a catalog template's ``key_prefix``, as billing renders it:
    the prefix less one trailing underscore, an underscore, and the key.
    """
    return f"{prefix.removesuffix('_')}_{name}" if prefix else name


@dataclass(frozen=True)
class Options:
    """A binding's options, checked."""

    features: Features
    event_type: str
    properties: Mapping[str, PropertyValue]
    hold_ttl: int | None
    default_max_output_tokens: int
    count_tokens: CountTokens
    count_margin: float
    estimate_divisor: float
    estimate_part_tokens: int


def options(
    *,
    feature: str | Features | None,
    preset: str | None,
    key_prefix: str | None,
    properties: Mapping[str, PropertyValue] | None,
    hold_ttl: int | None,
    default_max_output_tokens: int,
    count_tokens: CountTokens,
    count_margin: float,
    estimate_divisor: float,
    estimate_part_tokens: int,
) -> Options:
    if key_prefix and (not isinstance(key_prefix, str) or KEY_PREFIX.fullmatch(key_prefix) is None):
        raise ValueError(
            "pontive: a key_prefix is a lowercase letter, then up to 15 lowercase letters, digits or underscores"
        )
    features = Features()
    if preset is not None:
        if preset not in PRESETS:
            raise ValueError(f"pontive: no preset {preset!r}; there is {', '.join(sorted(PRESETS))}")
        for role in ROLES:
            name = PRESETS[preset].get(role)
            if name:
                features[role] = join_key(key_prefix, name)
    own: Mapping[str, object]
    if isinstance(feature, str):
        own = {"input": feature, "output": feature}
    elif feature is None:
        own = {}
    elif isinstance(feature, Mapping):
        own = feature
    else:
        raise TypeError("pontive: feature is a feature key, or a Features naming one per token type")
    unknown = set(own) - set(ROLES)
    if unknown:
        raise ValueError(f"pontive: feature has no token type {sorted(unknown)[0]!r}; there is {', '.join(ROLES)}")
    for role in ROLES:
        value = own.get(role)
        if value is None:
            continue
        if not isinstance(value, str) or not value:
            raise ValueError(f"pontive: feature {role!r} is a feature key")
        features[role] = value
    if not (features.get("input") or features.get("output") or features.get("requests")):
        raise ValueError(
            "pontive: bind needs a feature or a preset such as 'ai_credits_starter': the features the calls are held on"
        )
    if count_tokens not in ("near_limit", "always", "never"):
        raise ValueError("pontive: count_tokens is 'near_limit', 'always' or 'never'")
    if not 0 <= count_margin < float("inf"):
        raise ValueError("pontive: count_margin is zero or more")
    if not estimate_divisor > 0:
        raise ValueError("pontive: estimate_divisor is above zero")
    if estimate_part_tokens < 0 or default_max_output_tokens < 1:
        raise ValueError("pontive: estimate_part_tokens is zero or more, and default_max_output_tokens at least 1")
    return Options(
        features=features,
        event_type=join_key(key_prefix, EVENT_TYPE),
        properties=dict(properties or {}),
        hold_ttl=hold_ttl,
        default_max_output_tokens=default_max_output_tokens,
        count_tokens=count_tokens,
        count_margin=count_margin,
        estimate_divisor=estimate_divisor,
        estimate_part_tokens=estimate_part_tokens,
    )


# --- what the engine asks for ----------------------------------------------------------


@dataclass
class Hold:
    """``POST /v1/entitlements/holds``: answered with billing's answer, or raises its error."""

    body: dict[str, Any]


@dataclass
class Count:
    """The provider's count endpoint: answered with the count, or None when it gave none."""

    call: wire.Call


@dataclass
class Sleep:
    seconds: float


@dataclass
class Release:
    """A hold the engine no longer wants, released off the response path."""

    hold_id: str
    expires_at: str | None


@dataclass
class ReleaseTransaction:
    """A hold whose answer billing lost, released by its transaction id off the response path."""


Effect = Hold | Count | Sleep | Release | ReleaseTransaction

#: Where a call's usage goes: its hold; a late write, after billing did not answer and
#: ``on_unavailable`` allowed it; or nowhere, a transaction billing had already closed.
Sink = Literal["hold", "late", "closed"]


@dataclass
class Plan:
    """The hold a call goes ahead under."""

    transaction_id: str
    sink: Sink
    #: The hold's id and expiry, for the ``hold`` sink.
    hold_id: str | None
    expires_at: str | None
    #: The lines as held, or, for the ``late`` sink, as they are held after the call.
    lines: list[dict[str, Any]]
    #: The input as held: the count, or the estimate.
    input_tokens: int
    estimated: bool


@dataclass
class Payer:
    """Who pays and who used, as a hold names them."""

    #: ``customer_id``, or the token's organization as ``subject``; None with ``error`` when there is neither.
    named: dict[str, Any] | None
    #: The key ``on_unavailable`` is kept under.
    key: str | None
    attribution: Mapping[str, Any]
    #: Raised at the first call when nobody pays: ``customer_unresolved``.
    error: Exception | None = None

    def fields(self) -> dict[str, Any]:
        if self.named is None:
            assert self.error is not None
            raise self.error
        return dict(self.named)


# --- the hold --------------------------------------------------------------------------


def hold_lines(call: wire.Call, opts: Options, input_tokens: int, estimated: bool) -> list[dict[str, Any]]:
    """
    The hold's lines, one per token type with a feature: input at
    ``input_tokens``; cached input and cache writes at 1, marked
    ``estimated``, since billing settles only a line the hold has; output at
    the most the call can take; requests at 1. The first carries the call
    marker, :data:`CALL`.
    """
    properties: dict[str, PropertyValue] = {**opts.properties}
    properties.setdefault("provider", call.provider)  # a gateway's caller may name its own
    properties["model"] = call.model
    wanted = {
        "input": (input_tokens, estimated),
        "cached_input": (1, True),
        "cache_write": (1, True),
        "output": (call.max_output, False),
        "requests": (1, False),
    }
    lines = []
    for role in ROLES:
        feature = opts.features.get(role)
        quantity, is_estimate = wanted[role]
        if not feature or quantity <= 0:
            continue
        line: dict[str, Any] = {"feature": feature, "quantity": str(quantity)}
        if is_estimate:
            line["estimated"] = True
        line["event_type"] = opts.event_type
        line["properties"] = dict(properties)
        lines.append(line)
    if lines:
        # The call marker the template's llm_calls meter counts: on line 1, always above
        # zero, so a hold that expires records it once.
        lines[0]["properties"][CALL] = True
    return lines


def hold_body(tid: str, lines: list[dict[str, Any]], opts: Options, payer: Payer) -> dict[str, Any]:
    body: dict[str, Any] = {**payer.fields(), "transaction_id": tid, "lines": lines}
    if opts.hold_ttl is not None:
        body["ttl"] = opts.hold_ttl
    body["estimate_margin"] = _decimal(opts.count_margin)
    for key in ("actor", "on_behalf_of", "third_party_client_id", "via"):
        if key in payer.attribution:
            value = payer.attribution[key]
            body[key] = dict(value) if isinstance(value, Mapping) else value
    return body


def unanswered(err: BaseException) -> bool:
    """Billing gave no answer: a ``5xx``, a timeout or a network failure (56 §5.8)."""
    return isinstance(err, (EntitlementUnavailableError, InternalServerError, APIConnectionError))


class _Unanswered(Exception):
    pass


def _hold(body: dict[str, Any], started: float) -> Generator[Effect, Any, dict[str, Any]]:
    """One hold, retried after ``consume_busy`` and any other ``429`` up to :data:`HOLD_DEADLINE`."""
    attempt, slept = 0, 0.0
    while True:
        try:
            answer = yield Hold(body)
        except RateLimitError as err:
            if err.code == "hold_limit_reached":
                raise MeteredCallRefusedError(
                    "hold_limit_reached", retry_after=err.retry_after, transaction_id=body.get("transaction_id")
                ) from err
            wait = err.retry_after if err.retry_after is not None else backoff(attempt)
            spent = max(time.monotonic() - started, slept)
            if spent + wait > HOLD_DEADLINE:
                raise
            slept += wait
            attempt += 1
            yield Sleep(wait)
            continue
        except APIError as err:
            if unanswered(err):
                raise _Unanswered() from err
            raise
        except APIConnectionError as err:
            raise _Unanswered() from err
        return answer if isinstance(answer, dict) else {}


def _refusal(answer: Mapping[str, Any], tid: str) -> MeteredCallRefusedError:
    reason = answer.get("reason")
    return MeteredCallRefusedError(
        reason if isinstance(reason, str) and reason else "not_entitled", answer, transaction_id=tid
    )


def _hold_of(answer: Mapping[str, Any]) -> tuple[str, str | None, str | None] | None:
    """An allowed answer's hold: its id, expiry and status."""
    hold = answer.get("hold")
    if not isinstance(hold, dict):
        return None
    hold_id, expires_at, status = hold.get("hold_id"), hold.get("expires_at"), hold.get("status")
    if not isinstance(hold_id, str) or not hold_id:
        return None
    return (
        hold_id,
        expires_at if isinstance(expires_at, str) else None,
        status if isinstance(status, str) else None,
    )


def decide(
    call: wire.Call,
    opts: Options,
    payer: Payer,
    tid: str,
    *,
    countable: bool,
    learn: Callable[[object], None],
    proceeds: Callable[[list[str]], bool],
) -> Generator[Effect, Any, Plan]:
    """
    The hold a call goes ahead under, or :class:`MeteredCallRefusedError`.
    ``countable`` says whether the provider's count endpoint can count this
    request; ``proceeds`` whether the features' last ``on_unavailable`` allows it.
    """
    started = time.monotonic()
    tokens = call.estimate(opts.estimate_divisor, opts.estimate_part_tokens)
    estimated = call.estimated

    def can_count() -> bool:
        return estimated and countable and opts.count_tokens != "never"

    if opts.count_tokens == "always" and can_count():
        counted = yield Count(call)
        if counted is not None:
            tokens, estimated = counted, False

    lines = hold_lines(call, opts, tokens, estimated)
    try:
        answer = yield from _hold(hold_body(tid, lines, opts, payer), started)
    except _Unanswered as err:
        if proceeds(list(dict.fromkeys(line["feature"] for line in lines))):
            return Plan(tid, "late", None, None, lines, tokens, estimated)
        # The hold may have landed with its answer lost: it is released, not left to expire.
        yield ReleaseTransaction()
        raise MeteredCallRefusedError("entitlement_unavailable", transaction_id=tid) from err.__cause__
    learn(answer)

    # Count, then hold again: near the limit, or refused for an amount (57 §7.4, step 2).
    allowed = answer.get("allowed") is True
    near_or_short = answer.get("near_limit") is True if allowed else answer.get("reason") in AMOUNT_REASONS
    if near_or_short and can_count():
        counted = yield Count(call)
        if counted is not None:
            exact = hold_lines(call, opts, counted, False)
            if allowed:
                # A re-hold in place: the count replaces the estimate. Refused, the first hold is released.
                again: dict[str, Any] | None
                try:
                    again = yield from _hold(hold_body(tid, exact, opts, payer), started)
                except Exception:
                    again = None  # billing stopped answering between the two: the estimated hold stands
                if again is not None:
                    learn(again)
                    if again.get("allowed") is not True:
                        held = _hold_of(answer)
                        if held is not None:
                            yield Release(held[0], held[1])
                        raise _refusal(again, tid)
                    answer, lines, tokens, estimated = again, exact, counted, False
            elif counted < tokens:
                # A count at or above the refused estimate would be refused again, and is not asked.
                try:
                    answer = yield from _hold(hold_body(tid, exact, opts, payer), started)
                except _Unanswered:
                    yield ReleaseTransaction()
                    raise _refusal(answer, tid) from None
                except Exception:
                    raise _refusal(answer, tid) from None
                learn(answer)
                lines, tokens, estimated = exact, counted, False

    if answer.get("allowed") is not True:
        raise _refusal(answer, tid)
    held = _hold_of(answer)
    if held is None or held[2] != "held":
        # A replay of a transaction already settled or expired: it was paid for, and is not paid again.
        return Plan(tid, "closed", None, None, lines, tokens, estimated)
    return Plan(tid, "hold", held[0], held[1], lines, tokens, estimated)


# --- the settle ------------------------------------------------------------------------


def settle_lines(
    call: wire.Call,
    opts: Options,
    plan: Plan,
    seen: wire.Observation,
    request_id: str | None,
) -> list[dict[str, Any]]:
    """
    The settle's lines, in the hold's order: one per token type with a
    feature whose quantity is above zero (57 §7.4), the first marked as the
    call. None of them, and the hold is released.

    - The answer's final usage, as reported.
    - A stream cut short: its last usage, with no less output than the
      content deltas received; when it reported no input, the input as held.
      What it never reported is marked ``estimated``.
    - An answer whose usage cannot be read: the input as held and the most
      output, marked ``estimated``.
    """
    usage = seen.usage
    estimated: set[str] = set()
    if seen.unreadable or (usage is None and not seen.streamed):
        amounts = wire.Usage(input=plan.input_tokens, output=call.max_output)
        estimated = {"input", "output"} if plan.estimated else {"output"}
    elif seen.finished and usage is not None:
        amounts = usage
    elif usage is None:
        amounts = wire.Usage(input=plan.input_tokens, output=seen.deltas)
        if plan.estimated:
            estimated.add("input")
        if seen.deltas > 0:
            estimated.add("output")
    else:
        amounts = wire.Usage(usage.input, usage.cached_input, usage.cache_write, max(usage.output, seen.deltas))
        if seen.deltas > usage.output:
            estimated.add("output")
    features = opts.features
    quantity = {
        # A token type without a feature of its own is settled as input.
        "input": amounts.input
        + (0 if features.get("cached_input") else amounts.cached_input)
        + (0 if features.get("cache_write") else amounts.cache_write),
        "cached_input": amounts.cached_input,
        "cache_write": amounts.cache_write,
        "output": amounts.output if call.max_output > 0 else 0,
        "requests": 1,
    }
    # The rates key on the model the provider answered with (57 §7.1).
    model = seen.model or (usage.model if usage is not None else None) or call.model
    rid = request_id or seen.id or (usage.id if usage is not None else None)
    lines = []
    for role in ROLES:
        feature = features.get(role)
        if not feature or quantity[role] <= 0:
            continue
        properties: dict[str, PropertyValue] = {"model": model}
        if rid:
            properties["request_id"] = rid
        if role in estimated:
            properties["estimated"] = True
        lines.append({"feature": feature, "quantity": str(quantity[role]), "properties": properties})
    _mark_call(lines, plan.lines)
    return lines


def _mark_call(lines: list[dict[str, Any]], held: list[dict[str, Any]]) -> None:
    """
    The call marker on one line of the settle, so a call that recorded no
    tokens is not a call: the first line, unless the settle has a line of the
    first held line's feature. Billing gives each settle line the first held
    line of its feature not yet taken and sets that held line's properties
    under it, so such a line takes the marker the first held line holds;
    marking it alone keeps one marked event per call.
    """
    if not lines:
        return
    first = held[0]["feature"] if held else None
    target = next((line for line in lines if line["feature"] == first), lines[0])
    target["properties"][CALL] = True


# --- what cannot be counted ------------------------------------------------------------

_no_count: set[str] = set()
_no_count_lock = threading.Lock()


def count_key(url: str) -> str:
    """A count endpoint's key: its URL without the query."""
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))


def count_refused(url: str) -> None:
    """A count endpoint that answered ``404`` or ``405``: never asked again in this process."""
    with _no_count_lock:
        if len(_no_count) < 10_000:
            _no_count.add(count_key(url))


def countable(call: wire.Call) -> bool:
    if call.count_url is None:
        return False
    with _no_count_lock:
        return count_key(call.count_url) not in _no_count


# --- errors through the provider's SDK -------------------------------------------------

_SDK_ERRORS = (("anthropic", "AnthropicError"), ("openai", "OpenAIError"))
_mixed: dict[tuple[type, tuple[type, ...]], type] = {}


def provider_safe(err: BaseException) -> BaseException:
    """
    An error the transport raises on purpose, made an instance of each loaded
    provider SDK's base error too. Anthropic's SDK wraps any other exception
    from its HTTP client in a connection error and retries it; as one of its
    own, it is raised as it is, and ``except MeteredCallRefusedError`` still
    catches it.
    """
    bases = tuple(
        base
        for module, name in _SDK_ERRORS
        if (base := getattr(sys.modules.get(module), name, None)) is not None
        and isinstance(base, type)
        and not isinstance(err, base)
    )
    if not bases:
        return err
    cls = type(err)
    key = (cls, bases)
    mixed = _mixed.get(key)
    if mixed is None:
        mixed = type(cls.__name__, (cls, *bases), {"__module__": cls.__module__, "__qualname__": cls.__qualname__})
        _mixed[key] = mixed
    try:
        err.__class__ = mixed
    except TypeError:
        # A built-in exception's class cannot be changed: raise its like.
        like: BaseException = mixed(*err.args)
        like.__dict__.update(getattr(err, "__dict__", {}))
        like.__cause__, like.__context__ = err.__cause__, err.__context__
        return like.with_traceback(err.__traceback__)
    return err


@dataclass(frozen=True)
class MeteredRequest:
    """What a ``transaction_id`` function is given to name a call."""

    #: The request's URL.
    url: str
    #: The request's body, parsed.
    body: Mapping[str, Any]
    #: The binding's calls so far, this one included: 1 for the first.
    sequence: int


def check_transaction_id(value: object) -> str:
    if not isinstance(value, str) or TRANSACTION_ID.fullmatch(value) is None:
        raise ValueError("pontive: a transaction_id is 1 to 120 printable ASCII characters")
    return value


@dataclass
class _Failed:
    """A failed attempt, kept for its retry."""

    #: The call's transaction id.
    call_id: str
    #: The failed attempt's: the call's, or ``{call_id}-r{n}``.
    last_id: str
    at: float
    #: The attempt's release landed or was given up: a hold under its id is decided afresh.
    freed: bool = False
    retries: int = 0


@dataclass
class Attempt:
    """One attempt of a call: the transaction id its hold is under."""

    calls: Attempts
    fingerprint: str
    #: The call's transaction id, which a retry keeps.
    call_id: str
    transaction_id: str
    _failed: _Failed | None = None

    def failed(self) -> None:
        """The attempt failed and its hold is being released: a retry of it is told apart."""
        with self.calls.lock:
            previous = self.calls.failed.pop(self.fingerprint, None)
            self._failed = _Failed(
                call_id=previous.call_id if previous is not None else self.call_id,
                last_id=self.transaction_id,
                at=time.monotonic(),
                retries=previous.retries if previous is not None else 0,
            )
            self.calls.failed[self.fingerprint] = self._failed

    def released(self) -> None:
        """Its release landed, or was given up: a retry takes its transaction id again."""
        with self.calls.lock:
            if self._failed is not None:
                self._failed.freed = True

    def succeeded(self) -> None:
        with self.calls.lock:
            self.calls.failed.pop(self.fingerprint, None)


@dataclass
class Attempts:
    """
    The calls of one binding, so a retry of a failed call keeps its
    transaction id (57 §7.4, step 3). A retry is told by its method, URL and
    body. It takes the failed attempt's transaction id once that attempt's
    hold is released, and ``{id}-r{n}`` while the release is still on its
    way, so it never meets the hold being released.
    """

    base: str | Callable[[MeteredRequest], str] | None
    sequence: int = 0
    failed: dict[str, _Failed] = field(default_factory=dict)
    lock: threading.Lock = field(default_factory=threading.Lock)

    def __post_init__(self) -> None:
        if isinstance(self.base, str):
            check_transaction_id(self.base)
        elif self.base is not None and not callable(self.base):
            raise TypeError("pontive: transaction_id is a string, or a function of the call")

    def take(self, fingerprint: str, url: str, body: Mapping[str, Any], new_id: Callable[[], str]) -> Attempt:
        with self.lock:
            self._prune(time.monotonic())
            failed = self.failed.get(fingerprint)
            if failed is not None:
                if failed.freed:
                    tid = failed.last_id
                else:
                    failed.retries += 1
                    tid = f"{failed.call_id}-r{failed.retries}"
                return Attempt(self, fingerprint, failed.call_id, tid)
            self.sequence += 1
            sequence = self.sequence
        if callable(self.base):
            tid = check_transaction_id(self.base(MeteredRequest(url, body, sequence)))
        elif self.base:
            tid = self.base if sequence == 1 else f"{self.base}.{sequence}"
            check_transaction_id(tid)
        else:
            tid = new_id()
        return Attempt(self, fingerprint, tid, tid)

    def _prune(self, now: float) -> None:
        for key in [k for k, v in self.failed.items() if now - v.at > RETRY_WINDOW]:
            del self.failed[key]
        while len(self.failed) > MAX_REMEMBERED:
            del self.failed[next(iter(self.failed))]
