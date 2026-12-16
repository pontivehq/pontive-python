"""
One metered call's decision and settle (pontive-spec 57 §7.4), written once
for the sync and async transports: :func:`decide` is a generator that yields
the billing and count requests it needs, which each transport sends its own
way and answers.

1. Hold the input at its estimate, marked ``estimated``, and the output at
   ``max_tokens``, with ``estimate_margin``.
2. Count with the provider's free endpoint only when the hold is refused for
   an amount or allowed ``near_limit``, or always when the binding says;
   then hold again under the same transaction id with the count.
3. Refused in the end: release any hold still held, and raise before the
   provider is called.
4. Billing unanswered: the features' last ``on_unavailable``.

The settle is read from the answer's usage, one line per non-zero token type.
"""

from __future__ import annotations

import sys
import threading
import time
from collections.abc import Callable, Generator, Mapping
from dataclasses import dataclass, field
from typing import Any, Literal, TypedDict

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


class Features(TypedDict, total=False):
    """
    The feature each token type is held and settled against. ``input`` and
    ``output`` are required; cached input and cache writes go to ``input``
    when they have no feature of their own.
    """

    input: str
    output: str
    cached_input: str
    cache_write: str


#: The AI starter template's features and event type (57 §7.1), before any ``key_prefix``.
PRESETS: dict[str, tuple[Features, str]] = {
    "ai_credits_starter": (
        {
            "input": "llm_input_tokens",
            "cached_input": "llm_cached_input_tokens",
            "cache_write": "llm_cache_write_tokens",
            "output": "llm_output_tokens",
        },
        "llm_call",
    ),
}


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
    part_allowance: int


def options(
    *,
    feature: str | Features | None,
    preset: str | None,
    key_prefix: str | None,
    event_type: str | None,
    properties: Mapping[str, PropertyValue] | None,
    hold_ttl: int | None,
    default_max_output_tokens: int,
    count_tokens: CountTokens,
    count_margin: float,
    estimate_divisor: float,
    part_allowance: int,
) -> Options:
    if (feature is None) == (preset is None):
        raise ValueError("pontive: bind takes a feature, or a preset such as 'ai_credits_starter', not both")
    if preset is not None:
        if preset not in PRESETS:
            raise ValueError(f"pontive: no preset {preset!r}; there is {', '.join(sorted(PRESETS))}")
        named, preset_event = PRESETS[preset]
        prefix = key_prefix or ""
        features = Features()
        for kind in ("input", "output", "cached_input", "cache_write"):
            if named.get(kind):
                features[kind] = prefix + named[kind]
        event_type = event_type or prefix + preset_event
    elif isinstance(feature, str):
        if not feature:
            raise ValueError("pontive: a feature key is a non-empty string")
        features = {"input": feature, "output": feature}
    else:
        assert feature is not None
        features = Features(**{k: v for k, v in feature.items() if v})  # type: ignore[typeddict-item]
        if not features.get("input") or not features.get("output"):
            raise ValueError("pontive: a binding's features name at least input and output")
    if count_tokens not in ("near_limit", "always", "never"):
        raise ValueError("pontive: count_tokens is 'near_limit', 'always' or 'never'")
    if not count_margin >= 0:
        raise ValueError("pontive: count_margin is zero or more")
    if not estimate_divisor > 0 or part_allowance < 0 or default_max_output_tokens < 1:
        raise ValueError(
            "pontive: estimate_divisor is above zero, part_allowance zero or more, and an output at least 1"
        )
    return Options(
        features=features,
        event_type=event_type or "llm_call",
        properties=dict(properties or {}),
        hold_ttl=hold_ttl,
        default_max_output_tokens=default_max_output_tokens,
        count_tokens=count_tokens,
        count_margin=count_margin,
        estimate_divisor=estimate_divisor,
        part_allowance=part_allowance,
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
    """The transaction's hold, if a hold billing did not answer for landed."""


Effect = Hold | Count | Sleep | Release | ReleaseTransaction


@dataclass
class Plan:
    """The hold a call goes ahead under."""

    transaction_id: str
    #: None when billing did not answer and every feature's ``on_unavailable`` allowed the call.
    hold_id: str | None
    expires_at: str | None
    #: The lines as held, to settle at should the answer give no usage.
    lines: list[dict[str, Any]]
    #: The input as held: the count, or the estimate.
    input_tokens: int
    estimated: bool

    @property
    def unpaid(self) -> bool:
        return self.hold_id is None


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


def _feature_of(features: Features, kind: str) -> str:
    own = features.get(kind)
    return own if isinstance(own, str) and own else features["input"]


def hold_lines(call: wire.Call, opts: Options, input_tokens: int, estimated: bool) -> list[dict[str, Any]]:
    """
    The hold's lines: input at ``input_tokens``, output at the most the call
    can take, and cached input and cache writes, when they have features of
    their own, at 1, so a settle may name them. Lines of one feature are one.
    """
    features = opts.features
    wanted: list[tuple[str, int, bool]] = [(features["input"], input_tokens, estimated)]
    if call.kind != "embeddings":
        for kind in ("cached_input", "cache_write"):
            if features.get(kind):
                wanted.append((_feature_of(features, kind), 1, False))
        wanted.append((features["output"], call.max_output or 0, False))
    properties: dict[str, PropertyValue] = {**opts.properties, "provider": call.provider}
    if call.model:
        properties["model"] = call.model
    merged: dict[str, dict[str, Any]] = {}
    for feature, quantity, is_estimate in wanted:
        line = merged.get(feature)
        if line is None:
            line = merged[feature] = {
                "feature": feature,
                "quantity": 0,
                "event_type": opts.event_type,
                "properties": dict(properties),
            }
        line["quantity"] += quantity
        if is_estimate:
            line["estimated"] = True
    out = []
    for line in merged.values():
        line["quantity"] = str(max(line["quantity"], 1))
        out.append(line)
    return out


def hold_body(tid: str, lines: list[dict[str, Any]], opts: Options, payer: Payer) -> dict[str, Any]:
    body: dict[str, Any] = {**payer.fields(), "transaction_id": tid, "lines": lines}
    if opts.hold_ttl is not None:
        body["ttl"] = opts.hold_ttl
    if any(line.get("estimated") for line in lines):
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
                raise MeteredCallRefusedError("hold_limit_reached", retry_after=err.retry_after) from err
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


def _held(answer: Mapping[str, Any]) -> tuple[str, str | None] | None:
    hold = answer.get("hold")
    if answer.get("allowed") is not True or not isinstance(hold, dict):
        return None
    hold_id, expires_at = hold.get("hold_id"), hold.get("expires_at")
    if not isinstance(hold_id, str) or not hold_id:
        return None
    return hold_id, expires_at if isinstance(expires_at, str) else None


def _refusal(answer: Mapping[str, Any]) -> MeteredCallRefusedError:
    reason = answer.get("reason")
    return MeteredCallRefusedError(reason if isinstance(reason, str) and reason else "not_entitled", answer)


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
    estimate = call.estimate(opts.estimate_divisor, opts.part_allowance)
    can_count = countable and opts.count_tokens != "never"
    tokens, estimated = estimate, True
    if can_count and opts.count_tokens == "always":
        counted = yield Count(call)
        can_count = False
        if counted is not None:
            tokens, estimated = counted, False

    lines = hold_lines(call, opts, tokens, estimated)
    try:
        answer = yield from _hold(hold_body(tid, lines, opts, payer), started)
    except _Unanswered as err:
        if proceeds([line["feature"] for line in lines]):
            return Plan(tid, None, None, lines, tokens, estimated)
        # The hold may have landed with its answer lost: it is released, not left to expire.
        yield ReleaseTransaction()
        raise MeteredCallRefusedError("entitlement_unavailable") from err.__cause__
    learn(answer)
    held = _held(answer)

    if held is not None and not (answer.get("near_limit") is True and estimated and can_count):
        return Plan(tid, held[0], held[1], lines, tokens, estimated)
    if held is None and not (estimated and can_count and answer.get("reason") in AMOUNT_REASONS):
        raise _refusal(answer)

    counted = yield Count(call)
    if counted is None:
        if held is not None:
            return Plan(tid, held[0], held[1], lines, tokens, estimated)
        raise _refusal(answer)
    if held is None and counted >= tokens:
        raise _refusal(answer)  # a count at or above the refused estimate is not retried

    # With the count: a new hold after a refusal, which held nothing; a re-hold in place after near_limit.
    exact = hold_lines(call, opts, counted, False)
    try:
        again = yield from _hold(hold_body(tid, exact, opts, payer), started)
    except _Unanswered:
        if held is not None:
            return Plan(tid, held[0], held[1], lines, tokens, estimated)
        raise _refusal(answer) from None
    learn(again)
    now = _held(again)
    if now is not None:
        return Plan(tid, now[0], now[1], exact, counted, False)
    if held is not None:
        # A refused re-hold leaves the estimate's hold standing: the call does not go ahead.
        yield Release(held[0], held[1])
    raise _refusal(again)


# --- the settle ------------------------------------------------------------------------


def settle_lines(
    call: wire.Call,
    opts: Options,
    plan: Plan,
    seen: wire.Observation,
    request_id: str | None,
) -> list[dict[str, Any]] | None:
    """
    The settle's lines, one per non-zero token type (57 §7.4), or None when
    there is nothing to settle and the hold is released:

    - a finished answer: its usage;
    - a stream cut short: its last usage, with no less output than the
      content deltas received, else the input as held plus those deltas,
      marked ``estimated``;
    - an answer whose usage cannot be read: the held amounts, ``estimated``.
    """
    usage = seen.usage
    estimated = False
    if seen.unreadable or (usage is None and not call.stream):
        return [_settled(line, plan) for line in plan.lines]
    if usage is None:
        usage = wire.Usage(input=plan.input_tokens, output=seen.deltas)
        estimated = True
    elif not seen.finished:
        usage.output = max(usage.output, seen.deltas)
        estimated = True
    features = opts.features
    amounts = (
        (features["input"], usage.input),
        (_feature_of(features, "cached_input"), usage.cached_input),
        (_feature_of(features, "cache_write"), usage.cache_write),
        (features["output"], usage.output),
    )
    by_feature: dict[str, int] = {}
    for feature, quantity in amounts:
        if quantity > 0:
            by_feature[feature] = by_feature.get(feature, 0) + quantity
    if not by_feature:
        return None
    properties: dict[str, PropertyValue] = {**opts.properties, "provider": call.provider, "estimated": estimated}
    model = usage.model or seen.model or call.model
    if model:
        properties["model"] = model
    rid = request_id or usage.id or seen.id
    if rid:
        properties["request_id"] = rid
    return [
        {"feature": feature, "quantity": str(quantity), "properties": dict(properties)}
        for feature, quantity in by_feature.items()
    ]


def _settled(line: Mapping[str, Any], plan: Plan) -> dict[str, Any]:
    properties = dict(line.get("properties") or {})
    properties["estimated"] = True
    return {"feature": line["feature"], "quantity": line["quantity"], "properties": properties}


def late_lines(lines: list[dict[str, Any]], opts: Options) -> list[dict[str, Any]]:
    """A settle's lines as the hold of a call billing did not answer for writes them."""
    return [{**line, "event_type": opts.event_type} for line in lines]


# --- what cannot be counted ------------------------------------------------------------

_no_count: set[str] = set()
_no_count_lock = threading.Lock()


def count_refused(base_url: str) -> None:
    """A count endpoint that answered ``404``: none under this base URL, for the process."""
    with _no_count_lock:
        if len(_no_count) < 10_000:
            _no_count.add(base_url)


def countable(call: wire.Call) -> bool:
    if call.count_url is None:
        return False
    with _no_count_lock:
        return call.base_url not in _no_count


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


@dataclass
class Attempt:
    """One attempt of a call: the transaction id its hold is under."""

    record: _CallRecord
    transaction_id: str

    def released(self) -> None:
        """Its hold was released, or none was held: a retry may take its transaction id again."""
        with self.record.lock:
            if self.transaction_id not in self.record.free:
                self.record.free.append(self.transaction_id)


@dataclass
class _CallRecord:
    call_id: str
    lock: threading.Lock
    retries: int = 0
    #: Transaction ids of this call whose holds were released, the call's own first.
    free: list[str] = field(default_factory=list)


@dataclass
class Attempts:
    """
    The calls of one binding, so a provider SDK's retry of a call reuses its
    transaction id (57 §7.4, step 3). A retry is told by the SDK's
    ``x-stainless-retry-count`` and the request it repeats. It takes the
    call's transaction id once the failed attempt's hold is released, and a
    new one, ``{id}.r{n}``, while that release is still on its way, so it
    never takes over a hold being released.
    """

    base: str | Callable[[], str] | None
    calls: int = 0
    recent: dict[str, _CallRecord] = field(default_factory=dict)
    lock: threading.Lock = field(default_factory=threading.Lock)

    def take(self, fingerprint: str, retry: int, new_id: Callable[[], str]) -> Attempt:
        with self.lock:
            record = self.recent.get(fingerprint) if retry > 0 else None
            if record is not None:
                with record.lock:
                    record.retries += 1
                    if record.free:
                        own = record.call_id
                        record.free.sort(key=lambda tid: tid != own)
                        tid = record.free.pop(0)
                    else:
                        tid = f"{record.call_id}.r{record.retries}"
                return Attempt(record, tid)
            self.calls += 1
            if callable(self.base):
                call_id = self.base()
            elif self.base:
                call_id = self.base if self.calls == 1 else f"{self.base}.{self.calls}"
            else:
                call_id = new_id()
            record = _CallRecord(call_id, threading.Lock())
            self.recent.pop(fingerprint, None)
            self.recent[fingerprint] = record
            while len(self.recent) > 256:
                del self.recent[next(iter(self.recent))]
            return Attempt(record, call_id)
