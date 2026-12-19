"""
``pontive.ai``: LLM calls metered through the ``anthropic`` and ``openai``
SDKs' own HTTP clients (pontive-spec 57 §7.3, §7.4), against a fake billing
API and a fake provider.
"""

from __future__ import annotations

import asyncio
import gzip
import json
import logging
import threading
import time
from collections.abc import AsyncIterator, Callable, Iterator
from typing import Any

import anthropic
import httpx
import httpx2
import openai
import pytest

import pontive
from pontive import MeteredCallRefusedError, Principal, PrincipalActor, UnmeteredCallError
from pontive._meter import engine, transport
from pontive.management import AsyncPontive, CustomerUnresolvedError, Pontive, SettleDeliveryError, _transactions
from pontive.management._ai import Binding

KEY = "pontive_sk_sandbox_us_abcdefghijklmnopqrstuvwxyz012345"
API = "https://api.test.example"
AUTHZ = "https://authz.test.example"
MODEL = "claude-opus-5-5"
GPT = "gpt-5.5"
EXPIRES = "2099-01-01T00:00:00Z"
FEATURES = ("llm_input_tokens", "llm_cached_input_tokens", "llm_cache_write_tokens", "llm_output_tokens")


def principal(**kw: Any) -> Principal:
    base: dict[str, Any] = {
        "sub": "user_alice",
        "kind": "user",
        "client_id": "agt_research",
        "roles": (),
        "permissions": (),
        "scopes": (),
        "token": "eyJ.t.s",
        "claims": {},
        "org_id": "org_acme",
        "is_delegated": True,
        "actor": PrincipalActor("agt_research", "agent", "pod-7f3"),
    }
    base.update(kw)
    return Principal(**base)


def reply(status: int, body: Any = None, headers: dict[str, str] | None = None) -> httpx.Response:
    return httpx.Response(status, json=body, headers=headers) if body is not None else httpx.Response(status)


def error(status: int, code: str, **headers: str) -> httpx.Response:
    env = {"type": "error", "code": code, "message": code}
    return reply(status, {"error": env}, {k.replace("_", "-"): v for k, v in headers.items()})


def held(
    hold_id: str = "hold_1", *, near_limit: bool = False, allow: dict[str, str] | None = None, **kw: Any
) -> dict[str, Any]:
    return {
        "object": "entitlement_hold",
        "allowed": True,
        "reason": None,
        "feature": None,
        "limit": None,
        "hold": {"hold_id": hold_id, "status": "held", "expires_at": EXPIRES, "lines": []},
        "near_limit": near_limit,
        "replayed": False,
        "warnings": [],
        "on_unavailable": allow if allow is not None else dict.fromkeys(FEATURES, "allow"),
        **kw,
    }


LIMIT = {"feature": "llm_output_tokens", "allowance": "0", "used": "0", "remaining": "0"}


def refused(reason: str = "balance_exhausted") -> dict[str, Any]:
    return {
        "object": "entitlement_hold",
        "allowed": False,
        "reason": reason,
        "feature": "llm_input_tokens",
        "limit": LIMIT,
        "hold": None,
        "near_limit": False,
        "replayed": False,
        "warnings": [{"code": "invalid_actor"}],
        "on_unavailable": dict.fromkeys(FEATURES, "deny"),
    }


def recorded(event_id: str = "usage_1", **kw: Any) -> dict[str, Any]:
    """A record-only consume's answer: allowed, with no value or limit."""
    return {
        "object": "entitlement_consumption",
        "allowed": True,
        "reason": None,
        "value": None,
        "limit": None,
        "event_id": event_id,
        "replayed": False,
        "warnings": [],
        "explanation": None,
        "customer_id": "cus_acme",
        "on_unavailable": "allow",
        **kw,
    }


class Billing:
    """The authz host's hold and consume routes."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.holds: list[Callable[[dict[str, Any]], httpx.Response]] = []
        numbers = iter(range(1, 1000))
        self.hold: Callable[[dict[str, Any]], httpx.Response] = lambda body: reply(200, held(f"hold_{next(numbers)}"))
        self.settle: Callable[[str, dict[str, Any]], httpx.Response] = lambda hold, body: reply(
            200, {"object": "hold_settlement", "hold": {"id": hold, "status": "settled"}}
        )
        self.release: Callable[[str], httpx.Response] = lambda hold: reply(200, {"id": hold, "status": "released"})
        self.release_by_transaction: Callable[[dict[str, Any]], httpx.Response] = lambda body: error(
            404, "hold_not_found"
        )
        self.consume: Callable[[dict[str, Any]], httpx.Response] = lambda body: reply(200, recorded())
        self.settle_errors: list[SettleDeliveryError] = []
        self.sleeps: list[float] = []
        self._lock = threading.Lock()

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        body = json.loads(request.content) if request.content else {}
        with self._lock:
            self.calls.append((path, body))
        if path == "/v1/entitlements/consume":
            return self.consume(body)
        if path == "/v1/entitlements/holds":
            if self.holds:
                return self.holds.pop(0)(body)
            return self.hold(body)
        if path == "/v1/entitlements/holds/release":
            return self.release_by_transaction(body)
        if path.startswith("/v1/entitlements/holds/"):
            hold, action = path.split("/")[-2:]
            return self.settle(hold, body) if action == "settle" else self.release(hold)
        return error(404, "not_found")

    def to(self, suffix: str) -> list[dict[str, Any]]:
        with self._lock:
            return [body for path, body in self.calls if path.endswith(suffix)]

    def paths(self) -> list[str]:
        with self._lock:
            return [path for path, _ in self.calls]

    def sync_client(self) -> Pontive:
        client = Pontive(
            secret_key=KEY,
            management_url=API,
            authz_url=AUTHZ,
            env={},
            http_client=httpx.Client(transport=httpx.MockTransport(self)),
            on_settle_error=self.settle_errors.append,
        )
        client._core.config.sleep = self.sleeps.append
        return client

    def async_client(self) -> AsyncPontive:
        async def sleep(seconds: float) -> None:
            self.sleeps.append(seconds)

        client = AsyncPontive(
            secret_key=KEY,
            management_url=API,
            authz_url=AUTHZ,
            env={},
            http_client=httpx.AsyncClient(transport=httpx.MockTransport(self)),
            on_settle_error=self.settle_errors.append,
        )
        client._core.config.async_sleep = sleep
        return client


class Chunks(httpx2.SyncByteStream, httpx2.AsyncByteStream):
    """A streamed body, in the chunks given; ``stop`` raises after that many, as a cut connection."""

    def __init__(self, chunks: list[bytes], stop: int | None = None) -> None:
        self.chunks = chunks
        self.stop = stop
        self.closed = False

    def __iter__(self) -> Iterator[bytes]:
        for i, chunk in enumerate(self.chunks):
            if self.stop is not None and i == self.stop:
                raise httpx2.ReadError("connection reset")
            yield chunk

    async def __aiter__(self) -> AsyncIterator[bytes]:
        for chunk in self:
            yield chunk

    def close(self) -> None:
        self.closed = True

    async def aclose(self) -> None:
        self.closed = True


def sse(*events: tuple[str | None, Any]) -> list[bytes]:
    out = []
    for name, data in events:
        text = data if isinstance(data, str) else json.dumps(data, separators=(",", ":"))
        out.append(((f"event: {name}\n" if name else "") + f"data: {text}\n\n").encode())
    return out


def anthropic_message(**usage: int) -> dict[str, Any]:
    return {
        "id": "msg_1",
        "type": "message",
        "role": "assistant",
        "model": MODEL,
        "content": [{"type": "text", "text": "hi"}],
        "stop_reason": "end_turn",
        "stop_sequence": None,
        "usage": {"input_tokens": 12, "output_tokens": 5, **usage},
    }


ANTHROPIC_STREAM = sse(
    (
        "message_start",
        {
            "type": "message_start",
            "message": {
                "id": "msg_2",
                "type": "message",
                "role": "assistant",
                "model": MODEL,
                "content": [],
                "stop_reason": None,
                "stop_sequence": None,
                "usage": {"input_tokens": 25, "output_tokens": 1, "cache_read_input_tokens": 200},
            },
        },
    ),
    ("content_block_start", {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}}),
    ("content_block_delta", {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "He"}}),
    ("content_block_delta", {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "y"}}),
    ("content_block_delta", {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "!"}}),
    ("content_block_stop", {"type": "content_block_stop", "index": 0}),
    (
        "message_delta",
        {
            "type": "message_delta",
            "delta": {"stop_reason": "end_turn", "stop_sequence": None},
            "usage": {"output_tokens": 15},
        },
    ),
    ("message_stop", {"type": "message_stop"}),
)


def chat_chunk(**kw: Any) -> dict[str, Any]:
    return {"id": "chatcmpl-1", "object": "chat.completion.chunk", "created": 1, "model": GPT, **kw}


CHAT_STREAM = sse(
    (None, chat_chunk(choices=[{"index": 0, "delta": {"role": "assistant", "content": "Hi"}}], usage=None)),
    (None, chat_chunk(choices=[{"index": 0, "delta": {"content": " there"}}], usage=None)),
    (None, chat_chunk(choices=[{"index": 0, "delta": {}, "finish_reason": "stop"}], usage=None)),
    (
        None,
        chat_chunk(
            choices=[],
            usage={
                "prompt_tokens": 50,
                "completion_tokens": 7,
                "total_tokens": 57,
                "prompt_tokens_details": {"cached_tokens": 20},
            },
        ),
    ),
    (None, "[DONE]"),
)


class Provider:
    """An Anthropic and OpenAI API: answers by path, and records what it was sent."""

    def __init__(self) -> None:
        self.requests: list[httpx2.Request] = []
        self.answer: Callable[[httpx2.Request], httpx2.Response] = self.default
        self.answers: list[Callable[[httpx2.Request], httpx2.Response]] = []
        self.count: Callable[[httpx2.Request], httpx2.Response] = lambda r: httpx2.Response(
            200, json={"input_tokens": 3}
        )
        self._lock = threading.Lock()

    @staticmethod
    def default(request: httpx2.Request) -> httpx2.Response:
        path = request.url.path
        if path.endswith("/messages"):
            return httpx2.Response(200, json=anthropic_message(), headers={"request-id": "req_a"})
        if path.endswith("/embeddings"):
            return httpx2.Response(
                200,
                json={
                    "object": "list",
                    "data": [{"object": "embedding", "index": 0, "embedding": [0.1, 0.2]}],
                    "model": "text-embedding-3-small",
                    "usage": {"prompt_tokens": 6, "total_tokens": 6},
                },
            )
        if path.endswith("/responses"):
            return httpx2.Response(
                200,
                json={
                    "id": "resp_1",
                    "object": "response",
                    "created_at": 1,
                    "model": GPT,
                    "status": "completed",
                    "output": [],
                    "usage": {
                        "input_tokens": 40,
                        "input_tokens_details": {"cached_tokens": 10},
                        "output_tokens": 30,
                        "output_tokens_details": {"reasoning_tokens": 12},
                        "total_tokens": 70,
                    },
                },
            )
        return httpx2.Response(
            200,
            json={
                "id": "chatcmpl-1",
                "object": "chat.completion",
                "created": 1,
                "model": GPT,
                "choices": [{"index": 0, "message": {"role": "assistant", "content": "hi"}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 9, "completion_tokens": 4, "total_tokens": 13},
            },
            headers={"x-request-id": "req_o"},
        )

    def __call__(self, request: httpx2.Request) -> httpx2.Response:
        with self._lock:
            self.requests.append(request)
        if request.url.path.endswith(("/count_tokens", "/input_tokens")):
            return self.count(request)
        if self.answers:
            return self.answers.pop(0)(request)
        return self.answer(request)

    def to(self, suffix: str) -> list[httpx2.Request]:
        with self._lock:
            return [r for r in self.requests if r.url.path.endswith(suffix)]

    def bodies(self, suffix: str) -> list[dict[str, Any]]:
        return [json.loads(r.content) for r in self.to(suffix)]

    def http(self, **kw: Any) -> httpx2.Client:
        return httpx2.Client(transport=pontive.ai.transport(httpx2.MockTransport(self), **kw))

    def async_http(self, **kw: Any) -> httpx2.AsyncClient:
        return httpx2.AsyncClient(transport=pontive.ai.async_transport(httpx2.MockTransport(self), **kw))

    def claude(self, max_retries: int = 0, **kw: Any) -> anthropic.Anthropic:
        return anthropic.Anthropic(api_key="sk-ant-test", http_client=self.http(**kw), max_retries=max_retries)

    def gpt(self, max_retries: int = 0, **kw: Any) -> openai.OpenAI:
        return openai.OpenAI(api_key="sk-test", http_client=self.http(**kw), max_retries=max_retries)


def stream(
    chunks: list[bytes], *, stop: int | None = None, headers: dict[str, str] | None = None
) -> Callable[[httpx2.Request], httpx2.Response]:
    return lambda request: httpx2.Response(
        200, headers={"content-type": "text/event-stream", **(headers or {})}, stream=Chunks(chunks, stop)
    )


@pytest.fixture(autouse=True)
def _isolated(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setattr(_transactions, "MAX_BACKGROUND_WAIT", 0.01)
    monkeypatch.setattr(engine, "_no_count", set())
    monkeypatch.setattr(transport, "_warned", set())
    _transactions._live.clear()
    yield
    _transactions._live.clear()


@pytest.fixture
def billing() -> Billing:
    return Billing()


@pytest.fixture
def provider() -> Provider:
    return Provider()


def ask(claude: anthropic.Anthropic, text: str = "hello there", **kw: Any) -> Any:
    options: dict[str, Any] = {"model": MODEL, "max_tokens": 100, "messages": [{"role": "user", "content": text}]}
    options.update(kw)
    return claude.messages.create(**options)


def starter(client: Pontive, who: Principal | None = None, **kw: Any) -> Binding:
    return client.ai.from_token(who or principal()).bind(preset="ai_credits_starter", **kw)


# --- the hold and the settle -----------------------------------------------------------


def test_a_call_is_held_then_settled_from_its_usage(billing: Billing, provider: Provider) -> None:
    client = billing.sync_client()
    claude = provider.claude()
    provider.answer = lambda r: httpx2.Response(
        200,
        json=anthropic_message(cache_read_input_tokens=300, cache_creation_input_tokens=0),
        headers={"request-id": "req_a"},
    )
    with starter(client):
        message = ask(claude)
    assert message.content[0].text == "hi"
    client.close()

    (hold,) = billing.to("/holds")
    tid = hold["transaction_id"]
    assert tid.startswith("llm_")
    assert hold["subject"] == {"type": "organization", "id": "org_acme"}
    assert hold["actor"] == {"type": "agent", "id": "agt_research", "instance": "pod-7f3"}
    assert hold["on_behalf_of"] == {"type": "user", "id": "user_alice"}
    assert hold["estimate_margin"] == "0.5"
    properties = {"provider": "anthropic", "model": MODEL}
    # A line for every feature: billing settles only a line the hold has. Line 1 marks the call.
    assert hold["lines"] == [
        {
            "feature": "llm_input_tokens",
            "quantity": "4",
            "event_type": "llm_call",
            "properties": {**properties, "call": True},
            "estimated": True,
        },
        {
            "feature": "llm_cached_input_tokens",
            "quantity": "1",
            "event_type": "llm_call",
            "properties": properties,
            "estimated": True,
        },
        {
            "feature": "llm_cache_write_tokens",
            "quantity": "1",
            "event_type": "llm_call",
            "properties": properties,
            "estimated": True,
        },
        {"feature": "llm_output_tokens", "quantity": "100", "event_type": "llm_call", "properties": properties},
    ]
    (settle,) = billing.to("/hold_1/settle")
    # Billing sets the held line's properties under the settle's.
    settled = {"model": MODEL, "request_id": "req_a"}
    assert settle["lines"] == [
        {"feature": "llm_input_tokens", "quantity": "12", "properties": {**settled, "call": True}},
        {"feature": "llm_cached_input_tokens", "quantity": "300", "properties": settled},
        {"feature": "llm_output_tokens", "quantity": "5", "properties": settled},
    ]
    assert provider.to("/count_tokens") == []
    # The hold is the only call before the provider's; the settle comes after.
    assert billing.paths() == ["/v1/entitlements/holds", "/v1/entitlements/holds/hold_1/settle"]


def test_one_feature_takes_every_token(billing: Billing, provider: Provider) -> None:
    client = billing.sync_client()
    provider.answer = lambda r: httpx2.Response(200, json=anthropic_message(cache_read_input_tokens=30))
    with client.ai.from_token(principal()).bind(feature="ai_tokens", properties={"team": "red"}):
        ask(provider.claude())
    client.close()
    (hold,) = billing.to("/holds")
    assert [(line["feature"], line["quantity"]) for line in hold["lines"]] == [("ai_tokens", "4"), ("ai_tokens", "100")]
    assert hold["lines"][0]["properties"] == {"team": "red", "provider": "anthropic", "model": MODEL, "call": True}
    assert "call" not in hold["lines"][1]["properties"]
    (settle,) = billing.to("/settle")
    # Cached input with no feature of its own is settled as input.
    assert [(line["feature"], line["quantity"]) for line in settle["lines"]] == [
        ("ai_tokens", "42"),
        ("ai_tokens", "5"),
    ]


def test_a_feature_merges_over_the_preset(billing: Billing, provider: Provider) -> None:
    client = billing.sync_client()
    with starter(client, feature={"requests": "ai_requests", "output": "out"}, properties={"provider": "gateway"}):
        ask(provider.claude())
    client.close()
    (hold,) = billing.to("/holds")
    assert [(line["feature"], line["quantity"]) for line in hold["lines"]] == [
        ("llm_input_tokens", "4"),
        ("llm_cached_input_tokens", "1"),
        ("llm_cache_write_tokens", "1"),
        ("out", "100"),
        ("ai_requests", "1"),
    ]
    assert "estimated" not in hold["lines"][-1]
    # A gateway's caller names its own provider.
    assert hold["lines"][0]["properties"]["provider"] == "gateway"
    (settle,) = billing.to("/settle")
    assert [(line["feature"], line["quantity"]) for line in settle["lines"]] == [
        ("llm_input_tokens", "12"),
        ("out", "5"),
        ("ai_requests", "1"),
    ]


def test_a_settle_with_no_input_marks_the_call_on_its_next_line(billing: Billing, provider: Provider) -> None:
    client = billing.sync_client()
    provider.answer = lambda r: httpx2.Response(
        200, json=anthropic_message(input_tokens=0, cache_read_input_tokens=300)
    )
    with starter(client):
        ask(provider.claude())
    client.close()
    (settle,) = billing.to("/settle")
    assert [(line["feature"], line["properties"].get("call")) for line in settle["lines"]] == [
        ("llm_cached_input_tokens", True),
        ("llm_output_tokens", None),
    ]


def test_the_call_is_marked_on_the_line_that_takes_the_held_marker(billing: Billing, provider: Provider) -> None:
    client = billing.sync_client()
    provider.answer = lambda r: httpx2.Response(
        200, json=anthropic_message(input_tokens=0, cache_read_input_tokens=300)
    )
    with client.ai.for_customer("cus_1").bind(feature={"input": "t", "cached_input": "c", "output": "t"}):
        ask(provider.claude())
    client.close()
    (hold,) = billing.to("/holds")
    assert [(line["feature"], line["properties"].get("call")) for line in hold["lines"]] == [
        ("t", True),
        ("c", None),
        ("t", None),
    ]
    # Billing gives the settle's "t" line the first held "t" line, whose marker it takes:
    # the marker goes there alone, so the call is counted once.
    (settle,) = billing.to("/settle")
    assert [(line["feature"], line["properties"].get("call")) for line in settle["lines"]] == [
        ("c", None),
        ("t", True),
    ]


@pytest.mark.parametrize(
    ("prefix", "key"),
    [
        ("", "llm_call"),
        (None, "llm_call"),
        ("acme", "acme_llm_call"),
        ("acme_", "acme_llm_call"),
        ("acme__", "acme__llm_call"),
    ],
)
def test_a_key_prefix_joins_as_billing_renders_it(prefix: str | None, key: str) -> None:
    assert engine.join_key(prefix, "llm_call") == key


@pytest.mark.parametrize("prefix", ["Acme", "1acme", "_acme", "acme-x", "a" * 17])
def test_a_key_prefix_billing_would_refuse_is_refused(billing: Billing, prefix: str) -> None:
    meter = billing.sync_client().ai.from_token(principal())
    with pytest.raises(ValueError, match="key_prefix"):
        meter.bind(preset="ai_credits_starter", key_prefix=prefix)


@pytest.mark.parametrize("prefix", ["acme", "acme_", "acme__", "a" * 16])
def test_a_preset_takes_the_template_key_prefix(billing: Billing, provider: Provider, prefix: str) -> None:
    client = billing.sync_client()
    with starter(client, key_prefix=prefix):
        ask(provider.claude())
    (hold,) = billing.to("/holds")
    # As billing renders the template: the prefix less one trailing underscore, then _{key}.
    joined = prefix.removesuffix("_")
    assert [line["feature"] for line in hold["lines"]] == [f"{joined}_{f}" for f in FEATURES]
    assert {line["event_type"] for line in hold["lines"]} == {f"{joined}_llm_call"}


def test_binding_options_are_checked(billing: Billing) -> None:
    meter = billing.sync_client().ai.from_token(principal())
    with pytest.raises(ValueError, match="needs a feature or a preset"):
        meter.bind()
    with pytest.raises(ValueError, match="needs a feature or a preset"):
        meter.bind(feature={"cached_input": "c"})
    with pytest.raises(ValueError, match="no preset"):
        meter.bind(preset="nope")
    with pytest.raises(ValueError, match="no token type 'tokens'"):
        meter.bind(feature={"tokens": "a"})  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="count_tokens"):
        meter.bind(feature="a", count_tokens="sometimes")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="120 printable ASCII"):
        meter.bind(feature="a", transaction_id="x" * 121)
    with pytest.raises(ValueError, match="120 printable ASCII"):
        meter.bind(feature="a", transaction_id="has space")
    meter.bind(feature={"input": "a"})


def test_an_anthropic_stream_settles_once_it_is_read(billing: Billing, provider: Provider) -> None:
    client = billing.sync_client()
    provider.answer = stream(ANTHROPIC_STREAM, headers={"request-id": "req_s"})
    with starter(client):
        events = list(ask(provider.claude(), stream=True))
    assert [e.type for e in events][-1] == "message_stop"
    client.close()
    (settle,) = billing.to("/settle")
    assert [(line["feature"], line["quantity"]) for line in settle["lines"]] == [
        ("llm_input_tokens", "25"),
        ("llm_cached_input_tokens", "200"),
        ("llm_output_tokens", "15"),
    ]
    assert settle["lines"][0]["properties"] == {"model": MODEL, "request_id": "req_s", "call": True}


def test_the_stream_is_handed_back_before_it_is_settled(billing: Billing, provider: Provider) -> None:
    client = billing.sync_client()
    provider.answer = stream(ANTHROPIC_STREAM)
    with starter(client):
        events = ask(provider.claude(), stream=True)
        first = next(iter(events))
        assert first.type == "message_start"
        assert billing.to("/settle") == []
        for _ in events:
            pass
    client.close()
    assert len(billing.to("/settle")) == 1


def test_a_streamed_chat_call_asks_for_its_usage_and_settles_from_it(billing: Billing, provider: Provider) -> None:
    client = billing.sync_client()
    provider.answer = stream(CHAT_STREAM)
    with starter(client):
        chunks = list(
            provider.gpt().chat.completions.create(model=GPT, messages=[{"role": "user", "content": "hi"}], stream=True)
        )
    # The usage chunk, with no choices, is passed through as OpenAI documents it.
    assert chunks[-1].choices == []
    assert chunks[-1].usage is not None
    (sent,) = provider.bodies("/chat/completions")
    assert sent["stream_options"] == {"include_usage": True}
    client.close()
    (hold,) = billing.to("/holds")
    assert hold["lines"][-1] == {
        "feature": "llm_output_tokens",
        "quantity": "4096",
        "event_type": "llm_call",
        "properties": {"provider": "openai", "model": GPT},
    }
    (settle,) = billing.to("/settle")
    assert [(line["feature"], line["quantity"]) for line in settle["lines"]] == [
        ("llm_input_tokens", "30"),
        ("llm_cached_input_tokens", "20"),
        ("llm_output_tokens", "7"),
    ]


def test_responses_and_embeddings(billing: Billing, provider: Provider) -> None:
    client = billing.sync_client()
    gpt = provider.gpt()
    with starter(client):
        gpt.responses.create(model=GPT, input="hello", max_output_tokens=300)
        gpt.embeddings.create(model="text-embedding-3-small", input="hello")
    client.close()
    responses, embeddings = billing.to("/holds")
    assert responses["lines"][-1]["quantity"] == "300"
    # Embeddings produce no output, so hold none.
    assert [line["feature"] for line in embeddings["lines"]] == list(FEATURES[:3])
    settles = billing.to("/settle")
    assert [(line["feature"], line["quantity"]) for line in settles[0]["lines"]] == [
        ("llm_input_tokens", "30"),
        ("llm_cached_input_tokens", "10"),
        ("llm_output_tokens", "30"),
    ]
    assert [(line["feature"], line["quantity"]) for line in settles[1]["lines"]] == [("llm_input_tokens", "6")]


def test_an_answer_without_usage_settles_at_the_held_amounts(billing: Billing, provider: Provider) -> None:
    client = billing.sync_client()
    message = anthropic_message()
    del message["usage"]
    provider.answer = lambda r: httpx2.Response(200, json=message)
    with starter(client):
        ask(provider.claude())
    client.close()
    (settle,) = billing.to("/settle")
    assert [(line["feature"], line["quantity"]) for line in settle["lines"]] == [
        ("llm_input_tokens", "4"),
        ("llm_output_tokens", "100"),
    ]
    assert all(line["properties"]["estimated"] is True for line in settle["lines"])


def test_a_compressed_json_body_read_as_it_streams(billing: Billing, provider: Provider) -> None:
    body = gzip.compress(json.dumps(anthropic_message(cache_creation_input_tokens=8)).encode())
    provider.answer = lambda r: httpx2.Response(
        200,
        headers={"content-type": "application/json", "content-encoding": "gzip"},
        stream=Chunks([body[i : i + 9] for i in range(0, len(body), 9)]),
    )
    client = billing.sync_client()
    with starter(client):
        message = ask(provider.claude())
    assert message.usage.cache_creation_input_tokens == 8
    (sent,) = provider.to("/messages")
    assert sent.headers["accept-encoding"] == "gzip, deflate"
    client.close()
    (settle,) = billing.to("/settle")
    assert [(line["feature"], line["quantity"]) for line in settle["lines"]] == [
        ("llm_input_tokens", "12"),
        ("llm_cache_write_tokens", "8"),
        ("llm_output_tokens", "5"),
    ]


# --- streams cut short ----------------------------------------------------------------


def test_a_chat_stream_closed_before_its_usage_settles_the_estimate_and_its_deltas(
    billing: Billing, provider: Provider
) -> None:
    client = billing.sync_client()
    provider.answer = stream(CHAT_STREAM)
    with starter(client):
        chunks = provider.gpt().chat.completions.create(
            model=GPT, messages=[{"role": "user", "content": "hi"}], stream=True
        )
        for i, _ in enumerate(chunks):
            if i == 1:
                break
        chunks.close()
    client.close()
    (settle,) = billing.to("/settle")
    assert [(line["feature"], line["quantity"]) for line in settle["lines"]] == [
        ("llm_input_tokens", "1"),
        ("llm_output_tokens", "2"),
    ]
    assert all(line["properties"]["estimated"] is True for line in settle["lines"])


def test_an_anthropic_stream_cut_settles_its_last_usage_and_no_fewer_than_its_deltas(
    billing: Billing, provider: Provider
) -> None:
    client = billing.sync_client()
    provider.answer = stream(ANTHROPIC_STREAM, stop=4)
    with starter(client), pytest.raises(anthropic.APIConnectionError):
        list(ask(provider.claude(), stream=True))
    client.close()
    (settle,) = billing.to("/settle")
    assert [(line["feature"], line["quantity"]) for line in settle["lines"]] == [
        ("llm_input_tokens", "25"),
        ("llm_cached_input_tokens", "200"),
        ("llm_output_tokens", "2"),
    ]
    # The input was reported; only the output, from the deltas, is estimated.
    assert "estimated" not in settle["lines"][0]["properties"]
    assert settle["lines"][2]["properties"]["estimated"] is True


# --- counting near the limit ----------------------------------------------------------


def test_a_refusal_for_an_amount_counts_then_holds_the_count(billing: Billing, provider: Provider) -> None:
    client = billing.sync_client()
    billing.holds = [lambda b: reply(200, refused()), lambda b: reply(200, held("hold_2"))]
    long = "x" * 300
    with starter(client):
        ask(provider.claude(), text=long, system="be brief", metadata={"user_id": "u"})
    client.close()
    first, second = billing.to("/holds")
    assert first["transaction_id"] == second["transaction_id"]
    assert first["lines"][0]["quantity"] == "103"
    assert first["lines"][0]["estimated"] is True
    assert second["lines"][0]["quantity"] == "3"
    assert "estimated" not in second["lines"][0]
    assert second["estimate_margin"] == "0.5"
    (count,) = provider.to("/count_tokens")
    assert json.loads(count.content) == {
        "model": MODEL,
        "messages": [{"role": "user", "content": long}],
        "system": "be brief",
    }
    # The count is sent with the call's own headers.
    assert count.headers["authorization"] == "Bearer sk-ant-test"
    assert "anthropic-version" in count.headers
    assert len(billing.to("/hold_2/settle")) == 1


def test_a_count_no_lower_than_the_refused_estimate_is_not_held_again(billing: Billing, provider: Provider) -> None:
    client = billing.sync_client()
    billing.hold = lambda b: reply(200, refused())
    provider.count = lambda r: httpx2.Response(200, json={"input_tokens": 500})
    with starter(client), pytest.raises(MeteredCallRefusedError) as caught:
        ask(provider.claude(max_retries=2))
    err = caught.value
    assert err.reason == "balance_exhausted"
    assert err.transaction_id == billing.to("/holds")[0]["transaction_id"]
    assert err.limit == LIMIT
    assert err.feature == "llm_input_tokens"
    assert err.warnings == [{"code": "invalid_actor"}]
    # Raised through the SDK as its own error, so neither wrapped nor retried.
    assert isinstance(err, anthropic.AnthropicError)
    assert len(billing.to("/holds")) == 1
    assert provider.to("/messages") == []
    assert err.to_response().status == 402


def test_from_error_finds_a_refusal_a_wrapper_left_in_its_cause() -> None:
    refused_call = MeteredCallRefusedError("balance_exhausted", transaction_id="t")
    wrapped = RuntimeError("an agent framework's error")
    wrapped.__cause__ = refused_call
    assert MeteredCallRefusedError.from_error(wrapped) is refused_call
    # Raised while handling it, `from None`: the context is hidden from a traceback, not from from_error.
    handled = KeyError("raised while handling it")
    handled.__context__ = wrapped
    handled.__suppress_context__ = True
    assert MeteredCallRefusedError.from_error(handled) is refused_call
    assert MeteredCallRefusedError.from_error(refused_call) is refused_call
    assert MeteredCallRefusedError.from_error(ValueError("x")) is None
    assert MeteredCallRefusedError.from_error(None) is None
    unmetered = UnmeteredCallError("why", "https://x")
    other = RuntimeError("w")
    other.__cause__ = unmetered
    assert UnmeteredCallError.from_error(other) is unmetered
    assert UnmeteredCallError.from_error(wrapped) is None


def test_a_refusal_that_is_not_for_an_amount_is_not_counted(billing: Billing, provider: Provider) -> None:
    client = billing.sync_client()
    billing.hold = lambda b: reply(200, refused("not_entitled"))
    with starter(client), pytest.raises(MeteredCallRefusedError, match="not_entitled"):
        ask(provider.claude())
    assert provider.to("/count_tokens") == []


def test_near_the_limit_the_count_replaces_the_estimate_in_place(billing: Billing, provider: Provider) -> None:
    client = billing.sync_client()
    billing.holds = [lambda b: reply(200, held("hold_1", near_limit=True)), lambda b: reply(200, held("hold_1"))]
    with starter(client):
        ask(provider.claude())
    client.close()
    first, second = billing.to("/holds")
    assert second["transaction_id"] == first["transaction_id"]
    assert second["lines"][0]["quantity"] == "3"
    assert len(billing.to("/hold_1/settle")) == 1


def test_a_refused_re_hold_releases_the_estimate_and_refuses_the_call(billing: Billing, provider: Provider) -> None:
    client = billing.sync_client()
    billing.holds = [lambda b: reply(200, held("hold_1", near_limit=True)), lambda b: reply(200, refused())]
    provider.count = lambda r: httpx2.Response(200, json={"input_tokens": 9000})
    with starter(client), pytest.raises(MeteredCallRefusedError, match="balance_exhausted"):
        ask(provider.claude())
    client.close()
    assert billing.paths()[-1] == "/v1/entitlements/holds/hold_1/release"
    assert provider.to("/messages") == []


def test_a_re_hold_billing_does_not_answer_keeps_the_estimate(billing: Billing, provider: Provider) -> None:
    client = billing.sync_client()
    billing.holds = [lambda b: reply(200, held("hold_1", near_limit=True)), lambda b: error(503, "unavailable")]
    with starter(client):
        ask(provider.claude())
    client.close()
    assert len(billing.to("/holds")) == 2
    assert len(billing.to("/hold_1/settle")) == 1


def test_a_hold_after_a_refusal_that_billing_does_not_answer_is_released(billing: Billing, provider: Provider) -> None:
    client = billing.sync_client()
    billing.holds = [lambda b: reply(200, refused()), lambda b: error(503, "unavailable")]
    with starter(client), pytest.raises(MeteredCallRefusedError, match="balance_exhausted"):
        ask(provider.claude())
    client.close()
    # The second hold may have landed with its answer lost: released by its transaction id.
    (released,) = billing.to("/holds/release")
    assert released["transaction_id"] == billing.to("/holds")[0]["transaction_id"]
    assert provider.to("/messages") == []


def test_a_transaction_billing_already_closed_is_sent_and_not_paid_again(
    billing: Billing, provider: Provider, caplog: pytest.LogCaptureFixture
) -> None:
    client = billing.sync_client()
    settled = held()
    settled["hold"]["status"] = "settled"
    settled["replayed"] = True
    billing.hold = lambda b: reply(200, settled)
    with starter(client, transaction_id="req_9"), caplog.at_level(logging.WARNING, logger="pontive"):
        ask(provider.claude())
    client.close()
    assert len(provider.to("/messages")) == 1
    assert billing.paths() == ["/v1/entitlements/holds"]
    assert any("req_9 was already settled" in r.getMessage() for r in caplog.records)


def test_count_never_keeps_the_estimate(billing: Billing, provider: Provider) -> None:
    client = billing.sync_client()
    billing.hold = lambda b: reply(200, held(near_limit=True))
    with starter(client, count_tokens="never"):
        ask(provider.claude())
    assert provider.to("/count_tokens") == []
    assert len(billing.to("/holds")) == 1


def test_count_always_counts_before_the_hold(billing: Billing, provider: Provider) -> None:
    client = billing.sync_client()
    billing.hold = lambda b: reply(200, held(near_limit=True))
    with starter(client, count_tokens="always"):
        ask(provider.claude())
    (hold,) = billing.to("/holds")
    assert hold["lines"][0]["quantity"] == "3"
    assert "estimated" not in hold["lines"][0]
    assert len(provider.to("/count_tokens")) == 1


def test_a_failed_count_keeps_the_estimate(billing: Billing, provider: Provider) -> None:
    client = billing.sync_client()
    billing.hold = lambda b: reply(200, held(near_limit=True))
    provider.count = lambda r: httpx2.Response(429, json={"type": "error"})
    with starter(client):
        ask(provider.claude())
    assert len(billing.to("/holds")) == 1
    assert len(provider.to("/messages")) == 1


@pytest.mark.parametrize("status", [404, 405])
def test_a_count_endpoint_that_is_not_there_is_not_asked_again(
    billing: Billing, provider: Provider, status: int
) -> None:
    client = billing.sync_client()
    billing.hold = lambda b: reply(200, held(near_limit=True))
    provider.count = lambda r: httpx2.Response(status, json={"error": "no route"})
    claude = provider.claude()
    with starter(client):
        ask(claude)
        ask(claude)
    assert len(provider.to("/count_tokens")) == 1


def test_chat_completions_and_uncountable_requests_keep_the_estimate(billing: Billing, provider: Provider) -> None:
    client = billing.sync_client()
    billing.hold = lambda b: reply(200, refused())
    with starter(client):
        with pytest.raises(MeteredCallRefusedError):
            provider.gpt().chat.completions.create(model=GPT, messages=[{"role": "user", "content": "hi"}])
        with pytest.raises(MeteredCallRefusedError):
            ask(provider.claude(), tools=[{"type": "web_search_20260318", "name": "web_search"}])
    assert provider.to("/count_tokens") == []
    assert provider.to("/input_tokens") == []


def test_responses_count_at_their_own_endpoint(billing: Billing, provider: Provider) -> None:
    client = billing.sync_client()
    billing.holds = [lambda b: reply(200, refused("allowance_exhausted")), lambda b: reply(200, held())]
    provider.count = lambda r: httpx2.Response(200, json={"object": "response.input_tokens", "input_tokens": 2})
    with starter(client):
        provider.gpt().responses.create(model=GPT, input="x" * 60, store=False, max_output_tokens=50, instructions="be")
    (count,) = provider.to("/responses/input_tokens")
    # A projection of the call's body: the fields the count takes.
    assert json.loads(count.content) == {"model": GPT, "input": "x" * 60, "instructions": "be"}
    assert count.headers["authorization"] == "Bearer sk-test"
    assert billing.to("/holds")[1]["lines"][0]["quantity"] == "2"


# --- failures --------------------------------------------------------------------------


def test_a_provider_error_releases_the_hold(billing: Billing, provider: Provider) -> None:
    client = billing.sync_client()
    provider.answer = lambda r: httpx2.Response(400, json={"type": "error", "error": {"type": "invalid_request_error"}})
    with starter(client), pytest.raises(anthropic.BadRequestError):
        ask(provider.claude())
    client.close()
    assert billing.paths() == ["/v1/entitlements/holds", "/v1/entitlements/holds/hold_1/release"]


def test_a_network_failure_releases_the_hold(billing: Billing, provider: Provider) -> None:
    client = billing.sync_client()

    def down(request: httpx2.Request) -> httpx2.Response:
        raise httpx2.ConnectError("refused")

    provider.answer = down
    with starter(client), pytest.raises(anthropic.APIConnectionError):
        ask(provider.claude())
    client.close()
    assert billing.paths()[-1] == "/v1/entitlements/holds/hold_1/release"


def test_an_sdk_retry_holds_again_under_the_calls_transaction_id(billing: Billing, provider: Provider) -> None:
    client = billing.sync_client()
    overloaded = httpx2.Response(
        529, json={"type": "error", "error": {"type": "overloaded_error"}}, headers={"retry-after-ms": "300"}
    )
    provider.answers = [lambda r: overloaded]
    with starter(client):
        ask(provider.claude(max_retries=1))
    client.close()
    first, second = billing.to("/holds")
    assert first["transaction_id"] == second["transaction_id"]
    assert billing.paths() == [
        "/v1/entitlements/holds",
        "/v1/entitlements/holds/hold_1/release",
        "/v1/entitlements/holds",
        "/v1/entitlements/holds/hold_2/settle",
    ]


def test_a_retry_before_the_release_is_answered_takes_a_new_transaction_id() -> None:
    attempts = engine.Attempts(None)
    ids = iter(["llm_1", "llm_2"])

    def take() -> engine.Attempt:
        return attempts.take("fp", "https://api.anthropic.com/v1/messages", {}, lambda: next(ids))

    first = take()
    first.failed()
    first.released()
    # The release landed: the retry keeps the call's id.
    retry = take()
    assert (first.transaction_id, retry.transaction_id) == ("llm_1", "llm_1")
    retry.failed()
    # Its release still on its way: the next takes a new one, and keeps it once that lands.
    again = take()
    assert again.transaction_id == "llm_1-r1"
    again.failed()
    assert take().transaction_id == "llm_1-r2"
    again.released()
    last = take()
    assert last.transaction_id == "llm_1-r1"
    # A success forgets the call: the same request again is a new call.
    last.succeeded()
    assert take().transaction_id == "llm_2"


def test_a_fixed_transaction_id_numbers_the_bindings_calls(billing: Billing, provider: Provider) -> None:
    client = billing.sync_client()
    claude = provider.claude()
    with starter(client, transaction_id="req_42"):
        ask(claude)
        ask(claude, text="again")
    assert [h["transaction_id"] for h in billing.to("/holds")] == ["req_42", "req_42.2"]
    seen: list[pontive.ai.MeteredRequest] = []

    def named(request: pontive.ai.MeteredRequest) -> str:
        seen.append(request)
        return f"fn_{request.sequence}"

    with starter(client, transaction_id=named):
        ask(claude)
    assert billing.to("/holds")[-1]["transaction_id"] == "fn_1"
    assert seen[0].url == "https://api.anthropic.com/v1/messages"
    assert seen[0].body["model"] == MODEL
    with starter(client, transaction_id=lambda r: "not ascii é"), pytest.raises(ValueError, match="printable ASCII"):
        ask(claude)


def test_consume_busy_is_waited_out(billing: Billing, provider: Provider) -> None:
    client = billing.sync_client()
    billing.holds = [lambda b: error(429, "consume_busy", retry_after="1")]
    with starter(client):
        ask(provider.claude())
    assert billing.sleeps == [1.0]
    first, second = billing.to("/holds")
    assert first == second


def test_hold_limit_reached_refuses_the_call(billing: Billing, provider: Provider) -> None:
    client = billing.sync_client()
    billing.hold = lambda b: error(429, "hold_limit_reached", retry_after="7")
    with starter(client), pytest.raises(MeteredCallRefusedError) as caught:
        ask(provider.claude(max_retries=2))
    assert caught.value.reason == "hold_limit_reached"
    assert caught.value.transaction_id is not None
    response = caught.value.to_response()
    assert response.status == 429
    assert ("retry-after", "7") in response.headers
    assert len(billing.to("/holds")) == 1


def test_a_token_with_no_customer_raises_through_the_sdk(billing: Billing, provider: Provider) -> None:
    client = billing.sync_client()
    with starter(client, principal(org_id=None)), pytest.raises(CustomerUnresolvedError):
        ask(provider.claude(max_retries=2))
    assert billing.calls == []
    billing.hold = lambda b: error(404, "customer_not_found")
    with starter(client), pytest.raises(CustomerUnresolvedError) as caught:
        ask(provider.claude(max_retries=2))
    assert isinstance(caught.value, anthropic.AnthropicError)
    assert len(billing.to("/holds")) == 1


def test_a_settle_billing_never_takes_is_reported(billing: Billing, provider: Provider) -> None:
    client = billing.sync_client()
    billing.settle = lambda hold, body: error(409, "hold_closed")
    with starter(client):
        ask(provider.claude())
    client.close()
    (failure,) = billing.settle_errors
    assert (failure.action, failure.code, failure.hold_id) == ("settle", "hold_closed", "hold_1")


# --- billing down ---------------------------------------------------------------------


def test_billing_down_with_every_feature_allowed_goes_ahead_and_writes_late(
    billing: Billing, provider: Provider
) -> None:
    client = billing.sync_client()
    claude = provider.claude()
    with starter(client):
        ask(claude)  # learns on_unavailable: allow
    billing.holds = [lambda b: error(503, "entitlement_unavailable")]
    with starter(client, transaction_id="late_1"):
        ask(claude)
    client.close()
    # The hold that got no answer is the only one: nothing is held or settled after the call.
    assert [h["transaction_id"] for h in billing.to("/holds")][-1] == "late_1"
    assert len(billing.to("/settle")) == 1
    # Each settle line is recorded without deciding, under the id a settle of its held line gives its
    # event, {transaction_id}:{n}: input is held line 1, output held line 4. The held line's properties
    # are set under the settle line's, as a settle records them, so the call is marked once.
    assert billing.to("/v1/entitlements/consume") == [
        {
            "subject": {"type": "organization", "id": "org_acme"},
            "feature": "llm_input_tokens",
            "transaction_id": "late_1:1",
            "record_only": True,
            "quantity": "12",
            "event_type": "llm_call",
            "properties": {"provider": "anthropic", "model": MODEL, "call": True, "request_id": "req_a"},
            "actor": {"type": "agent", "id": "agt_research", "instance": "pod-7f3"},
            "on_behalf_of": {"type": "user", "id": "user_alice"},
        },
        {
            "subject": {"type": "organization", "id": "org_acme"},
            "feature": "llm_output_tokens",
            "transaction_id": "late_1:4",
            "record_only": True,
            "quantity": "5",
            "event_type": "llm_call",
            "properties": {"provider": "anthropic", "model": MODEL, "request_id": "req_a"},
            "actor": {"type": "agent", "id": "agt_research", "instance": "pod-7f3"},
            "on_behalf_of": {"type": "user", "id": "user_alice"},
        },
    ]
    # Then the hold that may have landed is released, so held lines 2 and 3, which the settle does not
    # name, never expire at their estimates.
    assert billing.to("/holds/release") == [
        {"subject": {"type": "organization", "id": "org_acme"}, "transaction_id": "late_1"}
    ]
    assert billing.paths()[-3:] == [
        "/v1/entitlements/consume",
        "/v1/entitlements/consume",
        "/v1/entitlements/holds/release",
    ]
    assert billing.settle_errors == []


def test_a_late_write_billing_answers_late_is_retried_line_by_line(billing: Billing, provider: Provider) -> None:
    client = billing.sync_client()
    claude = provider.claude()
    with starter(client):
        ask(claude)
    billing.holds = [lambda b: error(503, "entitlement_unavailable")]
    answers = iter([recorded("usage_1"), None, recorded("usage_2")])

    def consume(body: dict[str, Any]) -> httpx.Response:
        answer = next(answers)
        return reply(200, answer) if answer is not None else error(503, "unavailable")

    billing.consume = consume
    with starter(client, transaction_id="late_2"):
        ask(claude)
    deadline = time.monotonic() + 5
    while not billing.to("/holds/release"):  # the retry, on a worker thread
        assert time.monotonic() < deadline, "timed out"
        time.sleep(0.005)
    client.close()
    # The retry resumes at the line that got no answer: a line recorded is not sent again.
    assert [b["transaction_id"] for b in billing.to("/v1/entitlements/consume")] == [
        "late_2:1",
        "late_2:4",
        "late_2:4",
    ]
    assert [b["transaction_id"] for b in billing.to("/holds/release")] == ["late_2"]
    assert billing.settle_errors == []


def test_a_late_write_billing_refuses_is_reported(billing: Billing, provider: Provider) -> None:
    client = billing.sync_client()
    claude = provider.claude()
    with starter(client):
        ask(claude)
    billing.holds = [lambda b: error(503, "entitlement_unavailable")]
    billing.consume = lambda body: error(403, "module_required")
    with starter(client, transaction_id="late_3"):
        ask(claude)
    client.close()
    # Each line refused is told, the rest still sent; the hold is left to expire, the backstop.
    assert [(f.action, f.code, f.transaction_id, f.hold_id) for f in billing.settle_errors] == [
        ("record_only", "module_required", "late_3", None),
        ("record_only", "module_required", "late_3", None),
    ]
    assert [[line["feature"] for line in f.lines] for f in billing.settle_errors] == [
        ["llm_input_tokens"],
        ["llm_output_tokens"],
    ]
    assert len(billing.to("/v1/entitlements/consume")) == 2
    assert billing.to("/holds/release") == []


def test_billing_down_with_a_feature_never_seen_refuses(billing: Billing, provider: Provider) -> None:
    client = billing.sync_client()
    billing.hold = lambda b: error(503, "entitlement_unavailable")
    with starter(client), pytest.raises(MeteredCallRefusedError) as caught:
        ask(provider.claude(max_retries=2))
    assert caught.value.reason == "entitlement_unavailable"
    assert caught.value.to_response().status == 503
    assert caught.value.transaction_id == billing.to("/holds")[0]["transaction_id"]
    client.close()
    assert provider.to("/messages") == []
    # A hold whose answer was lost may have landed: it is released by its transaction id.
    assert len(billing.to("/holds/release")) == 1


# --- what is not metered --------------------------------------------------------------


def test_an_unbound_call_passes_through_with_one_warning(provider: Provider, caplog: pytest.LogCaptureFixture) -> None:
    claude = provider.claude()
    with caplog.at_level(logging.WARNING, logger="pontive"):
        ask(claude)
        ask(claude)
    assert len(provider.to("/messages")) == 2
    assert len([r for r in caplog.records if "unmetered" in r.message]) == 1


def test_a_strict_client_refuses_an_unbound_call(provider: Provider) -> None:
    with pytest.raises(UnmeteredCallError) as caught:
        ask(provider.claude(strict=True))
    assert caught.value.why == transport.UNBOUND
    assert caught.value.url == "https://api.anthropic.com/v1/messages"
    assert isinstance(caught.value, anthropic.AnthropicError)
    assert provider.requests == []


def test_a_body_that_cannot_be_metered(billing: Billing, provider: Provider, caplog: pytest.LogCaptureFixture) -> None:
    client = billing.sync_client()
    url = "https://api.anthropic.com/v1/messages"
    with starter(client), caplog.at_level(logging.WARNING, logger="pontive"):
        provider.http().post(url, content=b"not json")
        provider.http().post(url, json={"messages": []})
        with pytest.raises(UnmeteredCallError, match="names no model"):
            provider.http(strict=True).post(url, json={"messages": []})
    assert billing.calls == []
    assert len(provider.to("/messages")) == 2
    assert [r.getMessage().split(": ")[-1] for r in caplog.records] == [
        "the request body is not JSON",
        "the request names no model",
    ]


def test_other_requests_pass_through_unmetered(billing: Billing, provider: Provider) -> None:
    client = billing.sync_client()
    provider.answer = lambda r: httpx2.Response(200, json={"input_tokens": 1})
    with starter(client):
        provider.claude().messages.count_tokens(model=MODEL, messages=[{"role": "user", "content": "x"}])
        provider.http().get("https://api.anthropic.com/v1/models")
    assert billing.calls == []


def test_a_sync_binding_does_not_meter_an_async_client(billing: Billing, provider: Provider) -> None:
    client = billing.sync_client()

    async def call() -> None:
        claude = anthropic.AsyncAnthropic(api_key="k", http_client=provider.async_http(), max_retries=2)
        await claude.messages.create(model=MODEL, max_tokens=1, messages=[{"role": "user", "content": "x"}])

    with starter(client), pytest.raises(pontive.ConfigurationError, match="AsyncPontive"):
        asyncio.run(call())


# --- clients --------------------------------------------------------------------------


def test_http_client_is_an_httpx2_client_the_sdks_take(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.internal:3128")
    client = pontive.ai.http_client()
    assert isinstance(client, httpx2.Client)
    assert type(client._transport).__name__ == "MeteredTransport"
    assert client._mounts
    assert all(type(t).__name__ == "MeteredTransport" for t in client._mounts.values() if t is not None)
    assert client.timeout.read == 600.0
    anthropic.Anthropic(api_key="k", http_client=client)
    openai.OpenAI(api_key="k", http_client=client)
    assert isinstance(pontive.ai.async_http_client(), httpx2.AsyncClient)


def test_transport_wraps_httpx_or_httpx2() -> None:
    assert isinstance(pontive.ai.transport(httpx.MockTransport(lambda r: httpx.Response(200))), httpx.BaseTransport)
    assert isinstance(pontive.ai.transport(), httpx2.BaseTransport)
    assert isinstance(pontive.ai.async_transport(), httpx2.AsyncBaseTransport)
    with pytest.raises(TypeError):
        pontive.ai.transport(object())  # type: ignore[call-overload]


def test_for_customer_names_the_customer_and_the_actor(billing: Billing, provider: Provider) -> None:
    client = billing.sync_client()
    meter = client.ai.for_customer("cus_9", actor={"type": "agent", "id": "agt_batch"})
    with meter.bind(feature={"input": "in", "output": "out"}, hold_ttl=120):
        ask(provider.claude())
    (hold,) = billing.to("/holds")
    assert hold["customer_id"] == "cus_9"
    assert "subject" not in hold
    assert hold["actor"] == {"type": "agent", "id": "agt_batch"}
    assert hold["ttl"] == 120
    assert [line["feature"] for line in hold["lines"]] == ["in", "out"]


def test_bindings_nest(billing: Billing, provider: Provider) -> None:
    client = billing.sync_client()
    claude = provider.claude()
    with client.ai.for_customer("cus_outer").bind(feature="a"):
        with client.ai.for_customer("cus_inner").bind(feature="b"):
            ask(claude)
        ask(claude)
    assert [h["customer_id"] for h in billing.to("/holds")] == ["cus_inner", "cus_outer"]


def test_the_decision_response_answers_a_metered_refusal() -> None:
    err = MeteredCallRefusedError("allowance_exhausted", {"reason": "allowance_exhausted", "limit": LIMIT})
    answered = pontive.management.decision_response(err)
    assert answered is not None
    assert answered.status == 402
    assert json.loads(answered.body) == {"error": {"code": "allowance_exhausted", "limit": LIMIT}}


# --- async ----------------------------------------------------------------------------


async def test_async_clients_are_metered(billing: Billing, provider: Provider) -> None:
    client = billing.async_client()
    claude = anthropic.AsyncAnthropic(api_key="k", http_client=provider.async_http(), max_retries=0)
    provider.answers = [lambda r: httpx2.Response(200, json=anthropic_message()), stream(ANTHROPIC_STREAM)]
    async with client.ai.from_token(principal()).bind(preset="ai_credits_starter"):
        await claude.messages.create(model=MODEL, max_tokens=10, messages=[{"role": "user", "content": "x"}])
        events = await claude.messages.create(
            model=MODEL, max_tokens=10, messages=[{"role": "user", "content": "x"}], stream=True
        )
        async for _ in events:
            pass
    await client.close()
    assert len(billing.to("/holds")) == 2
    first, second = billing.to("/settle")
    assert first["lines"][0]["quantity"] == "12"
    assert second["lines"][-1] == {
        "feature": "llm_output_tokens",
        "quantity": "15",
        "properties": {"model": MODEL, "request_id": "msg_2"},
    }


async def test_async_refusal_and_count(billing: Billing, provider: Provider) -> None:
    client = billing.async_client()
    gpt = openai.AsyncOpenAI(api_key="k", http_client=provider.async_http(), max_retries=2)
    billing.holds = [lambda b: reply(200, refused()), lambda b: reply(200, refused())]
    provider.count = lambda r: httpx2.Response(200, json={"input_tokens": 1})
    with client.ai.from_token(principal()).bind(preset="ai_credits_starter"), pytest.raises(MeteredCallRefusedError):
        await gpt.responses.create(model=GPT, input="x" * 30)
    assert len(billing.to("/holds")) == 2
    assert len(provider.to("/input_tokens")) == 1
    assert provider.to("/responses") == []


async def test_an_async_provider_failure_releases(billing: Billing, provider: Provider) -> None:
    client = billing.async_client()
    claude = anthropic.AsyncAnthropic(api_key="k", http_client=provider.async_http(), max_retries=0)
    provider.answer = lambda r: httpx2.Response(500, json={"type": "error", "error": {"type": "api_error"}})
    with (
        client.ai.from_token(principal()).bind(preset="ai_credits_starter"),
        pytest.raises(anthropic.InternalServerError),
    ):
        await claude.messages.create(model=MODEL, max_tokens=10, messages=[{"role": "user", "content": "x"}])
    await client.close()
    assert billing.paths()[-1] == "/v1/entitlements/holds/hold_1/release"


async def test_concurrent_tasks_keep_their_own_binding(billing: Billing, provider: Provider) -> None:
    client = billing.async_client()
    claude = anthropic.AsyncAnthropic(api_key="k", http_client=provider.async_http(), max_retries=0)

    async def one(customer: str) -> None:
        with client.ai.for_customer(customer).bind(feature="t"):
            await asyncio.sleep(0)
            await claude.messages.create(model=MODEL, max_tokens=1, messages=[{"role": "user", "content": customer}])

    await asyncio.gather(*(one(f"cus_{i}") for i in range(5)))
    await client.close()
    assert sorted(h["customer_id"] for h in billing.to("/holds")) == [f"cus_{i}" for i in range(5)]


async def test_async_billing_down_writes_each_line_record_only(billing: Billing, provider: Provider) -> None:
    client = billing.async_client()
    claude = anthropic.AsyncAnthropic(api_key="k", http_client=provider.async_http(), max_retries=0)
    provider.answers = [lambda r: httpx2.Response(200, json=anthropic_message()) for _ in range(2)]
    binding = client.ai.from_token(principal()).bind(preset="ai_credits_starter", transaction_id="late_a")
    async with binding:
        await claude.messages.create(model=MODEL, max_tokens=10, messages=[{"role": "user", "content": "x"}])
        billing.holds = [lambda b: error(503, "entitlement_unavailable")]
        await claude.messages.create(model=MODEL, max_tokens=10, messages=[{"role": "user", "content": "x"}])
    await client.close()
    assert [h["transaction_id"] for h in billing.to("/holds")] == ["late_a", "late_a.2"]
    assert len(billing.to("/settle")) == 1
    assert [
        (b["transaction_id"], b["feature"], b["quantity"], b["record_only"], b["properties"].get("call"))
        for b in billing.to("/v1/entitlements/consume")
    ] == [
        ("late_a.2:1", "llm_input_tokens", "12", True, True),
        ("late_a.2:4", "llm_output_tokens", "5", True, None),
    ]
    assert [b["transaction_id"] for b in billing.to("/holds/release")] == ["late_a.2"]
    assert billing.settle_errors == []
