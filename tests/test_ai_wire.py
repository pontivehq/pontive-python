"""
The metered transport's wire formats (pontive-spec 57 §7.4): reading a
request, its estimate and whether it can be counted, and the usage of an
answer, whole or streamed.
"""

from __future__ import annotations

import gzip
import json
import zlib
from typing import Any

import pytest

from pontive._meter import wire

ANTHROPIC = "https://api.anthropic.com/v1/messages"
CHAT = "https://api.openai.com/v1/chat/completions"
RESPONSES = "https://api.openai.com/v1/responses"
EMBEDDINGS = "https://api.openai.com/v1/embeddings"


def read(url: str, body: dict[str, Any], default: int = 4096) -> wire.Call:
    call = wire.read(url, json.dumps(body).encode(), default)
    assert isinstance(call, wire.Call)
    return call


# --- what is metered ------------------------------------------------------------------


@pytest.mark.parametrize(
    ("path", "kind"),
    [
        ("/v1/messages", "messages"),
        ("/v1/chat/completions", "chat"),
        ("/v1/responses", "responses"),
        ("/v1/embeddings", "embeddings"),
        ("/openai/deployments/gpt/chat/completions", "chat"),
        ("/gateway/anthropic/v1/messages/", "messages"),
    ],
)
def test_the_four_paths_are_metered_under_any_base_url(path: str, kind: str) -> None:
    found = wire.kind_of(path)
    assert found is not None
    assert found[0] == kind


@pytest.mark.parametrize(
    "path",
    ["/v1/messages/count_tokens", "/v1/responses/input_tokens", "/v1/messages/batches", "/v1/models", "/v1/files"],
)
def test_other_paths_pass_through(path: str) -> None:
    assert wire.kind_of(path) is None


def test_a_body_that_cannot_be_metered_says_why() -> None:
    # OpenAI Assistants' …/threads/{id}/messages is no LLM call.
    assert wire.read("https://api.openai.com/v1/threads/t_1/messages", b'{"role":"user","content":"x"}', 10) is None
    assert wire.read(ANTHROPIC, b"", 10) == "the request has no body"
    assert wire.read(ANTHROPIC, b"not json", 10) == "the request body is not JSON"
    assert wire.read(ANTHROPIC, b"[1,2]", 10) == "the request body is not a JSON object"
    assert wire.read(ANTHROPIC, b'{"messages":[]}', 10) == "the request names no model"


def test_a_messages_request_is_read() -> None:
    call = read(ANTHROPIC, {"model": "claude-opus-5-5", "max_tokens": 800, "messages": [], "stream": True})
    assert (call.kind, call.provider, call.model, call.stream, call.max_output) == (
        "messages",
        "anthropic",
        "claude-opus-5-5",
        True,
        800,
    )
    assert call.count_url == "https://api.anthropic.com/v1/messages/count_tokens"


def test_the_most_output_and_its_default() -> None:
    assert read(CHAT, {"model": "m", "messages": [], "max_completion_tokens": 50, "max_tokens": 9}).max_output == 50
    assert read(CHAT, {"model": "m", "messages": [], "max_tokens": 9, "n": 3}).max_output == 27
    assert read(RESPONSES, {"model": "m", "input": "x", "max_output_tokens": 70}).max_output == 70
    assert read(RESPONSES, {"model": "m", "input": "x"}, default=4096).max_output == 4096
    assert read(EMBEDDINGS, {"model": "m", "input": "x"}).max_output == 0


def test_azure_names_the_model_by_its_deployment() -> None:
    url = "https://acme.openai.azure.com/openai/deployments/prod-gpt/chat/completions?api-version=2026-01-01"
    call = read(url, {"messages": [{"role": "user", "content": "x"}]})
    assert call.model == "prod-gpt"


def test_a_streamed_chat_call_asks_for_its_usage() -> None:
    call = read(CHAT, {"model": "m", "messages": [], "stream": True})
    assert call.rewritten
    assert call.body["stream_options"] == {"include_usage": True}
    kept = read(CHAT, {"model": "m", "messages": [], "stream": True, "stream_options": {"include_obfuscation": False}})
    assert kept.body["stream_options"] == {"include_obfuscation": False, "include_usage": True}
    said = read(CHAT, {"model": "m", "messages": [], "stream": True, "stream_options": {"include_usage": False}})
    assert not said.rewritten
    assert not read(CHAT, {"model": "m", "messages": []}).rewritten


# --- the estimate ---------------------------------------------------------------------


def test_the_estimate_is_text_bytes_by_three_plus_an_allowance_per_part() -> None:
    body = {
        "model": "m",
        "max_tokens": 10,
        "system": "abc",
        "messages": [
            {
                "role": "user",
                "content": [
                    {"type": "text", "text": "héllo"},
                    {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "A" * 9999}},
                ],
            }
        ],
    }
    call = read(ANTHROPIC, body)
    assert call.text_bytes == 3 + len("héllo".encode())
    assert call.media_parts == 1
    assert call.estimate(3, 1600) == 3 + 1600
    assert call.estimated


def test_a_text_document_is_read_as_text() -> None:
    document = {
        "type": "document",
        "source": {"type": "text", "media_type": "text/plain", "data": "abcdef"},
        "title": "ttl",
        "context": "c",
    }
    call = read(ANTHROPIC, {"model": "m", "max_tokens": 1, "messages": [{"role": "user", "content": [document]}]})
    assert (call.text_bytes, call.media_parts) == (10, 0)


def test_tool_inputs_and_schemas_count_as_their_json() -> None:
    tools = [{"name": "lookup", "description": "d", "input_schema": {"type": "object"}}]
    call = read(ANTHROPIC, {"model": "m", "max_tokens": 1, "messages": [], "tools": tools})
    assert call.text_bytes == len(wire.encode_value(tools))


def test_openai_parts() -> None:
    body = {
        "model": "m",
        "messages": [
            {"role": "system", "content": "sys"},
            {
                "role": "user",
                "content": [{"type": "text", "text": "hi"}, {"type": "image_url", "image_url": {"url": "x"}}],
            },
        ],
    }
    call = read(CHAT, body)
    assert (call.text_bytes, call.media_parts) == (5, 1)
    responses = read(RESPONSES, {"model": "m", "instructions": "be", "input": [{"role": "user", "content": "hey"}]})
    assert responses.text_bytes == 5


def test_embedding_inputs() -> None:
    assert read(EMBEDDINGS, {"model": "m", "input": ["ab", "cd"]}).text_bytes == 4
    # Token ids are counted, not estimated.
    ids = read(EMBEDDINGS, {"model": "m", "input": [[1, 2, 3]]})
    assert (ids.text_bytes, ids.exact_tokens, ids.estimated) == (0, 3, False)
    assert ids.estimate(3, 1600) == 3


def test_the_estimate_is_at_least_one() -> None:
    assert read(ANTHROPIC, {"model": "m", "max_tokens": 1, "messages": []}).estimate(3, 0) == 1


# --- what can be counted --------------------------------------------------------------


def test_chat_and_embeddings_are_never_counted() -> None:
    assert read(CHAT, {"model": "m", "messages": []}).count_url is None
    assert read(EMBEDDINGS, {"model": "m", "input": "x"}).count_url is None


def test_responses_are_counted_with_the_fields_the_endpoint_takes() -> None:
    body = {"model": "m", "input": "x", "stream": True, "store": False, "instructions": "i", "max_output_tokens": 9}
    call = read(RESPONSES, body)
    assert call.count_url == "https://api.openai.com/v1/responses/input_tokens"
    assert call.count_body == {"model": "m", "input": "x", "instructions": "i"}
    # A stored prompt's text is not in the body, and the count takes no prompt.
    assert read(RESPONSES, {"model": "m", "input": "x", "prompt": {"id": "pmpt_1"}}).count_url is None


def test_a_beta_messages_call_counts_with_its_query() -> None:
    call = read(ANTHROPIC + "?beta=true", {"model": "m", "max_tokens": 1, "messages": [], "metadata": {"user_id": "u"}})
    assert call.count_url == "https://api.anthropic.com/v1/messages/count_tokens?beta=true"
    assert call.count_body == {"model": "m", "messages": []}


@pytest.mark.parametrize(
    ("extra", "countable"),
    [
        ({"tools": [{"name": "t", "input_schema": {}}]}, True),
        ({"tools": [{"type": "custom", "name": "t", "input_schema": {}}]}, True),
        ({"tools": [{"type": "bash_20250124", "name": "bash"}]}, True),
        ({"tools": [{"type": "advisor_20260301", "name": "advisor"}]}, True),
        ({"tools": [{"type": "computer_20251124", "name": "computer"}]}, True),
        ({"tools": [{"type": "customer_thing", "name": "t"}]}, False),
        ({"tools": [{"type": "web_search_20260318", "name": "web_search"}]}, False),
        ({"tools": [{"type": "code_execution_20250825", "name": "code_execution"}]}, False),
        ({"mcp_servers": [{"type": "url", "url": "https://mcp", "name": "m"}]}, False),
    ],
)
def test_anthropic_tools_that_cannot_be_counted(extra: dict[str, Any], countable: bool) -> None:
    call = read(ANTHROPIC, {"model": "m", "max_tokens": 1, "messages": [], **extra})
    assert (call.count_url is not None) is countable


@pytest.mark.parametrize("source", [{"type": "url", "url": "https://x/y.png"}, {"type": "file", "file_id": "file_1"}])
def test_anthropic_remote_sources_cannot_be_counted(source: dict[str, Any]) -> None:
    content = [{"type": "image", "source": source}]
    call = read(ANTHROPIC, {"model": "m", "max_tokens": 1, "messages": [{"role": "user", "content": content}]})
    assert call.count_url is None


# --- the answer -----------------------------------------------------------------------


def test_anthropic_usage_excludes_the_cache_already() -> None:
    usage = wire.usage_of(
        "messages",
        {
            "id": "msg_1",
            "model": "claude-opus-5-5",
            "usage": {
                "input_tokens": 10,
                "output_tokens": 20,
                "cache_read_input_tokens": 300,
                "cache_creation_input_tokens": 40,
            },
        },
    )
    assert usage == wire.Usage(10, 300, 40, 20, "claude-opus-5-5", "msg_1")


def test_openai_input_is_the_total_less_cache_reads_and_writes() -> None:
    chat = wire.usage_of(
        "chat",
        {
            "model": "gpt-5.5",
            "usage": {
                "prompt_tokens": 100,
                "completion_tokens": 9,
                "prompt_tokens_details": {"cached_tokens": 60, "cache_write_tokens": 30},
            },
        },
    )
    assert chat is not None
    assert (chat.input, chat.cached_input, chat.cache_write, chat.output) == (10, 60, 30, 9)
    responses = wire.usage_of(
        "responses",
        {"usage": {"input_tokens": 50, "input_tokens_details": {"cached_tokens": 20}, "output_tokens": 7}},
    )
    assert responses is not None
    assert (responses.input, responses.cached_input, responses.output) == (30, 20, 7)
    embeddings = wire.usage_of("embeddings", {"usage": {"prompt_tokens": 5, "total_tokens": 5}})
    assert embeddings is not None
    assert (embeddings.input, embeddings.output) == (5, 0)


def sse(*events: tuple[str | None, Any]) -> bytes:
    out = []
    for name, data in events:
        text = data if isinstance(data, str) else json.dumps(data)
        out.append((f"event: {name}\n" if name else "") + f"data: {text}\n\n")
    return "".join(out).encode()


ANTHROPIC_STREAM = sse(
    (
        "message_start",
        {
            "type": "message_start",
            "message": {
                "id": "msg_1",
                "model": "claude-opus-5-5",
                "usage": {"input_tokens": 25, "output_tokens": 1, "cache_read_input_tokens": 200},
            },
        },
    ),
    ("ping", {"type": "ping"}),
    ("content_block_delta", {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "A"}}),
    ("content_block_delta", {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "B"}}),
    (
        "content_block_delta",
        {"type": "content_block_delta", "index": 1, "delta": {"type": "signature_delta", "signature": "sig"}},
    ),
    ("message_delta", {"type": "message_delta", "delta": {}, "usage": {"output_tokens": 15}}),
    ("message_stop", {"type": "message_stop"}),
)


def feed(kind: wire.Kind, body: bytes, size: int, *, encoding: str | None = None, end: bool = True) -> wire.Observation:
    reader = wire.Reader(kind, "text/event-stream; charset=utf-8", encoding)
    for i in range(0, len(body), size):
        reader.feed(body[i : i + size])
    return reader.end() if end else reader.seen


@pytest.mark.parametrize("size", [1, 7, 4096])
def test_an_anthropic_stream_reads_input_at_its_start_and_output_at_its_last_delta(size: int) -> None:
    seen = feed("messages", ANTHROPIC_STREAM, size)
    assert seen.finished
    assert seen.deltas == 2
    assert seen.usage == wire.Usage(25, 200, 0, 15, "claude-opus-5-5", "msg_1")


def test_a_stream_cut_short_keeps_what_it_read() -> None:
    cut = ANTHROPIC_STREAM[: ANTHROPIC_STREAM.index(b"event: message_delta")]
    seen = feed("messages", cut, 64, end=False)
    assert not seen.finished
    assert seen.deltas == 2
    assert seen.usage is not None
    assert (seen.usage.input, seen.usage.output) == (25, 1)


CHAT_STREAM = sse(
    (None, {"id": "c1", "model": "gpt-5.5", "choices": [{"index": 0, "delta": {"content": "Hi"}}], "usage": None}),
    (None, {"id": "c1", "model": "gpt-5.5", "choices": [{"index": 0, "delta": {"content": "!"}}], "usage": None}),
    (
        None,
        {
            "id": "c1",
            "model": "gpt-5.5-2026",
            "choices": [],
            "usage": {"prompt_tokens": 50, "completion_tokens": 7, "prompt_tokens_details": {"cached_tokens": 20}},
        },
    ),
    (None, "[DONE]"),
)


def test_a_chat_stream_reads_its_final_usage_chunk() -> None:
    seen = feed("chat", CHAT_STREAM, 5)
    assert seen.finished
    assert seen.deltas == 2
    assert seen.usage is not None
    assert (seen.usage.input, seen.usage.cached_input, seen.usage.output, seen.usage.model) == (
        30,
        20,
        7,
        "gpt-5.5-2026",
    )


def test_a_chat_stream_cut_before_its_usage_counts_its_deltas() -> None:
    seen = feed("chat", CHAT_STREAM[: CHAT_STREAM.index(b'"choices": []')], 9, end=False)
    assert seen.usage is None
    assert not seen.finished
    assert seen.deltas == 2
    # The model the stream named, for the settle's rates.
    assert (seen.model, seen.id) == ("gpt-5.5", "c1")


def test_chat_deltas_are_counted_per_choice_with_content() -> None:
    chunk = {
        "choices": [
            {"index": 0, "delta": {"content": "a"}},
            {"index": 1, "delta": {"tool_calls": [{"index": 0}]}},
            {"index": 2, "delta": {"role": "assistant"}},
        ]
    }
    assert feed("chat", sse((None, chunk)), 64).deltas == 2


def test_an_event_that_is_not_json_is_read_as_nothing() -> None:
    seen = feed("messages", sse((None, "{not json")) + ANTHROPIC_STREAM, 64)
    assert not seen.unreadable
    assert seen.finished


RESPONSES_STREAM = sse(
    ("response.created", {"type": "response.created", "response": {"id": "resp_1", "model": "gpt-5.5", "usage": None}}),
    ("response.output_text.delta", {"type": "response.output_text.delta", "delta": "Hi"}),
    (
        "response.completed",
        {
            "type": "response.completed",
            "response": {
                "id": "resp_1",
                "model": "gpt-5.5",
                "usage": {"input_tokens": 40, "input_tokens_details": {"cached_tokens": 10}, "output_tokens": 30},
            },
        },
    ),
)


def test_a_responses_stream_reads_response_completed() -> None:
    seen = feed("responses", RESPONSES_STREAM, 11)
    assert seen.finished
    assert seen.deltas == 1
    assert seen.usage == wire.Usage(30, 10, 0, 30, "gpt-5.5", "resp_1")
    cut = feed("responses", RESPONSES_STREAM[: RESPONSES_STREAM.index(b"event: response.completed")], 11, end=False)
    assert (cut.finished, cut.model, cut.deltas) == (False, "gpt-5.5", 1)


def test_a_compressed_answer_is_read_as_it_passes() -> None:
    assert feed("messages", gzip.compress(ANTHROPIC_STREAM), 13, encoding="gzip").usage is not None
    deflated = zlib.compress(ANTHROPIC_STREAM)
    assert feed("messages", deflated, 13, encoding="deflate").finished
    raw = zlib.compressobj(wbits=-zlib.MAX_WBITS)
    bare = raw.compress(ANTHROPIC_STREAM) + raw.flush()
    assert feed("messages", bare, 13, encoding="deflate").finished


def test_an_encoding_it_cannot_read_leaves_the_usage_unread() -> None:
    assert feed("messages", ANTHROPIC_STREAM, 13, encoding="br").unreadable


def test_a_json_answer_is_read_at_its_end() -> None:
    reader = wire.Reader("chat", "application/json", None)
    body = json.dumps({"id": "c", "model": "gpt", "usage": {"prompt_tokens": 3, "completion_tokens": 4}}).encode()
    reader.feed(body[:5])
    reader.feed(body[5:])
    seen = reader.end()
    assert seen.finished
    assert not seen.streamed
    assert seen.usage is not None
    assert (seen.usage.input, seen.usage.output) == (3, 4)
    assert (seen.model, seen.id) == ("gpt", "c")
    # A body that is not JSON reports nothing, and is not finished.
    other = wire.Reader("chat", "application/json", None)
    other.feed(b"<html>")
    assert (other.end().usage, other.seen.finished, other.seen.unreadable) == (None, False, False)
