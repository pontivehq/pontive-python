"""
The four wire formats the metered transport reads (pontive-spec 57 §7.3,
§7.4): Anthropic Messages, OpenAI Chat Completions, Responses and
Embeddings, under any base URL.

- **The request:** the model, the most output it can take, whether it
  streams, the input's estimate, and whether the provider's count endpoint
  can count it.
- **The answer:** the usage of a JSON body, or of a server-sent event stream
  read as it passes, with the content deltas counted for a stream cut short.

Usage is normalised to four token types that do not overlap: uncached input,
cached input read, cache writes, and output (reasoning included, as the
providers bill it).
"""

from __future__ import annotations

import json
import math
import zlib
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Literal
from urllib.parse import urlsplit, urlunsplit

#: ``messages`` is Anthropic's wire format; the other three are OpenAI's.
Kind = Literal["messages", "chat", "responses", "embeddings"]

#: The metered paths, matched at the end of the request's path.
_SUFFIXES: tuple[tuple[str, Kind], ...] = (
    ("/chat/completions", "chat"),
    ("/responses", "responses"),
    ("/messages", "messages"),
    ("/embeddings", "embeddings"),
)

#: The count endpoint beside each countable path: Anthropic's is free, with a rate limit of its own.
_COUNT_SUFFIX: dict[Kind, str] = {"messages": "/count_tokens", "responses": "/input_tokens"}

#: The fields each count endpoint takes; any other field of the call is not sent to it.
_COUNT_FIELDS: dict[Kind, frozenset[str]] = {
    # platform.claude.com/docs/en/api/messages/count_tokens
    "messages": frozenset(
        {"model", "messages", "system", "tools", "tool_choice", "thinking", "cache_control", "output_config", "speed"}
    ),
    # developers.openai.com/api/reference/resources/responses/subresources/input_tokens/methods/count
    "responses": frozenset(
        {
            "model",
            "input",
            "instructions",
            "tools",
            "tool_choice",
            "reasoning",
            "text",
            "truncation",
            "previous_response_id",
            "conversation",
            "parallel_tool_calls",
            "personality",
        }
    ),
}

#: Tool types Anthropic's count endpoint takes: client tools and the advisor tool. Any other is a server tool.
_COUNTABLE_TOOL_PREFIXES = ("custom", "bash_", "text_editor_", "memory_", "advisor_")

#: Parts held at the per-part allowance: images, files, audio.
_MEDIA_PARTS = frozenset(
    {"image", "document", "image_url", "input_image", "input_file", "file", "input_audio", "audio", "container_upload"}
)
#: Keys whose values are not text the model reads.
_NOT_TEXT = frozenset(
    {
        "type",
        "role",
        "id",
        "tool_use_id",
        "call_id",
        "cache_control",
        "signature",
        "encrypted_content",
        "media_type",
        "detail",
        "status",
        "citations",
    }
)
#: Values counted as their JSON: tool inputs and schemas.
_AS_JSON = frozenset({"input", "arguments", "input_schema", "parameters", "schema"})
#: Parts the model does not read as text.
_OPAQUE_PARTS = frozenset({"redacted_thinking"})

#: The most of a JSON answer kept to read its usage.
MAX_BODY = 16 * 1024 * 1024


@dataclass
class Call:
    """One metered request, as read."""

    kind: Kind
    #: ``anthropic`` for the Messages wire format, ``openai`` for the others.
    provider: str
    #: The model the request names; for Azure OpenAI, the deployment when the body names none.
    model: str | None
    stream: bool
    #: The most output the call can take: ``max_tokens`` or its equivalent, times ``n``; None for embeddings.
    max_output: int | None
    #: UTF-8 bytes of the input's text parts.
    text_bytes: int
    #: Image, file and audio parts.
    media_parts: int
    #: The request's body, as sent: ``include_usage`` injected for a streamed Chat Completions call.
    body: dict[str, Any]
    #: Scheme, host and path before the metered suffix: a remembered count ``404`` is kept per base URL.
    base_url: str
    #: The count endpoint's URL, or None when this request cannot be counted there.
    count_url: str | None
    #: The body to send the count endpoint.
    count_body: dict[str, Any] | None = None
    #: True when the body was changed and must be sent re-encoded.
    rewritten: bool = False

    def estimate(self, divisor: float, part_allowance: int) -> int:
        """The input estimate: text bytes ÷ ``divisor``, rounded up, plus ``part_allowance`` per media part."""
        tokens = math.ceil(self.text_bytes / divisor) + self.media_parts * part_allowance
        return max(tokens, 1)


def kind_of(path: str) -> tuple[Kind, str] | None:
    """The wire format a path is metered as, and the path before its suffix; None for any other path."""
    trimmed = path.rstrip("/")
    for suffix, kind in _SUFFIXES:
        if trimmed.endswith(suffix):
            return kind, trimmed[: -len(suffix)]
    return None


def read(url: str, content: bytes, default_max_output: int) -> Call | None:
    """
    The metered call a request makes, or None when it is not one: another
    path, a body that is not a JSON object, or one that lacks what the wire
    format requires (an OpenAI Assistants ``…/threads/{id}/messages`` post has
    no ``messages``, for instance).
    """
    parts = urlsplit(url)
    found = kind_of(parts.path)
    if found is None:
        return None
    kind, prefix = found
    try:
        body = json.loads(content) if content else None
    except ValueError:
        return None
    if not isinstance(body, dict) or not _shaped(kind, body):
        return None
    model = body.get("model")
    model = model if isinstance(model, str) and model else _deployment(prefix)
    stream = body.get("stream") is True
    rewritten = False
    if kind == "chat" and stream:
        rewritten = _include_usage(body)
    text, media = _input_size(kind, body)
    base_url = urlunsplit((parts.scheme, parts.netloc, prefix, "", ""))
    count_url: str | None = None
    count_body: dict[str, Any] | None = None
    if kind in _COUNT_SUFFIX and _countable(kind, body):
        trimmed = parts.path.rstrip("/")
        count_url = urlunsplit((parts.scheme, parts.netloc, trimmed + _COUNT_SUFFIX[kind], parts.query, ""))
        count_body = {k: v for k, v in body.items() if k in _COUNT_FIELDS[kind]}
    return Call(
        kind=kind,
        provider="anthropic" if kind == "messages" else "openai",
        model=model,
        stream=stream,
        max_output=_max_output(kind, body, default_max_output),
        text_bytes=text,
        media_parts=media,
        body=body,
        base_url=base_url,
        count_url=count_url,
        count_body=count_body,
        rewritten=rewritten,
    )


def encode(body: Mapping[str, Any]) -> bytes:
    """A rewritten body, as compact JSON."""
    return json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode()


def _shaped(kind: Kind, body: Mapping[str, Any]) -> bool:
    if kind in ("messages", "chat"):
        return isinstance(body.get("messages"), list)
    if kind == "embeddings":
        return "input" in body
    return "input" in body or "model" in body or "previous_response_id" in body or "conversation" in body


def _deployment(prefix: str) -> str | None:
    """Azure OpenAI's ``…/openai/deployments/{name}``: the deployment names the model."""
    segments = prefix.rstrip("/").split("/")
    if len(segments) >= 2 and segments[-2] == "deployments" and segments[-1]:
        return segments[-1]
    return None


def _include_usage(body: dict[str, Any]) -> bool:
    """
    Step 1 of 57 §7.4: a streamed Chat Completions call asks for its usage
    chunk when it does not say. The extra final chunk, with empty
    ``choices``, is passed through as OpenAI documents it.
    """
    options = body.get("stream_options")
    if options is None:
        body["stream_options"] = {"include_usage": True}
        return True
    if isinstance(options, dict) and "include_usage" not in options:
        options["include_usage"] = True
        return True
    return False


def _int(value: object) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None


def _max_output(kind: Kind, body: Mapping[str, Any], default: int) -> int | None:
    if kind == "embeddings":
        return None
    if kind == "messages":
        most = _int(body.get("max_tokens"))
    elif kind == "chat":
        most = _int(body.get("max_completion_tokens"))
        if most is None:
            most = _int(body.get("max_tokens"))
    else:
        most = _int(body.get("max_output_tokens"))
    most = default if most is None else most
    if kind == "chat":
        n = _int(body.get("n"))
        most *= n if n else 1
    return most


# --- the estimate ---------------------------------------------------------------------


def _input_size(kind: Kind, body: Mapping[str, Any]) -> tuple[int, int]:
    """The input's text bytes and media parts, from the fields each wire format reads as input."""
    size = _Size()
    if kind == "embeddings":
        size.embedding_input(body.get("input"))
        return size.text, size.media
    if kind == "messages":
        size.walk(body.get("system"))
        size.walk(body.get("messages"))
        size.json(body.get("tools"))
        size.json(body.get("output_config"))
    elif kind == "chat":
        size.walk(body.get("messages"))
        size.json(body.get("tools"))
        size.json(body.get("functions"))
        size.json(body.get("response_format"))
    else:
        size.walk(body.get("instructions"))
        size.walk(body.get("input"))
        size.json(body.get("tools"))
        size.json(body.get("text"))
    return size.text, size.media


@dataclass
class _Size:
    text: int = 0
    media: int = 0

    def json(self, value: object) -> None:
        if value is not None:
            self.text += len(encode_value(value))

    def embedding_input(self, value: object) -> None:
        # A string, strings, token ids, or lists of token ids: an id is a token, counted as 3 bytes.
        if isinstance(value, str):
            self.text += len(value.encode())
        elif isinstance(value, int) and not isinstance(value, bool):
            self.text += 3
        elif isinstance(value, list):
            for item in value:
                self.embedding_input(item)

    def walk(self, value: object) -> None:
        if isinstance(value, str):
            self.text += len(value.encode())
        elif isinstance(value, list):
            for item in value:
                self.walk(item)
        elif isinstance(value, dict):
            self._part(value)

    def _part(self, part: Mapping[str, Any]) -> None:
        kind = part.get("type")
        if kind in _OPAQUE_PARTS:
            return
        if kind in _MEDIA_PARTS:
            source = part.get("source")
            if kind == "document" and isinstance(source, dict) and source.get("type") in ("text", "content"):
                self.walk(source.get("data") if source.get("type") == "text" else source.get("content"))
            else:
                self.media += 1
            return
        for key, value in part.items():
            if key in _NOT_TEXT:
                continue
            if key in _AS_JSON and isinstance(value, (dict, list)):
                self.json(value)
            else:
                self.walk(value)


def encode_value(value: object) -> bytes:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False, default=str).encode()


def _countable(kind: Kind, body: Mapping[str, Any]) -> bool:
    """
    Whether the provider's count endpoint can count this request. Anthropic's
    refuses server tools other than the advisor tool, the MCP connector, and
    ``image`` or ``document`` blocks with a ``url`` or ``file`` source
    (platform.claude.com/docs/en/build-with-claude/token-counting); such a
    request keeps its estimate, and is not stripped and counted in part.
    """
    if kind != "messages":
        return True
    if body.get("mcp_servers"):
        return False
    tools = body.get("tools")
    if isinstance(tools, list):
        for tool in tools:
            kind_of_tool = tool.get("type") if isinstance(tool, dict) else None
            if isinstance(kind_of_tool, str) and not kind_of_tool.startswith(_COUNTABLE_TOOL_PREFIXES):
                return False
    return not _remote_source(body.get("messages")) and not _remote_source(body.get("system"))


def _remote_source(value: object) -> bool:
    if isinstance(value, list):
        return any(_remote_source(item) for item in value)
    if not isinstance(value, dict):
        return False
    if value.get("type") == "container_upload":
        return True
    source = value.get("source")
    if isinstance(source, dict) and source.get("type") in ("url", "file"):
        return True
    return any(_remote_source(v) for k, v in value.items() if k in ("content", "messages"))


# --- the answer -----------------------------------------------------------------------


@dataclass
class Usage:
    """A call's usage in four token types that do not overlap."""

    input: int = 0
    cached_input: int = 0
    cache_write: int = 0
    output: int = 0
    #: The model the provider answered with: rates key on it (57 §7.1).
    model: str | None = None
    #: The provider's id for the answer: ``msg_…``, ``chatcmpl-…``, ``resp_…``.
    id: str | None = None


def _n(value: object) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else 0


def _anthropic_usage(usage: Mapping[str, Any], into: Usage) -> None:
    """Anthropic's ``input_tokens`` already excludes cache reads and writes."""
    if "input_tokens" in usage:
        into.input = _n(usage.get("input_tokens"))
    if "cache_read_input_tokens" in usage:
        into.cached_input = _n(usage.get("cache_read_input_tokens"))
    if "cache_creation_input_tokens" in usage:
        into.cache_write = _n(usage.get("cache_creation_input_tokens"))
    if "output_tokens" in usage:
        into.output = _n(usage.get("output_tokens"))


def _openai_usage(kind: Kind, usage: Mapping[str, Any], into: Usage) -> None:
    """
    OpenAI's input total includes the cache reads and writes: ordinary input
    is the total less both (developers.openai.com/api/docs/guides/prompt-caching).
    """
    if kind == "responses":
        total, details, output = (
            usage.get("input_tokens"),
            usage.get("input_tokens_details"),
            usage.get("output_tokens"),
        )
    else:
        total, details, output = usage.get("prompt_tokens"), usage.get("prompt_tokens_details"), None
        if kind == "chat":
            output = usage.get("completion_tokens")
    details = details if isinstance(details, dict) else {}
    cached = _n(details.get("cached_tokens"))
    written = _n(details.get("cache_write_tokens"))
    into.cached_input = cached
    into.cache_write = written
    into.input = max(_n(total) - cached - written, 0)
    into.output = _n(output)


def usage_of(kind: Kind, answer: object, into: Usage | None = None) -> Usage | None:
    """The usage of a whole answer: a JSON body, or the object a stream's final event carries."""
    if not isinstance(answer, dict):
        return None
    usage = answer.get("usage")
    if not isinstance(usage, dict):
        return None
    out = into if into is not None else Usage()
    if kind == "messages":
        _anthropic_usage(usage, out)
    else:
        _openai_usage(kind, usage, out)
    model, ident = answer.get("model"), answer.get("id")
    if isinstance(model, str) and model:
        out.model = model
    if isinstance(ident, str) and ident:
        out.id = ident
    return out


class Decoder:
    """A response body's ``Content-Encoding`` undone as it passes: identity, gzip or deflate."""

    def __init__(self, encoding: str | None) -> None:
        names = [e.strip().lower() for e in (encoding or "").split(",") if e.strip()]
        self.ok = all(e in ("identity", "gzip", "deflate", "x-gzip") for e in names)
        compressed = [e for e in names if e != "identity"]
        self._z = zlib.decompressobj(zlib.MAX_WBITS | 32) if compressed and self.ok else None
        self._raw = compressed == ["deflate"]
        self._started = False

    def feed(self, chunk: bytes) -> bytes:
        if not self.ok:
            return b""
        if self._z is None:
            return chunk
        try:
            out = self._z.decompress(chunk)
        except zlib.error:
            if self._raw and not self._started:
                # deflate without its zlib header
                self._z = zlib.decompressobj(-zlib.MAX_WBITS)
                self._started = True
                return self.feed(chunk)
            self.ok = False
            return b""
        self._started = True
        return out


@dataclass
class Observation:
    """
    What the answer said, read as it passed: its usage, the content deltas a
    stream carried, and whether the stream reached its end.
    """

    usage: Usage | None = None
    deltas: int = 0
    #: The model and answer id a stream's first event named, before any usage.
    model: str | None = None
    id: str | None = None
    #: A stream's final event was seen: ``message_stop``, ``[DONE]`` or ``response.completed``.
    finished: bool = False
    #: Something could not be read; what was read stands.
    unreadable: bool = False
    _body: bytearray = field(default_factory=bytearray)


class Reader:
    """
    Reads a metered answer as its bytes pass to the caller, never holding a
    stream back: a JSON body is kept, up to :data:`MAX_BODY`, and read at the
    end; a server-sent event stream is read event by event.
    """

    def __init__(self, kind: Kind, content_type: str | None, encoding: str | None) -> None:
        self.kind = kind
        self.sse = (content_type or "").split(";")[0].strip().lower() == "text/event-stream"
        self.seen = Observation()
        self._decoder = Decoder(encoding)
        if not self._decoder.ok:
            self.seen.unreadable = True
        self._line = bytearray()
        self._event = ""
        self._data: list[str] = []

    def feed(self, chunk: bytes) -> None:
        if self.seen.unreadable:
            return
        try:
            data = self._decoder.feed(chunk)
            if not self._decoder.ok:
                self.seen.unreadable = True
                return
            if self.sse:
                self._lines(data)
            elif len(self.seen._body) + len(data) <= MAX_BODY:
                self.seen._body += data
            else:
                self.seen.unreadable = True
        except Exception:
            self.seen.unreadable = True

    def end(self) -> Observation:
        """The body ended: a JSON body is read now, and a last event without its blank line dispatched."""
        if self.seen.unreadable:
            return self.seen
        try:
            if self.sse:
                if self._line:
                    self._handle(bytes(self._line))
                    self._line.clear()
                self._dispatch()
            else:
                self.seen.usage = usage_of(self.kind, json.loads(bytes(self.seen._body)))
                self.seen.finished = True
                self.seen._body = bytearray()
        except Exception:
            self.seen.unreadable = True
        return self.seen

    # --- server-sent events ---------------------------------------------------------

    def _lines(self, data: bytes) -> None:
        start = 0
        while True:
            end = data.find(b"\n", start)
            if end < 0:
                self._line += data[start:]
                return
            if self._line:
                self._line += data[start:end]
                line = bytes(self._line)
                self._line.clear()
            else:
                line = data[start:end]
            self._handle(line)
            start = end + 1

    def _handle(self, raw: bytes) -> None:
        line = raw[:-1] if raw.endswith(b"\r") else raw
        if not line:
            self._dispatch()
            return
        if line.startswith(b":"):
            return
        name, _, value = line.partition(b":")
        text = value[1:] if value.startswith(b" ") else value
        if name == b"event":
            self._event = text.decode("utf-8", "replace")
        elif name == b"data":
            self._data.append(text.decode("utf-8", "replace"))

    def _dispatch(self) -> None:
        if not self._data and not self._event:
            return
        event, data = self._event, "\n".join(self._data)
        self._event, self._data = "", []
        if self.kind == "messages":
            self._anthropic(event, data)
        elif self.kind == "chat":
            self._chat(data)
        else:
            self._responses(event, data)

    def _anthropic(self, event: str, data: str) -> None:
        kind = event or _type_of(data)
        if kind == "content_block_delta":
            self.seen.deltas += 1
        elif kind == "message_start":
            message = json.loads(data).get("message")
            if isinstance(message, dict):
                ident, model = message.get("id"), message.get("model")
                self.seen.id = ident if isinstance(ident, str) and ident else None
                self.seen.model = model if isinstance(model, str) and model else None
                self.seen.usage = usage_of("messages", message)
        elif kind == "message_delta":
            # Counts on message_delta are cumulative, input included once server tools ran.
            parsed = json.loads(data).get("usage")
            if isinstance(parsed, dict):
                if self.seen.usage is None:
                    self.seen.usage = Usage()
                _anthropic_usage(parsed, self.seen.usage)
        elif kind == "message_stop":
            self.seen.finished = True

    def _chat(self, data: str) -> None:
        if data.strip() == "[DONE]":
            self.seen.finished = True
            return
        if '"usage"' in data and '"usage":null' not in data and '"usage": null' not in data:
            chunk = json.loads(data)
            usage = usage_of("chat", chunk)
            if usage is not None:
                self.seen.usage = usage
                return
        if self.seen.usage is None and '"choices":[]' not in data:
            self.seen.deltas += 1

    def _responses(self, event: str, data: str) -> None:
        kind = event or _type_of(data)
        if kind.endswith(".delta"):
            self.seen.deltas += 1
        elif kind in ("response.completed", "response.incomplete", "response.failed"):
            response = json.loads(data).get("response")
            usage = usage_of("responses", response)
            if usage is not None:
                self.seen.usage = usage
            self.seen.finished = True


def _type_of(data: str) -> str:
    """An event's ``type`` when the stream named no event: read only when the data says one."""
    if '"type"' not in data:
        return ""
    try:
        parsed = json.loads(data)
    except ValueError:
        return ""
    kind = parsed.get("type") if isinstance(parsed, dict) else None
    return kind if isinstance(kind, str) else ""
