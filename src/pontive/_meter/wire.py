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
import re
import zlib
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Literal
from urllib.parse import urlsplit, urlunsplit

#: ``messages`` is Anthropic's wire format; the other three are OpenAI's.
Kind = Literal["messages", "chat", "responses", "embeddings"]

_THREAD_MESSAGES = re.compile(r"/threads/[^/]+/messages$")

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
            "access_programs",
        }
    ),
}

#: Tool types Anthropic's count endpoint takes: client tools and the advisor tool. Any other is a server tool.
_COUNTABLE_TOOL_PREFIXES = ("bash_", "text_editor_", "computer_", "memory_", "advisor_")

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
        "prompt_cache_breakpoint",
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
    model: str
    stream: bool
    #: The most output the call can take: ``max_tokens`` or its equivalent, times ``n``; 0 for embeddings.
    max_output: int
    #: UTF-8 bytes of the input's text parts.
    text_bytes: int
    #: Image, file and audio parts.
    media_parts: int
    #: Input given as token ids, an embedding's: counted, not estimated.
    exact_tokens: int
    #: The request's body, as sent: ``include_usage`` injected for a streamed Chat Completions call.
    body: dict[str, Any]
    #: The count endpoint's URL, or None when this request cannot be counted there.
    count_url: str | None
    #: The body to send the count endpoint.
    count_body: dict[str, Any] | None = None
    #: True when the body was changed and must be sent re-encoded.
    rewritten: bool = False

    @property
    def estimated(self) -> bool:
        """Whether the input is an estimate: an embedding sent as token ids is exact."""
        return self.text_bytes > 0 or self.media_parts > 0

    def estimate(self, divisor: float, part_tokens: int) -> int:
        """The input: text bytes ÷ ``divisor``, rounded up, plus ``part_tokens`` per media part, at least 1."""
        tokens = self.exact_tokens + math.ceil(self.text_bytes / divisor) + self.media_parts * max(part_tokens, 0)
        return max(tokens, 1)


def kind_of(path: str) -> tuple[Kind, str] | None:
    """The wire format a path is metered as, and the path before its suffix; None for any other path."""
    trimmed = path.rstrip("/")
    if _THREAD_MESSAGES.search(trimmed):
        return None  # OpenAI Assistants' messages of a thread: no LLM call
    for suffix, kind in _SUFFIXES:
        if trimmed.endswith(suffix):
            return kind, trimmed[: -len(suffix)]
    return None


def read(url: str, content: bytes, default_max_output: int) -> Call | str | None:
    """
    The metered call a request makes; None for a path that is not metered;
    or why a request on a metered path cannot be metered: a body that is
    not a JSON object, or one that names no model.
    """
    parts = urlsplit(url)
    found = kind_of(parts.path)
    if found is None:
        return None
    kind, prefix = found
    if not content:
        return "the request has no body"
    try:
        body = json.loads(content)
    except ValueError:
        return "the request body is not JSON"
    if not isinstance(body, dict):
        return "the request body is not a JSON object"
    model = body.get("model")
    model = model if isinstance(model, str) and model else (None if kind == "messages" else _deployment(prefix))
    if not model:
        return "the request names no model"
    stream = body.get("stream") is True
    rewritten = False
    if kind == "chat" and stream:
        rewritten = _include_usage(body)
    size = _input_size(kind, body)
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
        text_bytes=size.text,
        media_parts=size.media,
        exact_tokens=size.exact,
        body=body,
        count_url=count_url,
        count_body=count_body,
        rewritten=rewritten,
    )


def encode(body: Mapping[str, Any]) -> bytes:
    """A rewritten body, as compact JSON."""
    return json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode()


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


def _max_output(kind: Kind, body: Mapping[str, Any], default: int) -> int:
    if kind == "embeddings":
        return 0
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


def _input_size(kind: Kind, body: Mapping[str, Any]) -> _Size:
    """The input's text bytes, media parts and token ids, from the fields each wire format reads as input."""
    size = _Size()
    if kind == "embeddings":
        size.embedding_input(body.get("input"))
        return size
    if kind == "messages":
        size.walk(body.get("system"))
        size.walk(body.get("messages"))
        size.json(body.get("tools"))
    elif kind == "chat":
        size.walk(body.get("messages"))
        tools = body.get("tools")
        size.json(tools if tools is not None else body.get("functions"))
        size.json(body.get("response_format"))
    else:
        size.walk(body.get("instructions"))
        size.walk(body.get("input"))
        size.json(body.get("tools"))
        text = body.get("text")
        size.json(text.get("format") if isinstance(text, dict) else None)
    return size


@dataclass
class _Size:
    text: int = 0
    media: int = 0
    exact: int = 0

    def json(self, value: object) -> None:
        if value is not None:
            self.text += len(encode_value(value))

    def embedding_input(self, value: object) -> None:
        # A string, strings, token ids, or lists of token ids: an id is one token, exactly.
        if isinstance(value, str):
            self.text += len(value.encode())
        elif isinstance(value, int) and not isinstance(value, bool):
            self.exact += 1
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
                # A plain-text or content document is text the model reads; any other is priced by its size.
                self.walk(source.get("data") if source.get("type") == "text" else source.get("content"))
                self.walk(part.get("title"))
                self.walk(part.get("context"))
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
    if kind == "responses":
        # A stored prompt's text is not in the body, and the count takes no prompt.
        return body.get("prompt") is None
    if kind != "messages":
        return True
    if body.get("mcp_servers") is not None:
        return False
    tools = body.get("tools")
    if isinstance(tools, list):
        for tool in tools:
            kind_of_tool = tool.get("type") if isinstance(tool, dict) else None
            if kind_of_tool is None or kind_of_tool == "custom":
                continue
            if not isinstance(kind_of_tool, str) or not kind_of_tool.startswith(_COUNTABLE_TOOL_PREFIXES):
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
    stream carried, and whether its final usage arrived.
    """

    #: The answer is a server-sent event stream.
    streamed: bool = False
    usage: Usage | None = None
    deltas: int = 0
    #: The model and answer id a stream's first event named, before any usage.
    model: str | None = None
    id: str | None = None
    #: The answer's final usage arrived: a JSON body's, Anthropic's ``message_delta`` with its
    #: output, Chat Completions' usage chunk, or ``response.completed``, ``.incomplete`` or ``.failed``.
    finished: bool = False
    #: The body could not be read: an encoding the reader cannot undo, or a JSON body too large.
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
        self.seen = Observation(streamed=self.sse)
        self._decoder = Decoder(encoding)
        if not self._decoder.ok:
            self.seen.unreadable = True
        self._line = bytearray()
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
                body, self.seen._body = bytes(self.seen._body), bytearray()
                try:
                    parsed = json.loads(body)
                except ValueError:
                    parsed = None  # not JSON: nothing reported
                if isinstance(parsed, dict):
                    self._named(parsed)
                self.seen.usage = usage_of(self.kind, parsed)
                self.seen.finished = self.seen.usage is not None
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
        if name == b"data":
            # Each event's data names its type, so the event field is not read.
            self._data.append((value[1:] if value.startswith(b" ") else value).decode("utf-8", "replace"))

    def _dispatch(self) -> None:
        if not self._data:
            return
        data = "\n".join(self._data)
        self._data = []
        if data.strip() == "[DONE]":
            return
        try:
            parsed = json.loads(data)
        except ValueError:
            return  # an event that is not JSON is passed through, and read as nothing
        if not isinstance(parsed, dict):
            return
        if self.kind == "messages":
            self._anthropic(parsed)
        elif self.kind == "chat":
            self._chat(parsed)
        else:
            self._responses(parsed)

    def _named(self, source: Mapping[str, Any]) -> None:
        ident, model = source.get("id"), source.get("model")
        if isinstance(ident, str) and ident:
            self.seen.id = ident
        if isinstance(model, str) and model:
            self.seen.model = model

    def _anthropic(self, event: Mapping[str, Any]) -> None:
        kind = event.get("type")
        if kind == "content_block_delta":
            delta = event.get("delta")
            if not (isinstance(delta, dict) and delta.get("type") == "signature_delta"):
                self.seen.deltas += 1
        elif kind == "message_start":
            message = event.get("message")
            if isinstance(message, dict):
                self._named(message)
                self.seen.usage = usage_of("messages", message)
        elif kind == "message_delta":
            # Cumulative: each count reported replaces the last, input included once server tools ran.
            usage = event.get("usage")
            if isinstance(usage, dict):
                if self.seen.usage is None:
                    self.seen.usage = Usage()
                _anthropic_usage(usage, self.seen.usage)
                if _int(usage.get("output_tokens")) is not None:
                    self.seen.finished = True

    def _chat(self, chunk: Mapping[str, Any]) -> None:
        self._named(chunk)
        usage = usage_of("chat", chunk)
        if usage is not None:
            self.seen.usage = usage
            self.seen.finished = True
        choices = chunk.get("choices")
        for choice in choices if isinstance(choices, list) else ():
            delta = choice.get("delta") if isinstance(choice, dict) else None
            if isinstance(delta, dict) and (
                delta.get("content")
                or delta.get("refusal")
                or isinstance(delta.get("tool_calls"), list)
                or delta.get("reasoning_content")
            ):
                self.seen.deltas += 1

    def _responses(self, event: Mapping[str, Any]) -> None:
        kind = event.get("type")
        kind = kind if isinstance(kind, str) else ""
        response = event.get("response")
        if isinstance(response, dict):
            self._named(response)
            if kind in ("response.completed", "response.incomplete", "response.failed"):
                usage = usage_of("responses", response)
                if usage is not None:
                    self.seen.usage = usage
                    self.seen.finished = True
        elif kind.endswith(".delta"):
            self.seen.deltas += 1
