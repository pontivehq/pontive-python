"""
Metered LLM calls through the provider's own SDK (pontive-spec 57 §7.3, §7.4).

An HTTP client for the ``anthropic`` and ``openai`` packages, shared by
every request, and a binding per request that says who pays::

    import anthropic, pontive

    client = pontive.Pontive()
    claude = anthropic.Anthropic(http_client=pontive.ai.http_client())

    with client.ai.from_token(principal).bind(preset="ai_credits_starter"):
        try:
            message = claude.messages.create(model=model, max_tokens=1024, messages=messages)
        except Exception as err:
            refused = pontive.MeteredCallRefusedError.from_error(err)
            if refused is None:
                raise
            return out_of_credits(refused.reason, refused.limit)

``AsyncAnthropic`` and ``AsyncOpenAI`` take :func:`async_http_client`,
bound with an ``AsyncPontive``'s ``client.ai``. The binding is a context
variable, so it follows the request into threads and tasks.

What is metered: ``POST`` to a path ending ``/messages`` (Anthropic),
``/chat/completions``, ``/responses`` or ``/embeddings`` (OpenAI), under any
base URL, so Azure OpenAI's compatible paths and gateways that speak those
APIs too. Every other request passes through as it is.

For each attempt of a metered call:

1. **Hold** a line for every feature the binding names: the input at an
   estimate, UTF-8 bytes ÷ 3 plus 1,600 tokens per image, file or audio
   part, marked ``estimated``; cached input and cache writes at 1, marked
   ``estimated``, since billing settles only a line the hold has; the output
   at ``max_tokens``, or 4,096 when the request sets none; with
   ``estimate_margin`` 0.5. It is the only call made, and waited for, before
   the provider's.
2. **Count, only near the limit.** When the hold is refused for an amount or
   allowed ``near_limit``, the input is counted by the provider's free count
   endpoint (Anthropic's ``/v1/messages/count_tokens``, OpenAI's
   ``/v1/responses/input_tokens``, sent the fields of the call it takes) and
   held again with the count. A count at or above a refused estimate is not
   held again; an endpoint that answers ``404`` or ``405`` is not asked again.
3. **Refused:** :class:`MeteredCallRefusedError`, before the provider is called.
4. **The answer** is handed back untouched as it arrives, a stream included,
   and read on the way for its usage. A streamed Chat Completions call asks
   for its usage chunk when it does not say (``stream_options.include_usage``).
5. **Settle** from the usage, one line per non-zero token type, or release
   the hold on a non-2xx answer or a network failure, both off the response
   path, retried until billing answers or the hold expires.

A retry of a failed attempt, told by its method, URL and body, is a new
attempt with a new hold under the call's transaction id once the failed
attempt's release has landed, and ``{id}-r{n}`` while it is on its way.
Billing not answering applies each feature's last ``on_unavailable``: when
all allow, the call goes ahead and its usage is recorded once billing
answers, by billing's record-only consume, one per settle line under
``{transaction_id}:{n}``; otherwise the hold whose answer was lost is
released by its transaction id.
"""

from __future__ import annotations

from ._meter.clients import async_http_client, async_transport, http_client, transport
from ._meter.engine import PRESETS, CountTokens, Features, MeteredRequest
from .errors import MeteredCallRefusedError, UnmeteredCallError
from .management._ai import AI, AsyncAI, AsyncMeter, Binding, Meter

__all__ = [
    "AI",
    "PRESETS",
    "AsyncAI",
    "AsyncMeter",
    "Binding",
    "CountTokens",
    "Features",
    "Meter",
    "MeteredCallRefusedError",
    "MeteredRequest",
    "UnmeteredCallError",
    "async_http_client",
    "async_transport",
    "http_client",
    "transport",
]
