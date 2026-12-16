"""
The HTTP clients and transports ``pontive.ai`` hands to a provider's SDK.

The current ``anthropic`` package takes only an ``httpx2.Client``, and the
current ``openai`` package an ``httpx2.Client`` or an ``httpx.Client``
(pontive-spec 57 §8, R9), so a client is built on ``httpx2`` whenever it is
installed, which either SDK brings, and on ``httpx`` otherwise.
"""

from __future__ import annotations

import importlib
from types import ModuleType
from typing import TYPE_CHECKING, Any, overload

import httpx

from .transport import classes, wrap_client

if TYPE_CHECKING:
    import httpx2

#: The provider SDKs' own defaults: ten minutes, five seconds to connect, and their connection pool.
_TIMEOUT = {"timeout": 600.0, "connect": 5.0}
_LIMITS = {"max_connections": 1000, "max_keepalive_connections": 100}


def _module() -> ModuleType:
    try:
        return importlib.import_module("httpx2")
    except ImportError:
        return httpx


def _module_of(inner: object) -> ModuleType:
    for name in ("httpx2", "httpx"):
        module = _imported(name)
        if module is not None and isinstance(inner, (module.BaseTransport, module.AsyncBaseTransport)):
            return module
    raise TypeError(f"pontive: transport wraps an httpx or httpx2 transport, not {type(inner).__name__}")


def _imported(name: str) -> ModuleType | None:
    try:
        return importlib.import_module(name)
    except ImportError:
        return None


def _defaults(module: ModuleType, kwargs: dict[str, Any]) -> dict[str, Any]:
    kwargs.setdefault("timeout", module.Timeout(_TIMEOUT["timeout"], connect=_TIMEOUT["connect"]))
    kwargs.setdefault("limits", module.Limits(**_LIMITS))
    kwargs.setdefault("follow_redirects", True)
    return kwargs


def http_client(*, strict: bool = False, **kwargs: Any) -> httpx2.Client:
    """
    An HTTP client for ``Anthropic(http_client=…)`` or ``OpenAI(http_client=…)``
    that meters each LLM call made under a binding (``client.ai.from_token(…).bind(…)``)
    and passes every other request through. Share one across requests: the
    binding, not the client, says who pays.

    Built on ``httpx2`` when it is installed, else ``httpx``, with the
    provider SDKs' own defaults: a ten-minute timeout, their connection pool,
    redirects followed, and proxies from the environment. ``kwargs`` go to the
    client as they are (``timeout``, ``proxy``, ``verify``, …).

    :param strict: Refuse a metered call made outside any binding with
        :class:`~pontive.MeteredCallRefusedError` ``unbound``, instead of
        passing it through unmetered with a one-time warning.
    """
    module = _module()
    sync, _ = classes(module)
    if "transport" in kwargs:
        kwargs["transport"] = sync(kwargs["transport"], strict=strict)
        return module.Client(**_defaults(module, kwargs))  # type: ignore[no-any-return]
    return wrap_client(module.Client(**_defaults(module, kwargs)), sync, strict)  # type: ignore[no-any-return]


def async_http_client(*, strict: bool = False, **kwargs: Any) -> httpx2.AsyncClient:
    """:func:`http_client` for ``AsyncAnthropic`` and ``AsyncOpenAI``, bound by an ``AsyncPontive``."""
    module = _module()
    _, asynchronous = classes(module)
    if "transport" in kwargs:
        kwargs["transport"] = asynchronous(kwargs["transport"], strict=strict)
        return module.AsyncClient(**_defaults(module, kwargs))  # type: ignore[no-any-return]
    return wrap_client(module.AsyncClient(**_defaults(module, kwargs)), asynchronous, strict)  # type: ignore[no-any-return]


@overload
def transport(inner: httpx.BaseTransport, *, strict: bool = ...) -> httpx.BaseTransport: ...
@overload
def transport(inner: httpx2.BaseTransport | None = ..., *, strict: bool = ...) -> httpx2.BaseTransport: ...
def transport(inner: Any = None, *, strict: bool = False) -> Any:
    """
    The metered transport alone, wrapping ``inner`` (default: a new
    ``HTTPTransport``), for a client you build yourself::

        anthropic.Anthropic(http_client=anthropic.DefaultHttpxClient(transport=pontive.ai.transport()))

    An ``httpx`` transport is wrapped by an ``httpx`` one, an ``httpx2`` by an ``httpx2`` one.
    """
    module = _module() if inner is None else _module_of(inner)
    return classes(module)[0](inner, strict=strict)


@overload
def async_transport(inner: httpx.AsyncBaseTransport, *, strict: bool = ...) -> httpx.AsyncBaseTransport: ...
@overload
def async_transport(
    inner: httpx2.AsyncBaseTransport | None = ..., *, strict: bool = ...
) -> httpx2.AsyncBaseTransport: ...
def async_transport(inner: Any = None, *, strict: bool = False) -> Any:
    """:func:`transport` for an async client."""
    module = _module() if inner is None else _module_of(inner)
    return classes(module)[1](inner, strict=strict)
