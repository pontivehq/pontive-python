"""
The framework-neutral request and response the SDK's core speaks. Every
framework adapter converts to and from these; use them directly from anything
else.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping, Sequence
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx

HeadersLike = Mapping[str, str] | Sequence[tuple[str, str]] | httpx.Headers


class AuthRequest:
    """
    A request as the server received it: its method, its absolute URL, its
    headers (case-insensitive) and, where the SDK needs it, its body.

    ``body`` is read only for a request :meth:`ServerAuth.forwards_body
    <pontive.ServerAuth.forwards_body>` names, one the SDK forwards to the auth
    server's frontend API; None for everything else.
    """

    __slots__ = ("body", "headers", "method", "url")

    def __init__(self, method: str, url: str, headers: HeadersLike | None = None, body: bytes | None = None) -> None:
        self.method = method.upper()
        self.url = url
        self.headers = httpx.Headers(headers if headers is not None else {})
        self.body = body

    @property
    def path(self) -> str:
        return urlsplit(self.url).path or "/"

    @property
    def query(self) -> dict[str, str]:
        """The query string's parameters, the first value of each."""
        return {k: v[0] for k, v in parse_qs(urlsplit(self.url).query, keep_blank_values=True).items()}

    def __repr__(self) -> str:
        return f"AuthRequest({self.method} {self.url})"


class AuthResponse:
    """A response for the framework adapter to send as it is."""

    __slots__ = ("body", "headers", "status")

    def __init__(self, status: int, headers: list[tuple[str, str]] | None = None, body: bytes = b"") -> None:
        self.status = status
        self.headers: list[tuple[str, str]] = headers or []
        self.body = body

    def header(self, name: str) -> str | None:
        """The first value of a header, or None."""
        lower = name.lower()
        return next((v for k, v in self.headers if k.lower() == lower), None)

    def header_values(self, name: str) -> list[str]:
        lower = name.lower()
        return [v for k, v in self.headers if k.lower() == lower]

    @property
    def set_cookies(self) -> list[str]:
        return self.header_values("set-cookie")

    def json(self) -> Any:
        return json.loads(self.body)

    @property
    def text(self) -> str:
        return self.body.decode("utf-8")

    @classmethod
    def redirect(cls, location: str, set_cookies: Iterable[str] = (), status: int = 302) -> AuthResponse:
        headers = [("location", location), ("cache-control", "no-store")]
        headers += [("set-cookie", c) for c in set_cookies]
        return cls(status, headers)

    @classmethod
    def json_response(cls, data: Any, status: int = 200, headers: Mapping[str, str] | None = None) -> AuthResponse:
        out = [("content-type", "application/json")]
        out += list((headers or {}).items())
        return cls(status, out, json.dumps(data).encode())

    def __repr__(self) -> str:
        return f"AuthResponse({self.status})"
