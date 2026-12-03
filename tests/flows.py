"""Shared steps for the framework adapter tests."""

from __future__ import annotations

from typing import Any, Protocol
from urllib.parse import parse_qs, urlsplit


class HasGet(Protocol):
    def get(self, url: str, **kwargs: Any) -> Any: ...


def login_params(location: str) -> dict[str, str]:
    return {k: v[0] for k, v in parse_qs(urlsplit(location).query).items()}


def location_of(response: Any) -> str:
    headers = getattr(response, "headers", {})
    return str(headers.get("location") or headers.get("Location") or "")
