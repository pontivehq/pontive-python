"""
Cookie reading and writing, on plain header strings, as ``@pontive/server`` does it.

A sealed session outgrows one cookie (browsers cap each at about 4 KB, and an
access token, a refresh token and a user fit in about 3 to 5), so it is split
across numbered chunks: ``name``, ``name.1``, ``name.2``, … and joined on read.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, replace
from typing import Literal

#: Characters per chunk, leaving room under the ~4096-byte cap for the name and attributes.
CHUNK_SIZE = 3500
#: Upper bound on chunks probed when reading or clearing.
MAX_CHUNKS = 16


@dataclass(frozen=True)
class CookieAttributes:
    #: Seconds; 0 deletes the cookie.
    max_age: int
    secure: bool
    #: ``Lax`` unless said otherwise. ``None`` is for a page inside an app
    #: builder's preview iframe; it is always ``Secure``.
    same_site: Literal["Lax", "None"] = "Lax"


def parse_cookies(header: str | None) -> dict[str, str]:
    """Parses a ``Cookie`` request header into name → value. The first of a repeated name wins."""
    out: dict[str, str] = {}
    if not header:
        return out
    for part in header.split(";"):
        name, eq, value = part.partition("=")
        if not eq:
            continue
        name = name.strip()
        if not name or name in out:
            continue
        out[name] = value.strip()
    return out


def format_cookie_header(cookies: dict[str, str]) -> str:
    """Serialises a ``Cookie`` request header from name → value."""
    return "; ".join(f"{name}={value}" for name, value in cookies.items())


def serialize_cookie(name: str, value: str, attrs: CookieAttributes) -> str:
    """
    A ``Set-Cookie`` value. Always HttpOnly, host-only and ``Path=/``, and
    ``SameSite=Lax`` unless ``attrs`` say ``None``: Lax lets the cookie ride the
    top-level redirect back from the sign-in page, and nothing here is ever for
    script. ``SameSite=None`` is always ``Secure``, as browsers require. Never
    ``Partitioned``: a preview signs in through a popup, a top-level window, and
    a partitioned cookie written there would be invisible to the framed app.
    """
    parts = [f"{name}={value}", "Path=/", "HttpOnly", f"SameSite={attrs.same_site}", f"Max-Age={attrs.max_age}"]
    if attrs.secure or attrs.same_site == "None":
        parts.append("Secure")
    return "; ".join(parts)


def chunk_name(name: str, index: int) -> str:
    return name if index == 0 else f"{name}.{index}"


def read_chunked(cookies: dict[str, str], name: str) -> str | None:
    """Joins a chunked value, or None when its first chunk is absent."""
    first = cookies.get(name)
    if first is None:
        return None
    value = first
    for i in range(1, MAX_CHUNKS):
        part = cookies.get(chunk_name(name, i))
        if part is None:
            break
        value += part
    return value


def write_chunked(cookies: dict[str, str], name: str, value: str, attrs: CookieAttributes) -> list[str]:
    """
    The ``Set-Cookie`` values that store ``value`` in chunks, and delete any
    chunk the request carried beyond what it now needs. Also updates
    ``cookies`` in place, so a caller can forward the new state on the same
    request.
    """
    out: list[str] = []
    count = max(1, math.ceil(len(value) / CHUNK_SIZE))
    for i in range(count):
        chunk = value[i * CHUNK_SIZE : (i + 1) * CHUNK_SIZE]
        cookies[chunk_name(name, i)] = chunk
        out.append(serialize_cookie(chunk_name(name, i), chunk, attrs))
    for i in range(count, MAX_CHUNKS):
        stale = chunk_name(name, i)
        if stale not in cookies:
            break
        del cookies[stale]
        out.append(serialize_cookie(stale, "", replace(attrs, max_age=0)))
    return out


def clear_chunked(cookies: dict[str, str], name: str, attrs: CookieAttributes) -> list[str]:
    """The ``Set-Cookie`` values that delete every chunk the request carried."""
    out: list[str] = []
    for i in range(MAX_CHUNKS):
        chunk = chunk_name(name, i)
        if chunk not in cookies:
            if i > 0:
                break
            continue
        del cookies[chunk]
        out.append(serialize_cookie(chunk, "", replace(attrs, max_age=0)))
    return out
