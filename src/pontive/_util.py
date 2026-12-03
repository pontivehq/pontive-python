"""Small helpers shared across the package. Not public."""

from __future__ import annotations

import base64
import hashlib
import secrets
import time
from collections.abc import Mapping
from typing import Any


def now() -> float:
    """Seconds since the epoch. One place, so tests can move the clock."""
    return time.time()


def trim_slash(value: str) -> str:
    return value.rstrip("/")


def string_list(value: object) -> list[str]:
    """The strings in a JSON array, or nothing for anything else."""
    if not isinstance(value, list):
        return []
    return [v for v in value if isinstance(v, str)]


def str_claim(claims: Mapping[str, Any], key: str) -> str | None:
    value = claims.get(key)
    return value if isinstance(value, str) else None


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(value: str) -> bytes:
    padded = value + "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def random_value() -> str:
    """A random, URL-safe value for state, nonce and the PKCE verifier: 32 bytes."""
    return b64url(secrets.token_bytes(32))


def pkce_challenge(verifier: str) -> str:
    return b64url(hashlib.sha256(verifier.encode("ascii")).digest())


def sha256_hex(value: str) -> str:
    """Hex SHA-256, for keying state by a secret without holding the secret."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def safe_path(value: str | None, fallback: str) -> str:
    """Only a same-origin path may be returned to: no open redirect."""
    if value and value.startswith("/") and not value.startswith("//") and not value.startswith("/\\"):
        return value
    return fallback


def is_number(value: object) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)
