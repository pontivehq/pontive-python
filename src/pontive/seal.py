"""
Sealing: authenticated encryption (JWE compact, ``dir`` + ``A256GCM``) of what
the server stores in a cookie. The browser holds ciphertext it can neither read
nor alter, which is what lets a refresh token live in a cookie at all.

The format is ``@pontive/server``'s, byte for byte: the key is the SHA-256 of the
configured secret, and the payload carries ``iat`` and ``exp``. A Python app
and a Node app sharing a secret read each other's sealed values.
"""

from __future__ import annotations

import functools
import hashlib
import json
from typing import Any

from joserfc import jwe
from joserfc.errors import JoseError
from joserfc.jwk import OctKey

from ._util import is_number, now

_HEADER = {"alg": "dir", "enc": "A256GCM"}
_ALGORITHMS = ["dir", "A256GCM"]


@functools.lru_cache(maxsize=8)
def _key_for(secret: str) -> OctKey:
    """A 256-bit key derived from the configured secret, whatever its length."""
    key: OctKey = OctKey.import_key(hashlib.sha256(secret.encode("utf-8")).digest())
    return key


def seal(payload: dict[str, Any], secret: str, max_age_seconds: int) -> str:
    issued = int(now())
    claims = {**payload, "iat": issued, "exp": issued + max_age_seconds}
    plaintext = json.dumps(claims, separators=(",", ":")).encode("utf-8")
    return jwe.encrypt_compact(dict(_HEADER), plaintext, _key_for(secret), algorithms=_ALGORITHMS)


def unseal(value: str, secret: str) -> dict[str, Any] | None:
    """The payload, or None when the value is not one this secret sealed, or has expired."""
    if value.count(".") != 4:
        return None
    try:
        obj = jwe.decrypt_compact(value, _key_for(secret), algorithms=_ALGORITHMS)
    except (JoseError, ValueError, TypeError):
        return None
    if obj.protected.get("alg") != "dir" or obj.protected.get("enc") != "A256GCM" or obj.plaintext is None:
        return None
    try:
        payload = json.loads(obj.plaintext)
    except ValueError:
        return None
    if not isinstance(payload, dict):
        return None
    exp = payload.get("exp")
    if exp is not None and (not is_number(exp) or exp <= now()):
        return None
    return payload
