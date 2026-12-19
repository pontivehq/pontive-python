"""
JWT verification: the parts ``@pontive/server`` gets from jose's ``jwtVerify``.
Signatures are checked by joserfc; header and claim rules are here, so each
refusal says exactly why.
"""

from __future__ import annotations

import json
import threading
from collections.abc import Collection, Iterable, Mapping
from typing import Any

from joserfc import jws
from joserfc.errors import JoseError
from joserfc.jwk import ECKey, RSAKey

from ._util import b64url_decode, is_number, now

#: The algorithms Pontive signs with (pontive-spec 04a): asymmetric only.
DEFAULT_ALGORITHMS: tuple[str, ...] = ("RS256", "PS256", "ES256")

_ASYMMETRIC = {
    "RS256": ("RSA", None),
    "RS384": ("RSA", None),
    "RS512": ("RSA", None),
    "PS256": ("RSA", None),
    "PS384": ("RSA", None),
    "PS512": ("RSA", None),
    "ES256": ("EC", "P-256"),
    "ES384": ("EC", "P-384"),
    "ES512": ("EC", "P-521"),
}

Key = RSAKey | ECKey


#: :attr:`TokenInvalid.description` for a cause no stable words name.
_NOT_VALID = "the token is not valid"
NOT_A_JWT = "the token is not a JWT"
_ALGORITHM = "the token's signing algorithm is not accepted"
_TYPE = "the token's type is not accepted"
_ISSUER = "the token's issuer is not accepted"
_AUDIENCE = "the token is not for this audience"
_EXPIRED = "the token has expired"
_NOT_YET = "the token is not valid yet"
_SIGNATURE = "the token's signature does not verify"
NO_KEY = "no key of the issuer matches the token"
_CLAIM = "the token lacks a required claim"


class TokenInvalid(Exception):
    """
    The token is bad (as opposed to: the keys could not be fetched). Its text
    says what was found, for the log; :attr:`description` is what a caller is
    told, in stable words that never carry a value the token held.
    """

    def __init__(self, message: str, *, expired: bool = False, description: str = _NOT_VALID) -> None:
        super().__init__(message)
        self.expired = expired
        #: The cause in the stable words an ``error_description`` carries: pontive-go's.
        self.description = _EXPIRED if expired else description


def check_algorithms(algorithms: Iterable[str]) -> tuple[str, ...]:
    """The allow-list, refusing ``none``, HMAC and anything unknown: a public key is never an HMAC secret."""
    out = tuple(algorithms)
    if not out:
        raise ValueError("algorithms must name at least one algorithm")
    for alg in out:
        if alg not in _ASYMMETRIC:
            raise ValueError(f"algorithm {alg!r} is not allowed: use RS*, PS* or ES* (none and HMAC are refused)")
    return out


def _json_segment(segment: str, what: str) -> dict[str, Any]:
    try:
        value = json.loads(b64url_decode(segment))
    except (ValueError, UnicodeDecodeError) as err:
        raise TokenInvalid(f"the token's {what} is not base64url JSON", description=NOT_A_JWT) from err
    if not isinstance(value, dict):
        raise TokenInvalid(f"the token's {what} is not a JSON object", description=NOT_A_JWT)
    return value


def decode_unverified(token: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """The header and payload of a compact JWS, unverified. Anything else (a JWE, junk) is refused."""
    parts = token.split(".")
    if len(parts) != 3 or not all(parts[:2]):
        raise TokenInvalid(NOT_A_JWT, description=NOT_A_JWT)
    return _json_segment(parts[0], "header"), _json_segment(parts[1], "payload")


def claims_unverified(token: str) -> dict[str, Any]:
    """
    A token's claims, or none when it is not a JWT. Read, not verified: only
    ever called on a token that was verified, or that came straight from the
    token endpoint over TLS.
    """
    try:
        return decode_unverified(token)[1]
    except TokenInvalid:
        return {}


def verify_signature(token: str, key: Key, algorithms: Collection[str]) -> None:
    try:
        jws.deserialize_compact(token, key, algorithms=list(algorithms))
    except (JoseError, ValueError, TypeError) as err:
        raise TokenInvalid("signature verification failed", description=_SIGNATURE) from err


def check_header(header: Mapping[str, Any], algorithms: Collection[str], typ: str | None) -> str:
    alg = header.get("alg")
    if not isinstance(alg, str) or alg not in algorithms:
        raise TokenInvalid(f'the token\'s algorithm "{alg}" is not allowed', description=_ALGORITHM)
    if header.get("crit") is not None:
        raise TokenInvalid("the token names critical header parameters this verifier does not understand")
    if typ is not None:
        got = header.get("typ")
        normalized = got.lower().removeprefix("application/") if isinstance(got, str) else None
        if normalized != typ:
            raise TokenInvalid(f'the token\'s "typ" is not "{typ}"', description=_TYPE)
    return alg


def check_claims(
    payload: Mapping[str, Any],
    *,
    issuer: str | None,
    audience: str | Collection[str] | None,
    leeway: float,
    required: Iterable[str] = ("exp",),
) -> None:
    for claim in required:
        if claim not in payload:
            raise TokenInvalid(f'missing required "{claim}" claim', description=_CLAIM)
    if issuer is not None and payload.get("iss") != issuer:
        raise TokenInvalid('unexpected "iss" claim value', description=_ISSUER)
    if audience is not None:
        aud = payload.get("aud")
        auds = [aud] if isinstance(aud, str) else aud if isinstance(aud, list) else []
        wanted = [audience] if isinstance(audience, str) else list(audience)
        if not any(a in auds for a in wanted):
            raise TokenInvalid('unexpected "aud" claim value', description=_AUDIENCE)
    current = now()
    for claim in ("exp", "nbf", "iat"):
        if claim in payload and not is_number(payload[claim]):
            raise TokenInvalid(f'"{claim}" claim must be a number')
    if "exp" in payload and payload["exp"] <= current - leeway:
        raise TokenInvalid('"exp" claim timestamp check failed', expired=True)
    if "nbf" in payload and payload["nbf"] > current + leeway:
        raise TokenInvalid('"nbf" claim timestamp check failed', description=_NOT_YET)
    if "sub" in required and (not isinstance(payload.get("sub"), str) or not payload["sub"]):
        raise TokenInvalid('"sub" claim must be a non-empty string', description=_CLAIM)


#: Keys are kept this long, then refetched on the next verification.
JWKS_MAX_AGE_SECONDS = 600.0
#: An unknown kid refetches the set at most this often.
JWKS_COOLDOWN_SECONDS = 30.0


class KeySetCache:
    """
    One issuer's signing keys. Kept ten minutes; a ``kid`` the set does not
    hold refetches it at most once per 30 seconds, which is how a rotation at
    the issuer is picked up at once without a stream of junk kids hammering
    it. The same rules as jose's ``createRemoteJWKSet``.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._keys: list[tuple[dict[str, Any], Key]] = []
        self._fetched_at: float | None = None
        # Fetches are numbered as they begin; a fetch that began before the
        # stored set was fetched never replaces it.
        self._started = 0
        self._stored = 0

    @property
    def has_keys(self) -> bool:
        return self._fetched_at is not None

    def fresh(self) -> bool:
        return self._fetched_at is not None and now() - self._fetched_at < JWKS_MAX_AGE_SECONDS

    def may_refetch(self) -> bool:
        return self._fetched_at is None or now() - self._fetched_at >= JWKS_COOLDOWN_SECONDS

    def begin(self) -> int:
        """Numbers a fetch that is about to start; pass the number to :meth:`store`."""
        with self._lock:
            self._started += 1
            return self._started

    def store(self, document: Any, fetch: int) -> None:
        """
        Keeps the keys of ``document``, read by fetch number ``fetch``, unless
        a fetch that began later already stored its own: a refresh that read
        the set before a rotation never puts the old keys back.
        """
        jwks = document.get("keys") if isinstance(document, dict) else None
        if not isinstance(jwks, list):
            raise ValueError("the JWKS document has no keys array")
        keys: list[tuple[dict[str, Any], Key]] = []
        for jwk in jwks:
            if not isinstance(jwk, dict):
                continue
            try:
                if jwk.get("kty") == "RSA":
                    keys.append((jwk, RSAKey.import_key(jwk)))
                elif jwk.get("kty") == "EC":
                    keys.append((jwk, ECKey.import_key(jwk)))
            except (JoseError, ValueError, TypeError):
                continue  # A key this verifier cannot use is skipped, as jose does.
        with self._lock:
            if fetch > self._stored:
                self._keys = keys
                self._fetched_at = now()
                self._stored = fetch

    def candidates(self, header: Mapping[str, Any]) -> list[Key]:
        """The keys that could have signed a token with this header."""
        alg = header.get("alg")
        kid = header.get("kid")
        kty, crv = _ASYMMETRIC.get(alg, (None, None)) if isinstance(alg, str) else (None, None)
        out: list[Key] = []
        with self._lock:
            keys = list(self._keys)
        for jwk, key in keys:
            if kty is None or jwk.get("kty") != kty:
                continue
            if crv is not None and jwk.get("crv") != crv:
                continue
            if kid is not None and jwk.get("kid") != kid:
                continue
            if jwk.get("use") not in (None, "sig"):
                continue
            if jwk.get("alg") not in (None, alg):
                continue
            out.append(key)
        return out
