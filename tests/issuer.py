"""A local mock Pontive issuer: discovery, JWKS, token, userinfo, end-session, served over httpx.MockTransport."""

from __future__ import annotations

import json
import time
import uuid
from collections.abc import Callable
from typing import Any
from urllib.parse import parse_qs

import httpx
from joserfc import jws
from joserfc.jwk import ECKey, OctKey, RSAKey

ISSUER = "https://acme.auth.us.pontive.test"
RESOURCE = "https://api.acme.test"
CLIENT_ID = "app_123"
CLIENT_SECRET = "s3cret:with/odd chars"
SESSION_SECRET = "x" * 40

TokenHandler = Callable[[dict[str, str], httpx.Request], httpx.Response]


class MockIssuer:
    def __init__(self, issuer: str = ISSUER) -> None:
        self.issuer = issuer
        self.key = RSAKey.generate_key(2048, parameters={"kid": "k1", "use": "sig", "alg": "RS256"}, private=True)
        self.ec_key = ECKey.generate_key("P-256", parameters={"kid": "e1", "use": "sig"}, private=True)
        self.published: list[Any] = [self.key, self.ec_key]
        self.requests: list[httpx.Request] = []
        self.token_handler: TokenHandler | None = None
        self.userinfo: dict[str, Any] | None = {"email": "ada@example.com", "name": "Ada Lovelace"}
        self.extra: dict[str, Callable[[httpx.Request], httpx.Response]] = {}
        self.end_session = True
        self.backchannel = True
        self.fail_jwks = False

    # --- tokens -----------------------------------------------------------------

    def sign(
        self,
        claims: dict[str, Any],
        *,
        key: Any = None,
        alg: str = "RS256",
        typ: str | None = "at+jwt",
        kid: str | None = "k1",
        header: dict[str, Any] | None = None,
    ) -> str:
        h: dict[str, Any] = {"alg": alg}
        if kid is not None:
            h["kid"] = kid
        if typ is not None:
            h["typ"] = typ
        h.update(header or {})
        payload = json.dumps(claims).encode()
        return jws.serialize_compact(h, payload, key or self.key, algorithms=[alg])

    def access_token(self, **overrides: Any) -> str:
        now = int(time.time())
        claims: dict[str, Any] = {
            "iss": self.issuer,
            "sub": "user_1",
            "aud": RESOURCE,
            "exp": now + 900,
            "iat": now,
            "client_id": CLIENT_ID,
            "scope": "openid files:read",
            "jti": uuid.uuid4().hex,
        }
        typ = overrides.pop("_typ", "at+jwt")
        for k, v in overrides.items():
            if v is None:
                claims.pop(k, None)
            else:
                claims[k] = v
        return self.sign(claims, typ=typ)

    def id_token(self, nonce: str, **overrides: Any) -> str:
        now = int(time.time())
        claims = {
            "iss": self.issuer,
            "sub": "user_1",
            "aud": CLIENT_ID,
            "exp": now + 300,
            "iat": now,
            "nonce": nonce,
            "email": "ada@example.com",
            "email_verified": True,
            "given_name": "Ada",
            "family_name": "Lovelace",
            "sid": "sid_1",
        }
        claims.update(overrides)
        return self.sign(claims, typ="JWT")

    def hs256_token(self) -> str:
        """An HS256 token keyed with the RSA public key's JSON, the classic confusion attack."""
        secret = OctKey.import_key(json.dumps(self.key.as_dict(private=False)).encode())
        now = int(time.time())
        claims = {"iss": self.issuer, "sub": "user_1", "aud": RESOURCE, "exp": now + 900}
        header = {"alg": "HS256", "typ": "at+jwt", "kid": "k1"}
        return jws.serialize_compact(header, json.dumps(claims).encode(), secret, algorithms=["HS256"])

    # --- transport -----------------------------------------------------------------

    def count(self, path: str) -> int:
        return sum(1 for r in self.requests if r.url.path == path)

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        url = str(request.url)
        base = self.issuer
        path = request.url.path
        if url.startswith(base) and path == "/.well-known/openid-configuration":
            doc = {
                "issuer": base,
                "authorization_endpoint": f"{base}/oauth2/authorize",
                "token_endpoint": f"{base}/oauth2/token",
                "jwks_uri": f"{base}/oauth2/jwks.json",
                "userinfo_endpoint": f"{base}/oauth2/userinfo",
            }
            if self.end_session:
                doc["end_session_endpoint"] = f"{base}/oauth2/logout"
            if self.backchannel:
                doc["backchannel_authentication_endpoint"] = f"{base}/oauth2/bc-authorize"
            return httpx.Response(200, json=doc)
        if url.startswith(base) and path == "/oauth2/jwks.json":
            if self.fail_jwks:
                return httpx.Response(503)
            return httpx.Response(200, json={"keys": [k.as_dict(private=False) for k in self.published]})
        if url.startswith(base) and path == "/oauth2/token":
            form = {k: v[0] for k, v in parse_qs(request.content.decode()).items()}
            if self.token_handler is None:
                return httpx.Response(400, json={"error": "invalid_grant"})
            return self.token_handler(form, request)
        if url.startswith(base) and path == "/oauth2/userinfo":
            if self.userinfo is None:
                return httpx.Response(500)
            return httpx.Response(200, json=self.userinfo)
        for prefix, fn in self.extra.items():
            if url.startswith(prefix):
                return fn(request)
        return httpx.Response(404)

    def client(self) -> httpx.Client:
        return httpx.Client(transport=httpx.MockTransport(self.handler))

    def async_client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=httpx.MockTransport(self.handler))

    def clients(self) -> dict[str, Any]:
        return {"http_client": self.client(), "async_http_client": self.async_client()}
