"""
A local mock Pontive issuer, served over httpx.MockTransport: discovery, JWKS,
token, userinfo, end-session, pushed authorization requests, revocation, and
the frontend API a sign-in widget calls.
"""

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

#: The flow cookie the mock frontend API sets on a start, with an Expires date (a comma) to keep whole.
FLOW_COOKIE = (
    "__Host-pontive_authflow_session_signin=f1; Path=/; Secure; HttpOnly; Expires=Wed, 21 Oct 2026 07:28:00 GMT"
)


def form_of(request: httpx.Request) -> dict[str, str]:
    return {k: v[0] for k, v in parse_qs(request.content.decode()).items()}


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
        # Pushed authorization requests and revocation (pontive-spec 52).
        self.par = True
        self.par_calls: list[httpx.Request] = []
        #: The PAR endpoint's refusal, in place of a request_uri: (status, OAuth error body).
        self.par_refusal: tuple[int, dict[str, Any]] | None = None
        self.revoke_calls: list[httpx.Request] = []
        self.fail_revoke = False
        # The frontend API.
        self.start_calls: list[httpx.Request] = []
        #: How many starts in a row to refuse as identity-svc refuses a spent request_uri.
        self.refuse_request_uris = 0
        #: A start's refusal for any other reason: (status, code, message).
        self.start_refusal: tuple[int, str, str] | None = None
        #: Every other frontend API call.
        self.frontend_calls: list[httpx.Request] = []
        self.fail_frontend = False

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
            if self.par:
                doc["pushed_authorization_request_endpoint"] = f"{base}/oauth2/par"
                doc["revocation_endpoint"] = f"{base}/oauth2/revoke"
            return httpx.Response(200, json=doc)
        if url.startswith(base) and path == "/oauth2/par":
            self.par_calls.append(request)
            if self.par_refusal is not None:
                status, error = self.par_refusal
                return httpx.Response(status, json=error)
            uri = f"urn:ietf:params:oauth:request_uri:r{len(self.par_calls)}"
            return httpx.Response(201, json={"request_uri": uri, "expires_in": 90})
        if url.startswith(base) and path == "/oauth2/revoke":
            if self.fail_revoke:
                raise httpx.ConnectError("down", request=request)
            self.revoke_calls.append(request)
            return httpx.Response(200)
        if url.startswith(base) and path.startswith("/v1/frontend"):
            return self.frontend(request)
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

    def frontend(self, request: httpx.Request) -> httpx.Response:
        if self.fail_frontend:
            raise httpx.ConnectError("down", request=request)
        path = request.url.path
        if path.startswith("/v1/frontend/authflows/") and path.endswith("/start"):
            self.start_calls.append(request)
            if self.refuse_request_uris > 0:
                self.refuse_request_uris -= 1
                error = {"code": "invalid_request", "message": "invalid_request_uri: the request_uri was spent"}
                return httpx.Response(400, json={"error": error})
            if self.start_refusal is not None:
                status, code, message = self.start_refusal
                return httpx.Response(status, json={"error": {"code": code, "message": message}})
            return httpx.Response(
                201,
                headers=[("content-type", "application/json"), ("set-cookie", FLOW_COOKIE)],
                content=json.dumps({"state": "signin-view"}).encode(),
            )
        self.frontend_calls.append(request)
        if path == "/v1/frontend/redirect":
            return httpx.Response(302, headers={"location": f"{self.issuer}/oauth2/jwks.json"})
        return httpx.Response(
            201,
            headers=[
                ("content-type", "application/json"),
                (
                    "set-cookie",
                    "__Host-pontive_flow=f2; Path=/; Secure; HttpOnly; Expires=Wed, 21 Oct 2026 07:28:00 GMT",
                ),
                ("set-cookie", "__Host-pontive_flow_hint=1; Path=/; Secure"),
            ],
            content=b'{"ok":true}',
        )

    def client(self) -> httpx.Client:
        return httpx.Client(transport=httpx.MockTransport(self.handler))

    def async_client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=httpx.MockTransport(self.handler))

    def clients(self) -> dict[str, Any]:
        return {"http_client": self.client(), "async_http_client": self.async_client()}
