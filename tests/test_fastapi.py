from __future__ import annotations

import time
from typing import Any

import httpx
import pytest
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

from pontive import ACCESS_COOKIE, SESSION_HINT_COOKIE, Principal, ResourceServer, ServerAuth, Session
from pontive.fastapi import PontiveMiddleware, add_resource_server, get_session, require_bearer, require_session
from tests.conftest import Clock
from tests.flows import location_of, login_params
from tests.issuer import CLIENT_ID, CLIENT_SECRET, ISSUER, RESOURCE, SESSION_SECRET, MockIssuer
from tests.test_server_auth import Tokens

APP = "https://app.acme.test"


def rs_app(issuer: MockIssuer) -> TestClient:
    rs = ResourceServer(
        issuer=ISSUER, resource=RESOURCE, scopes=["files:read"], secret_key="pontive_sk_us_test", **issuer.clients()
    )
    app = FastAPI()
    add_resource_server(app, rs)

    @app.get("/files")
    async def files(principal: Principal = Depends(require_bearer(rs, scopes=["files:read"]))) -> dict[str, Any]:
        return {"sub": principal.sub}

    @app.get("/admin")
    async def admin(principal: Principal = Depends(require_bearer(rs, roles=["admin"]))) -> dict[str, Any]:
        return {"sub": principal.sub}

    @app.post("/invoices/pay")
    async def pay(principal: Principal = Depends(require_bearer(rs, permissions=["invoice:pay"]))) -> dict[str, Any]:
        return {"sub": principal.sub}

    return TestClient(app, base_url=RESOURCE)


class TestResourceServer:
    def test_principal(self, issuer: MockIssuer) -> None:
        client = rs_app(issuer)
        res = client.get("/files", headers={"authorization": f"Bearer {issuer.access_token()}"})
        assert res.status_code == 200 and res.json() == {"sub": "user_1"}

    def test_challenges(self, issuer: MockIssuer) -> None:
        client = rs_app(issuer)
        res = client.get("/files")
        assert res.status_code == 401
        assert res.json() == {"error": "unauthorized", "error_description": "a bearer token is required"}
        assert res.headers["www-authenticate"].startswith('Bearer resource_metadata="https://api.acme.test/')
        res = client.get("/files", headers={"authorization": f"Bearer {issuer.access_token(scope='other')}"})
        assert res.status_code == 403 and res.json()["error"] == "insufficient_scope"
        res = client.get("/admin", headers={"authorization": f"Bearer {issuer.access_token()}"})
        assert res.status_code == 403 and res.json()["error"] == "insufficient_permission"

    def test_approval_required(self, issuer: MockIssuer) -> None:
        answers = [
            {
                "decision": False,
                "context": {
                    "reason": "approval_required",
                    "approval_request": {
                        "id": "apr_1",
                        "status": "pending",
                        "url": "https://a.test/approve",
                        "retry_after": 5,
                    },
                },
            },
            {"decision": True},
        ]
        issuer.extra["https://authz.us.pontive.com"] = lambda r: httpx.Response(200, json=answers.pop(0))
        client = rs_app(issuer)
        token = issuer.access_token(instance="inst_1", approval_permissions=["invoice:pay"])
        res = client.post("/invoices/pay", headers={"authorization": f"Bearer {token}"})
        assert res.status_code == 403 and res.headers["retry-after"] == "5"
        assert res.json() == {
            "error": {
                "code": "approval_required",
                "approval_request_id": "apr_1",
                "approval_url": "https://a.test/approve",
                "retry_after": 5,
            }
        }
        res = client.post("/invoices/pay", headers={"authorization": f"Bearer {token}"})
        assert res.status_code == 200

    @pytest.mark.parametrize("status", [401, 403, 503, 0])
    def test_approval_unavailable_is_a_403_never_a_500(self, issuer: MockIssuer, status: int) -> None:
        def authz(request: httpx.Request) -> httpx.Response:
            if not status:
                raise httpx.ConnectError("refused", request=request)
            return httpx.Response(status, json={"error": {"code": "refused"}})

        issuer.extra["https://authz.us.pontive.com"] = authz
        client = rs_app(issuer)
        token = issuer.access_token(org_id="org_1", approval_permissions=["invoice:pay"])
        res = client.post("/invoices/pay", headers={"authorization": f"Bearer {token}"})
        assert res.status_code == 403
        assert res.json() == {"error": {"code": "approval_unavailable"}}

    def test_metadata_routes(self, issuer: MockIssuer) -> None:
        client = rs_app(issuer)
        res = client.get("/.well-known/oauth-protected-resource")
        assert res.status_code == 200 and res.json()["scopes_supported"] == ["files:read"]
        assert res.headers["access-control-allow-origin"] == "*"
        pre = client.options("/.well-known/oauth-protected-resource")
        assert pre.status_code == 204


def session_app(issuer: MockIssuer, **kwargs: Any) -> tuple[TestClient, ServerAuth]:
    options: dict[str, Any] = {
        "issuer": ISSUER,
        "client_id": CLIENT_ID,
        "client_secret": CLIENT_SECRET,
        "session_secret": SESSION_SECRET,
        "env": {},
    }
    options.update(kwargs)
    auth = ServerAuth(**options, **issuer.clients())
    app = FastAPI()
    app.add_middleware(PontiveMiddleware, auth=auth)

    @app.get("/me")
    async def me(session: Session | None = Depends(get_session)) -> dict[str, Any]:
        return {"user": session.user.id if session else None, "gen": session.claims.get("gen") if session else None}

    @app.get("/private")
    async def private(session: Session = Depends(require_session)) -> dict[str, Any]:
        return {"email": session.user.email}

    return TestClient(app, base_url=APP, follow_redirects=False), auth


def sign_in(client: TestClient, tokens: Tokens) -> None:
    login = client.get("/api/auth/login?returnTo=/me")
    assert login.status_code == 302
    params = login_params(location_of(login))
    tokens.nonce = params["nonce"]
    cb = client.get(f"/api/auth/callback?code=c&state={params['state']}")
    assert cb.status_code == 302 and location_of(cb) == f"{APP}/me"


class TestSessions:
    def test_sign_in_session_and_logout(self, issuer: MockIssuer) -> None:
        client, _ = session_app(issuer)
        assert client.get("/me").json() == {"user": None, "gen": None}
        assert client.get("/private").status_code == 401
        sign_in(client, Tokens(issuer))
        assert client.get("/me").json() == {"user": "user_1", "gen": 1}
        assert client.get("/private").json() == {"email": "ada@example.com"}
        out = client.get("/api/auth/logout")
        assert out.status_code == 302 and "/oauth2/logout" in location_of(out)
        assert client.get("/me").json()["user"] is None

    def test_refresh_reaches_the_handler_and_the_browser(self, issuer: MockIssuer, clock: Clock) -> None:
        client, _ = session_app(issuer)
        tokens = Tokens(issuer, expires_in=120)
        sign_in(client, tokens)
        clock.advance(70)
        res = client.get("/me")
        assert res.json()["gen"] == 2
        assert any(c.startswith("pontive_session=") for c in res.headers.get_list("set-cookie"))
        assert client.get("/me").json()["gen"] == 2
        assert tokens.refreshes() == 1

    def test_browser_mode_handshake_for_navigations_only(self, issuer: MockIssuer) -> None:
        client, _ = session_app(issuer, client_secret=None, session_secret=None)
        expired = issuer.access_token(aud=CLIENT_ID, exp=int(time.time()) - 600)
        client.cookies.set(ACCESS_COOKIE, expired)
        client.cookies.set(SESSION_HINT_COOKIE, "1")
        nav = client.get("/me", headers={"sec-fetch-mode": "navigate"})
        assert nav.status_code == 302 and location_of(nav).startswith("/__pontive/oauth2/session?")
        fetch = client.get("/me", headers={"sec-fetch-mode": "cors"})
        assert fetch.status_code == 200 and fetch.json()["user"] is None

    def test_get_session_without_the_middleware(self) -> None:
        app = FastAPI()

        @app.get("/")
        async def root(session: Session | None = Depends(get_session)) -> None:
            return None

        with pytest.raises(RuntimeError, match="PontiveMiddleware"):
            TestClient(app).get("/")
