from __future__ import annotations

import json
from typing import Any

import pytest
from flask import Flask

from pontive import ResourceServer, ServerAuth
from pontive.flask import (
    Pontive,
    current_principal,
    current_session,
    login_required,
    register_well_known,
    require_bearer,
)
from tests.conftest import Clock
from tests.flows import location_of, login_params
from tests.issuer import CLIENT_ID, CLIENT_SECRET, FLOW_COOKIE, ISSUER, RESOURCE, SESSION_SECRET, MockIssuer, form_of
from tests.test_server_auth import Tokens


def make_app(issuer: MockIssuer) -> Flask:
    app = Flask(__name__)
    auth = ServerAuth(
        issuer=ISSUER,
        client_id=CLIENT_ID,
        client_secret=CLIENT_SECRET,
        session_secret=SESSION_SECRET,
        env={},
        **issuer.clients(),
    )
    Pontive(app, auth)
    rs = ResourceServer(issuer=ISSUER, resource=RESOURCE, **issuer.clients())
    register_well_known(app, rs)

    @app.get("/me")
    @login_required
    def me() -> dict[str, Any]:
        session = current_session()
        assert session is not None
        return {"user": session.user.id, "gen": session.claims.get("gen")}

    @app.get("/ame")
    @login_required
    async def async_me() -> dict[str, Any]:
        return {"ok": True}

    @app.get("/files")
    @require_bearer(rs, scopes=["files:read"])
    def files() -> dict[str, Any]:
        return {"sub": current_principal().sub}

    @app.get("/async-files")
    @require_bearer(rs, scopes=["files:read"])
    async def async_files() -> dict[str, Any]:
        return {"sub": current_principal().sub}

    @app.post("/pay")
    @require_bearer(rs, permissions=["invoice:pay"])
    def pay() -> dict[str, Any]:
        return {"sub": current_principal().sub}

    return app


def test_sessions(issuer: MockIssuer, clock: Clock) -> None:
    client = make_app(issuer).test_client()
    base = {"base_url": "https://app.acme.test"}
    res = client.get("/me?x=1", headers={"accept": "text/html"}, **base)
    assert res.status_code == 302 and location_of(res) == "/api/auth/login?returnTo=%2Fme%3Fx%3D1"
    # Anything but a page load gets a 401, not a redirect.
    fetched = client.get("/me", headers={"sec-fetch-mode": "cors"}, **base)
    assert fetched.status_code == 401 and fetched.json == {
        "error": "unauthenticated",
        "message": "Sign in to continue.",
    }
    tokens = Tokens(issuer, expires_in=120)
    login = client.get("/api/auth/login?returnTo=/me", **base)
    params = login_params(location_of(login))
    tokens.nonce = params["nonce"]
    cb = client.get(f"/api/auth/callback?code=c&state={params['state']}", **base)
    assert location_of(cb) == "https://app.acme.test/me"
    assert client.get("/me", **base).json == {"user": "user_1", "gen": 1}
    clock.advance(70)
    refreshed = client.get("/me", **base)
    assert refreshed.json == {"user": "user_1", "gen": 2}
    assert any(c.startswith("pontive_session=") for c in refreshed.headers.getlist("Set-Cookie"))
    assert client.get("/me", **base).get_json(force=True)["gen"] == 2
    assert tokens.refreshes() == 1
    assert client.get("/api/auth/unknown", **base).status_code == 404


def test_bearer(issuer: MockIssuer) -> None:
    client = make_app(issuer).test_client()
    token = issuer.access_token()
    for path in ("/files", "/async-files"):
        assert client.get(path, headers={"Authorization": f"Bearer {token}"}).json == {"sub": "user_1"}
        res = client.get(path)
        assert res.status_code == 401 and res.get_json(force=True)["error"] == "unauthorized"
        assert "resource_metadata" in res.headers["WWW-Authenticate"]
        res = client.get(path, headers={"Authorization": f"Bearer {issuer.access_token(scope='x')}"})
        assert res.status_code == 403 and res.get_json(force=True)["error"] == "insufficient_scope"
    meta = client.get("/.well-known/oauth-protected-resource")
    assert meta.status_code == 200 and meta.get_json(force=True)["resource"] == RESOURCE
    assert client.options("/.well-known/oauth-protected-resource").status_code == 204


def test_bearer_gated_permission_without_a_key(issuer: MockIssuer, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("PONTIVE_SECRET_KEY", raising=False)
    client = make_app(issuer).test_client()
    token = issuer.access_token(approval_permissions=["invoice:pay"])
    res = client.post("/pay", headers={"Authorization": f"Bearer {token}"})
    assert res.status_code == 403
    assert res.get_json(force=True) == {"error": {"code": "approval_unavailable"}}


START = "/api/auth/v1/frontend/authflows/signin/start"
EVENTS = "/api/auth/v1/frontend/authflows/signin/events"
SAME_ORIGIN = {"sec-fetch-site": "same-origin"}


def test_embedded_sign_in_carries_the_start_body(issuer: MockIssuer) -> None:
    client = make_app(issuer).test_client()
    base = {"base_url": "https://app.acme.test"}
    tokens = Tokens(issuer)
    res = client.post(
        START, json={"app_id": CLIENT_ID, "authorization_request": {"return_to": "/me"}}, headers=SAME_ORIGIN, **base
    )
    assert res.status_code == 201 and res.get_json(force=True) == {"state": "signin-view"}
    assert res.headers["content-type"] == "application/json"
    assert res.headers.getlist("Set-Cookie")[0] == FLOW_COOKIE
    assert json.loads(issuer.start_calls[0].content) == {
        "app_id": CLIENT_ID,
        "request_uri": "urn:ietf:params:oauth:request_uri:r1",
    }
    pushed = form_of(issuer.par_calls[0])
    tokens.nonce = pushed["nonce"]
    cb = client.get(f"/api/auth/callback?code=c&state={pushed['state']}", **base)
    assert location_of(cb) == "https://app.acme.test/me"
    assert client.get("/me", **base).json == {"user": "user_1", "gen": 1}


def test_forwards_the_frontend_api_with_each_cookie_as_it_was_set(issuer: MockIssuer) -> None:
    client = make_app(issuer).test_client()
    res = client.post(
        f"{EVENTS}?locale=de",
        data=b'{"event":"submit"}',
        headers={"content-type": "application/json", "x-forwarded-for": "203.0.113.9"},
        base_url="https://app.acme.test",
    )
    assert res.status_code == 201 and res.get_json(force=True) == {"ok": True}
    assert res.headers.getlist("Set-Cookie") == [
        "__Host-pontive_flow=f2; Path=/; Secure; HttpOnly; Expires=Wed, 21 Oct 2026 07:28:00 GMT",
        "__Host-pontive_flow_hint=1; Path=/; Secure",
    ]
    sent = issuer.frontend_calls[0]
    assert str(sent.url).endswith("/v1/frontend/authflows/signin/events?locale=de")
    assert sent.content == b'{"event":"submit"}' and sent.headers["x-pontive-client-ip"] == "203.0.113.9"
    instance = client.get("/api/auth/v1/frontend/instance", base_url="https://app.acme.test")
    assert instance.status_code == 201 and issuer.frontend_calls[1].method == "GET"
