from __future__ import annotations

import io
import json
import os
from typing import Any
from wsgiref.util import setup_testing_defaults

import django

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "tests.django_settings")
django.setup()

import pytest  # noqa: E402
from django.conf import settings  # noqa: E402
from django.core.handlers.wsgi import WSGIHandler  # noqa: E402
from django.test import AsyncClient, Client, override_settings  # noqa: E402

from tests.conftest import Clock  # noqa: E402
from tests.flows import location_of, login_params  # noqa: E402
from tests.issuer import CLIENT_ID, FLOW_COOKIE, RESOURCE, MockIssuer, form_of  # noqa: E402
from tests.test_server_auth import Tokens  # noqa: E402

HOST: dict[str, Any] = {"HTTP_HOST": "app.acme.test", "secure": True}
# AsyncClient sends its own Host header: the async tests run on "testserver".
AHOST: dict[str, Any] = {"secure": True}


@pytest.fixture
def issuer() -> MockIssuer:
    mock: MockIssuer = settings.MOCK_ISSUER
    mock.requests.clear()
    return mock


def sign_in(client: Client, tokens: Tokens) -> None:
    login = client.get("/api/auth/login", {"returnTo": "/me"}, **HOST)
    params = login_params(location_of(login))
    tokens.nonce = params["nonce"]
    cb = client.get("/api/auth/callback", {"code": "c", "state": params["state"]}, **HOST)
    assert location_of(cb) == "https://app.acme.test/me"


def test_sessions_sync(issuer: MockIssuer, clock: Clock) -> None:
    client = Client()
    res = client.get("/me", {"x": "1"}, HTTP_ACCEPT="text/html", **HOST)
    assert res.status_code == 302 and location_of(res) == "/api/auth/login?returnTo=%2Fme%3Fx%3D1"
    # Anything but a page load gets a 401, not a redirect.
    fetched = client.get("/me", HTTP_SEC_FETCH_MODE="cors", **HOST)
    assert fetched.status_code == 401 and fetched.json() == {
        "error": "unauthenticated",
        "message": "Sign in to continue.",
    }
    tokens = Tokens(issuer, expires_in=120)
    sign_in(client, tokens)
    assert client.get("/me", **HOST).json() == {"user": "user_1", "gen": 1}
    cookie = client.cookies["pontive_session"]
    assert cookie["httponly"] and cookie["secure"] and cookie["samesite"] == "Lax"
    clock.advance(70)
    assert client.get("/me", **HOST).json() == {"user": "user_1", "gen": 2}
    assert client.get("/me", **HOST).json()["gen"] == 2
    assert tokens.refreshes() == 1
    out = client.post("/api/auth/logout", **HOST)
    assert out.status_code == 302
    assert client.get("/me", **HOST).status_code == 401


LOGIN_REQUIRED = [
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "pontive.django.PontiveMiddleware",
    "django.contrib.auth.middleware.LoginRequiredMiddleware",
]


@pytest.mark.skipif(django.VERSION < (5, 1), reason="LoginRequiredMiddleware is Django 5.1's")
def test_djangos_login_required_middleware_sees_the_pontive_user(issuer: MockIssuer) -> None:
    with override_settings(MIDDLEWARE=LOGIN_REQUIRED, LOGIN_URL="/api/auth/login"):
        client = Client()
        res = client.get("/whoami", **HOST)
        # Django's own redirect: the SDK's login route reads its "next".
        assert res.status_code == 302 and location_of(res) == "/api/auth/login?next=/whoami"
        assert client.get("/public", **HOST).content == b"signed out"

        sign_in(client, Tokens(issuer))
        assert client.get("/whoami", **HOST).json() == {
            "id": "user_1",
            "email": "ada@example.com",
            "str": "ada@example.com",
        }
        assert client.get("/public", **HOST).content == b"signed in"

        client.post("/api/auth/logout", **HOST)
        assert client.get("/whoami", **HOST).status_code == 302


def test_the_pontive_user_has_no_django_permissions() -> None:
    from pontive import Session
    from pontive.django import PontiveUser
    from pontive.server_auth import SessionUser

    user = PontiveUser(Session(user=SessionUser(id="user_1"), access_token="t", expires_at=0, claims={}))
    assert user.is_authenticated and not user.is_staff and not user.is_superuser
    assert not user.has_perm("auth.view_user") and not user.has_module_perms("auth")
    assert str(user) == "user_1"


async def test_sessions_async(issuer: MockIssuer) -> None:
    client = AsyncClient()
    tokens = Tokens(issuer)
    login = await client.get("/api/auth/login", {"returnTo": "/ame"}, **AHOST)
    params = login_params(location_of(login))
    tokens.nonce = params["nonce"]
    await client.get("/api/auth/callback", {"code": "c", "state": params["state"]}, **AHOST)
    res = await client.get("/ame", **AHOST)
    assert res.status_code == 200 and res.json() == {"user": "user_1"}


def test_bearer(issuer: MockIssuer) -> None:
    client = Client()
    token = issuer.access_token()
    assert client.get("/files", HTTP_AUTHORIZATION=f"Bearer {token}", **HOST).json() == {"sub": "user_1"}
    res = client.get("/files", **HOST)
    assert res.status_code == 401 and "resource_metadata" in res["WWW-Authenticate"]
    res = client.post("/files", HTTP_AUTHORIZATION=f"Bearer {issuer.access_token(scope='x')}", **HOST)
    assert res.status_code == 403 and res.json()["error"] == "insufficient_scope"
    meta = client.get("/.well-known/oauth-protected-resource", **HOST)
    assert meta.status_code == 200 and meta.json()["resource"] == RESOURCE


async def test_bearer_async(issuer: MockIssuer) -> None:
    client = AsyncClient()
    headers = {"authorization": f"Bearer {issuer.access_token()}"}
    res = await client.post("/afiles", headers=headers, secure=True)
    assert res.status_code == 200 and res.json() == {"sub": "user_1", "method": "POST"}


START = "/api/auth/v1/frontend/authflows/signin/start"
EVENTS = "/api/auth/v1/frontend/authflows/signin/events"
UPSTREAM_COOKIES = [
    "__Host-pontive_flow=f2; Path=/; Secure; HttpOnly; Expires=Wed, 21 Oct 2026 07:28:00 GMT",
    "__Host-pontive_flow_hint=1; Path=/; Secure",
]


def test_embedded_sign_in_carries_the_start_body(issuer: MockIssuer) -> None:
    client = Client()
    tokens = Tokens(issuer)
    body = json.dumps({"app_id": CLIENT_ID, "authorization_request": {"return_to": "/me"}})
    res = client.post(START, body, content_type="application/json", HTTP_SEC_FETCH_SITE="same-origin", **HOST)
    assert res.status_code == 201 and res.json() == {"state": "signin-view"}
    assert res.cookies["__Host-pontive_authflow_session_signin"].OutputString() == FLOW_COOKIE
    assert json.loads(issuer.start_calls[-1].content) == {
        "app_id": CLIENT_ID,
        "request_uri": f"urn:ietf:params:oauth:request_uri:r{len(issuer.par_calls)}",
    }
    pushed = form_of(issuer.par_calls[-1])
    tokens.nonce = pushed["nonce"]
    cb = client.get("/api/auth/callback", {"code": "c", "state": pushed["state"]}, **HOST)
    assert location_of(cb) == "https://app.acme.test/me"
    assert client.get("/me", **HOST).json()["user"] == "user_1"


def test_forwards_the_frontend_api_with_each_cookie_as_it_was_set(issuer: MockIssuer) -> None:
    calls = len(issuer.frontend_calls)
    body = b'{"event":"submit"}'
    environ: dict[str, Any] = {
        "REQUEST_METHOD": "POST",
        "PATH_INFO": EVENTS,
        "QUERY_STRING": "locale=de",
        "HTTP_HOST": "app.acme.test",
        "HTTP_X_FORWARDED_FOR": "203.0.113.9",
        "wsgi.url_scheme": "https",
        "wsgi.input": io.BytesIO(body),
        "CONTENT_LENGTH": str(len(body)),
        "CONTENT_TYPE": "application/json",
    }
    setup_testing_defaults(environ)
    answered: dict[str, Any] = {}

    def start_response(status: str, headers: list[tuple[str, str]], exc_info: Any = None) -> None:
        answered.update(status=status, headers=headers)

    content = b"".join(WSGIHandler()(environ, start_response))
    assert answered["status"].startswith("201") and json.loads(content) == {"ok": True}
    # As the server sends them: neither made HttpOnly, nor stripped of its Expires.
    assert [v.strip() for k, v in answered["headers"] if k.lower() == "set-cookie"] == UPSTREAM_COOKIES
    sent = issuer.frontend_calls[calls]
    assert str(sent.url).endswith("/v1/frontend/authflows/signin/events?locale=de")
    assert sent.content == body and sent.headers["x-pontive-client-ip"] == "203.0.113.9"


async def test_forwards_the_frontend_api_async(issuer: MockIssuer) -> None:
    calls = len(issuer.frontend_calls)
    res = await AsyncClient().post(EVENTS, b'{"a":1}', content_type="application/json", **AHOST)
    assert res.status_code == 201
    assert [c.OutputString() for c in res.cookies.values()] == UPSTREAM_COOKIES
    assert issuer.frontend_calls[calls].content == b'{"a":1}'
