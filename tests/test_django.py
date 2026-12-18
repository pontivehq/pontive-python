from __future__ import annotations

import os
from typing import Any

import django

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "tests.django_settings")
django.setup()

import pytest  # noqa: E402
from django.conf import settings  # noqa: E402
from django.test import AsyncClient, Client, override_settings  # noqa: E402

from tests.conftest import Clock  # noqa: E402
from tests.flows import location_of, login_params  # noqa: E402
from tests.issuer import RESOURCE, MockIssuer  # noqa: E402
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
