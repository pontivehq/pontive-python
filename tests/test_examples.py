"""The examples import and answer, configured from the environment as their docstrings say."""

from __future__ import annotations

import importlib
import sys

import pytest
from fastapi.testclient import TestClient


@pytest.fixture(autouse=True)
def env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PONTIVE_ISSUER", "https://acme.auth.us.pontive.test")
    monkeypatch.setenv("PONTIVE_CLIENT_ID", "app_1")
    monkeypatch.setenv("PONTIVE_CLIENT_SECRET", "secret")
    monkeypatch.setenv("PONTIVE_SESSION_SECRET", "k" * 40)
    for name in ("examples.fastapi_api", "examples.flask_signin"):
        sys.modules.pop(name, None)


def test_fastapi_api() -> None:
    module = importlib.import_module("examples.fastapi_api")
    client = TestClient(module.app)
    assert client.get("/files").status_code == 401
    assert client.get("/.well-known/oauth-protected-resource").json()["scopes_supported"] == [
        "files:read",
        "files:write",
    ]


def test_flask_signin() -> None:
    module = importlib.import_module("examples.flask_signin")
    client = module.app.test_client()
    assert client.get("/").status_code == 200
    page = client.get("/dashboard", headers={"accept": "text/html"})
    assert page.headers["Location"] == "/api/auth/login?returnTo=%2Fdashboard"
