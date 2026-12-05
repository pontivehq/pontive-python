from __future__ import annotations

import pytest

from pontive import ResourceServer
from pontive.mcp import PontiveAccessToken, TokenVerifier, auth_settings, current_principal
from tests.issuer import ISSUER, MockIssuer

MCP = "https://mcp.acme.test/mcp"


def make_rs(issuer: MockIssuer) -> ResourceServer:
    return ResourceServer(issuer=ISSUER, resource=MCP, **issuer.clients())


async def test_verifier_carries_the_principal(issuer: MockIssuer) -> None:
    rs = make_rs(issuer)
    token = issuer.access_token(aud=MCP, act={"sub": "agt_1"})
    access = await TokenVerifier(rs).verify_token(token)
    assert isinstance(access, PontiveAccessToken)
    assert access.client_id == "app_123" and access.scopes == ["openid", "files:read"]
    assert access.principal.is_delegated and access.principal.sub == "user_1"
    assert access.expires_at == access.principal.claims["exp"] + 60
    assert "principal" not in access.model_dump()


async def test_verifier_refuses_with_none(issuer: MockIssuer) -> None:
    verifier = TokenVerifier(make_rs(issuer))
    assert await verifier.verify_token(issuer.access_token()) is None  # another audience
    assert await verifier.verify_token("junk") is None


def test_auth_settings(issuer: MockIssuer) -> None:
    settings = auth_settings(make_rs(issuer), scopes=["files:read"])
    assert str(settings.issuer_url).rstrip("/") == ISSUER
    assert str(settings.resource_server_url) == MCP
    assert settings.required_scopes == ["files:read"]


def test_current_principal_outside_a_request() -> None:
    assert current_principal() is None


async def test_inside_an_mcp_server(issuer: MockIssuer) -> None:
    mcpserver = pytest.importorskip("mcp.server.mcpserver")
    from starlette.testclient import TestClient

    rs = make_rs(issuer)
    server = mcpserver.MCPServer("t", token_verifier=TokenVerifier(rs), auth=auth_settings(rs, scopes=["files:read"]))
    app = server.streamable_http_app()
    with TestClient(app, base_url="https://mcp.acme.test") as client:
        res = client.post("/mcp", json={})
        assert res.status_code == 401
        assert "resource_metadata" in res.headers["www-authenticate"]
        meta = client.get("/.well-known/oauth-protected-resource/mcp")
        assert meta.status_code == 200 and meta.json()["resource"] == MCP
        weak = issuer.access_token(aud=MCP, scope="other")
        res = client.post("/mcp", json={}, headers={"authorization": f"Bearer {weak}"})
        assert res.status_code == 403
