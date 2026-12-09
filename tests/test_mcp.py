from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from mcp.server.auth.middleware.auth_context import auth_context_var
from mcp.server.auth.middleware.bearer_auth import AuthenticatedUser

from pontive import Principal, ResourceServer
from pontive.mcp import PontiveAccessToken, TokenVerifier, auth_settings, current_principal, require_tool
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


SECRET_KEY = "pontive_sk_us_test"
APPROVAL_URL = "https://acme.auth.us.pontive.test/approve?approval_request=apr_1"
REQUIRED = {
    "decision": False,
    "context": {
        "reason": "approval_required",
        "approval_request": {"id": "apr_1", "status": "pending", "url": APPROVAL_URL, "retry_after": 5},
    },
}


class Session:
    """An MCP server session's elicitation surface, as require_tool uses it."""

    def __init__(self, url_mode: bool, action: str = "accept", fail: bool = False) -> None:
        mcp_types = pytest.importorskip("mcp_types")
        elicitation = mcp_types.ElicitationCapability(
            form=mcp_types.FormElicitationCapability(),
            url=mcp_types.UrlElicitationCapability() if url_mode else None,
        )
        self.client_capabilities = mcp_types.ClientCapabilities(elicitation=elicitation)
        self.action = action
        self.fail = fail
        self.elicited: list[dict[str, Any]] = []

    async def elicit_url(self, **kwargs: Any) -> Any:
        self.elicited.append(kwargs)
        if self.fail:
            raise RuntimeError("no back channel")
        return SimpleNamespace(action=self.action)


class Gate:
    def __init__(self, issuer: MockIssuer, answers: list[dict[str, Any]]) -> None:
        self.answers = answers
        self.bodies: list[Any] = []
        issuer.extra["https://authz.us.pontive.com"] = self.handle
        self.rs = ResourceServer(
            issuer=ISSUER,
            resource=MCP,
            scopes=[{"key": "files:write", "tools": [{"name": "write_file", "title": "Write a file"}]}],
            secret_key=SECRET_KEY,
            api_id="api_1",
            **issuer.clients(),
        )
        self.token = issuer.access_token(aud=MCP, scope="files:write", approval_scopes=["files:write"])

    def handle(self, request: httpx.Request) -> httpx.Response:
        self.bodies.append(json.loads(request.content))
        return httpx.Response(200, json=self.answers.pop(0))

    async def call(self, session: Session | None) -> Principal:
        access = await TokenVerifier(self.rs).verify_token(self.token)
        assert access is not None
        reset = auth_context_var.set(AuthenticatedUser(access))
        try:
            ctx = SimpleNamespace(session=session, request_id=7)
            return await require_tool(self.rs, ctx, "write_file", {"path": "a"})
        finally:
            auth_context_var.reset(reset)


def tool_error() -> type[Exception]:
    exceptions = pytest.importorskip("mcp.server.mcpserver.exceptions")
    cls: type[Exception] = exceptions.ToolError
    return cls


class TestRequireTool:
    async def test_elicits_then_retries_once(self, issuer: MockIssuer) -> None:
        gate = Gate(issuer, [REQUIRED, {"decision": True}])
        session = Session(url_mode=True)
        principal = await gate.call(session)
        assert principal.sub == "user_1"
        assert session.elicited == [
            {
                "message": "This call needs a person's approval. Open the page to approve or deny it.",
                "url": APPROVAL_URL,
                "elicitation_id": "apr_1",
                "related_request_id": 7,
            }
        ]
        assert "approval_request_id" not in gate.bodies[0]["context"]
        assert gate.bodies[1]["context"]["approval_request_id"] == "apr_1"
        assert gate.bodies[0]["context"]["approval"] == gate.bodies[1]["context"]["approval"]

    async def test_still_pending_after_the_retry_names_the_url(self, issuer: MockIssuer) -> None:
        gate = Gate(issuer, [REQUIRED, REQUIRED])
        with pytest.raises(tool_error(), match=r"Approve it at: https://acme\.auth"):
            await gate.call(Session(url_mode=True))
        assert len(gate.bodies) == 2

    @pytest.mark.parametrize(
        "session",
        [None, "form-only", "declined", "no-back-channel"],
    )
    async def test_no_elicitation_is_a_tool_error_naming_the_url(self, issuer: MockIssuer, session: str | None) -> None:
        sessions = {
            None: None,
            "form-only": Session(url_mode=False),
            "declined": Session(url_mode=True, action="decline"),
            "no-back-channel": Session(url_mode=True, fail=True),
        }
        gate = Gate(issuer, [REQUIRED])
        with pytest.raises(tool_error()) as err:
            await gate.call(sessions[session])
        assert APPROVAL_URL in str(err.value)
        assert len(gate.bodies) == 1

    async def test_denied_and_scope_refusals(self, issuer: MockIssuer) -> None:
        denied = {"decision": False, "context": {"reason": "approval_denied", "approval_request": {"id": "apr_1"}}}
        gate = Gate(issuer, [denied])
        with pytest.raises(tool_error(), match="denied"):
            await gate.call(Session(url_mode=True))
        gate.token = issuer.access_token(aud=MCP, scope="files:read")
        with pytest.raises(tool_error(), match="files:write"):
            await gate.call(None)

    async def test_without_a_principal(self, issuer: MockIssuer) -> None:
        with pytest.raises(tool_error(), match="TokenVerifier"):
            await require_tool(make_rs(issuer), SimpleNamespace(), "write_file")


async def test_require_tool_when_pontive_cannot_be_asked(issuer: MockIssuer) -> None:
    gate = Gate(issuer, [])
    issuer.extra["https://authz.us.pontive.com"] = lambda r: httpx.Response(
        401, json={"error": {"code": "unauthorized"}}
    )
    with pytest.raises(tool_error(), match="cannot ask for"):
        await gate.call(Session(url_mode=True))
