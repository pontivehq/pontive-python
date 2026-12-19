from __future__ import annotations

import hashlib
import json
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from mcp.server.auth.middleware.auth_context import auth_context_var
from mcp.server.auth.middleware.bearer_auth import AuthenticatedUser
from mcp.server.mcpserver import Context, MCPServer
from mcp.types import CallToolResult, TextContent

from pontive import Principal, ResourceServer
from pontive.mcp import (
    PontiveAccessToken,
    TokenVerifier,
    ToolDecision,
    ToolDecisions,
    auth_settings,
    current_principal,
    report_usage,
    require_tool,
)
from tests.issuer import ISSUER, MockIssuer

MCP = "https://mcp.acme.test/mcp"
#: A paid call's transaction id on the session "s81" without an idempotency_key, before ":{request id}"
#: (pontive-spec 56 §6.2): the first 32 hex characters of the SHA-256 of the session id.
S81 = hashlib.sha256(b"s81").hexdigest()[:32]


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


# --- paid tools (pontive-spec 56 §6.2) ---------------------------------------------------


def paid_tools(api: Any) -> ToolDecisions:
    from pontive import ResourceRef

    return ToolDecisions(
        api.async_client().transactions,
        {
            "pay_invoice": ToolDecision(
                permission="invoice_pay",
                resource=lambda args: ResourceRef("invoice", args["invoice_id"]),
                feature="ai_credits",
                quantity=lambda args: args["amount"],
                summary=lambda args: f"Pay invoice {args['invoice_id']}",
            ),
            "summarize": ToolDecision(
                permission="doc_read",
                resource={"type": "doc", "id": "doc_1"},
                lines=[{"feature": "llm_output_tokens", "quantity": 4000, "estimated": True}],
                scopes=["files:read"],
            ),
        },
    )


class PaidCall:
    """
    One tools/call, as the MCP SDK runs it: the verified token in context, and the tool's Context. ``sent``
    is the call's params as mcp 2 keeps them on the request context; without them, as mcp 1, there is none.
    """

    def __init__(
        self,
        issuer: MockIssuer,
        session: Any = None,
        session_id: str | None = "s81",
        sent: dict[str, Any] | None = None,
    ) -> None:
        self.issuer = issuer
        headers = {"mcp-session-id": session_id} if session_id else {}
        self.ctx = SimpleNamespace(headers=headers, request_id="17", session=session)
        if sent is not None:
            self.ctx.request_context = SimpleNamespace(method="tools/call", params=sent, request_id=17)

    async def __call__(self, tool: Any, **arguments: Any) -> Any:
        rs = make_rs(self.issuer)
        access = await TokenVerifier(rs).verify_token(self.issuer.access_token(aud=MCP, org_id="org_acme"))
        assert access is not None
        reset = auth_context_var.set(AuthenticatedUser(access))
        try:
            return await tool(**arguments, ctx=self.ctx)
        finally:
            auth_context_var.reset(reset)


class TestToolDecisions:
    async def test_a_consume_is_decided_before_the_tool_runs(self, issuer: MockIssuer) -> None:
        from tests.test_transactions import FakeAuthz

        api = FakeAuthz()
        ran: list[str] = []

        @paid_tools(api)
        async def pay_invoice(invoice_id: str, amount: int, ctx: Context) -> str:
            ran.append(invoice_id)
            return "paid"

        assert await PaidCall(issuer)(pay_invoice, invoice_id="inv_42", amount=12) == "paid"
        (body,) = api.bodies("/v1/transactions/authorize")
        assert (body["mode"], body["transaction_id"], body["feature"], body["quantity"]) == (
            "consume",
            f"{S81}:17",
            "ai_credits",
            "12",
        )
        assert body["resource"] == {"type": "invoice", "id": "inv_42"}
        assert body["approval"]["summary"] == "Pay invoice inv_42"
        assert ran == ["inv_42"]

    async def test_a_refusal_is_the_tools_error_and_the_tool_never_runs(self, issuer: MockIssuer) -> None:
        from tests.test_transactions import FakeAuthz, error, refused, reply

        api = FakeAuthz()
        ran: list[str] = []

        @paid_tools(api)
        async def pay_invoice(invoice_id: str, amount: int, ctx: Context) -> str:
            ran.append(invoice_id)
            return "paid"

        call = PaidCall(issuer)
        api.decision = lambda body, n: reply(200, refused("entitlement", "actor_limit_reached"))
        with pytest.raises(
            tool_error(),
            match=r"The tool \"pay_invoice\" was not run: limit reached for this agent \(496 of 500 ai_credits\)\.",
        ) as err:
            await call(pay_invoice, invoice_id="inv_42", amount=12)
        assert "secret" not in str(err.value)  # never the explanation
        api.decision = lambda body, n: reply(200, refused("authorization", "not_permitted"))
        with pytest.raises(tool_error(), match="the agent does not hold the permission"):
            await call(pay_invoice, invoice_id="inv_42", amount=12)
        api.decision = lambda body, n: error(429, "consume_busy", retry_after="2")
        with pytest.raises(tool_error(), match="consume_busy"):
            await call(pay_invoice, invoice_id="inv_42", amount=12)
        assert ran == []

    async def test_an_approval_is_elicited_then_decided_again(self, issuer: MockIssuer) -> None:
        from tests.test_transactions import FakeAuthz, consumed, refused, reply

        api = FakeAuthz()
        api.decision = lambda body, n: reply(200, refused("approval", "approval_required") if n == 1 else consumed())

        @paid_tools(api)
        async def pay_invoice(invoice_id: str, amount: int, ctx: Context) -> str:
            return "paid"

        session = Session(url_mode=True)
        assert await PaidCall(issuer, session)(pay_invoice, invoice_id="inv_42", amount=12) == "paid"
        assert [e["elicitation_id"] for e in session.elicited] == ["apr_1"]
        first, second = api.bodies("/v1/transactions/authorize")
        assert first == second

        api.decision = lambda body, n: reply(200, refused("approval", "approval_required"))
        with pytest.raises(tool_error(), match=r"Approve it at: https://acme\.test/approve"):
            await PaidCall(issuer)(pay_invoice, invoice_id="inv_42", amount=12)

    async def test_a_held_tool_settles_what_it_reports_and_releases_on_an_error(self, issuer: MockIssuer) -> None:
        from tests.test_transactions import FakeAuthz, held, reply

        api = FakeAuthz()
        api.decision = lambda body, n: reply(200, held(f"hold_{n}"))
        tools = paid_tools(api)

        @tools
        async def summarize(fail: bool, ctx: Context) -> str:
            if fail:
                raise RuntimeError("the model failed")
            report_usage([{"feature": "llm_output_tokens", "quantity": 412}])
            return "summary"

        call = PaidCall(issuer)
        assert await call(summarize, fail=False) == "summary"
        with pytest.raises(RuntimeError):
            await call(summarize, fail=True)
        await tools.transactions.flush()
        body = api.bodies("/v1/transactions/authorize")[0]
        assert (body["mode"], body["lines"][0]["estimated"]) == ("hold", True)
        assert api.bodies("/v1/entitlements/holds/hold_1/settle") == [
            {"lines": [{"feature": "llm_output_tokens", "quantity": "412"}]}
        ]
        assert len(api.to("/v1/entitlements/holds/hold_2/release")) == 1
        assert api.to("/v1/entitlements/holds/hold_1/release") == []

    async def test_a_held_tool_that_reports_nothing_is_settled_at_its_held_lines(
        self, issuer: MockIssuer, caplog: pytest.LogCaptureFixture
    ) -> None:
        from tests.test_transactions import FakeAuthz, held, reply

        api = FakeAuthz()
        api.decision = lambda body, n: reply(200, held(f"hold_{n}"))
        tools = paid_tools(api)

        @tools
        async def summarize(ctx: Context) -> str:
            return "summary"

        @tools.tool("summarize")
        def summarize_sync(ctx: Context) -> str:
            return "summary"

        call = PaidCall(issuer)
        with caplog.at_level("WARNING", logger="pontive"):
            assert await call(summarize) == "summary"
            assert await call(summarize_sync) == "summary"
        await tools.transactions.flush()
        # Charged when the tool returns, as pontkit and pontive-go do, not left to expire at its held
        # amounts while they block the balance.
        held_lines = {"lines": [{"feature": "llm_output_tokens", "quantity": "4000"}]}
        assert api.bodies("/v1/entitlements/holds/hold_1/settle") == [held_lines]
        assert api.bodies("/v1/entitlements/holds/hold_2/settle") == [held_lines]
        assert api.to("/v1/entitlements/holds/hold_1/release") == []
        assert api.to("/v1/entitlements/holds/hold_2/release") == []
        assert [r.getMessage() for r in caplog.records if "reported no usage" in r.getMessage()] == [
            f"[pontive] the tool 'summarize' reported no usage; the hold of transaction {S81}:17 is settled"
            " at its held lines",
        ] * 2

    async def test_a_held_tool_that_raises_or_returns_an_error_is_released(self, issuer: MockIssuer) -> None:
        from tests.test_transactions import FakeAuthz, held, reply

        api = FakeAuthz()
        api.decision = lambda body, n: reply(200, held(f"hold_{n}"))
        tools = paid_tools(api)
        failed = CallToolResult(content=[TextContent(type="text", text="the model failed")], is_error=True)
        failed_v1 = SimpleNamespace(isError=True)  # an mcp 1 result: isError, where mcp 2 has is_error

        @tools
        async def summarize(ctx: Context) -> CallToolResult:
            report_usage([{"feature": "llm_output_tokens", "quantity": 412}])
            return failed

        @tools.tool("summarize")
        def summarize_sync(fail: bool, ctx: Context) -> Any:
            report_usage([{"feature": "llm_output_tokens", "quantity": 412}])
            if fail:
                raise RuntimeError("the model failed")
            return failed_v1

        call = PaidCall(issuer)
        assert await call(summarize) is failed
        with pytest.raises(RuntimeError):
            await call(summarize_sync, fail=True)
        assert await call(summarize_sync, fail=False) is failed_v1
        await tools.transactions.flush()
        # What was reported is not settled: the call failed, and its hold is released.
        for hold in ("hold_1", "hold_2", "hold_3"):
            assert len(api.to(f"/v1/entitlements/holds/{hold}/release")) == 1
            assert api.to(f"/v1/entitlements/holds/{hold}/settle") == []

    async def test_a_sync_held_tool_settles_what_it_reports(self, issuer: MockIssuer) -> None:
        from tests.test_transactions import FakeAuthz, held, reply

        api = FakeAuthz()
        api.decision = lambda body, n: reply(200, held(f"hold_{n}"))
        tools = paid_tools(api)

        @tools
        def summarize(ctx: Context) -> str:
            report_usage([{"feature": "llm_output_tokens", "quantity": 412}])
            return "summary"

        assert await PaidCall(issuer)(summarize) == "summary"
        await tools.transactions.flush()
        assert api.bodies("/v1/entitlements/holds/hold_1/settle") == [
            {"lines": [{"feature": "llm_output_tokens", "quantity": "412"}]}
        ]

    async def test_without_a_session_id_a_transaction_id_is_mapped(self, issuer: MockIssuer) -> None:
        from tests.test_transactions import FakeAuthz

        api = FakeAuthz()
        tools = paid_tools(api)

        @tools
        async def pay_invoice(invoice_id: str, amount: int, ctx: Context) -> str:
            return "paid"

        with pytest.raises(tool_error()) as err:
            await PaidCall(issuer, session_id=None)(pay_invoice, invoice_id="inv_42", amount=12)
        assert str(err.value) == (
            'The tool "pay_invoice" was not run: it has no transaction id (transaction_id_required); call again with'
            " an idempotency_key argument."
        )
        assert api.calls == []

        mapped = ToolDecisions(
            tools.transactions,
            {
                "pay": ToolDecision(
                    permission="invoice_pay",
                    resource={"type": "invoice", "id": "inv_42"},
                    feature="ai_credits",
                    transaction_id=lambda args: f"pay:{args['key']}",
                )
            },
        )

        @mapped.tool("pay")
        async def pay_with_key(key: str, ctx: Context) -> str:
            return "paid"

        await PaidCall(issuer, session_id=None)(pay_with_key, key="k1")
        assert api.bodies("/v1/transactions/authorize")[0]["transaction_id"] == "pay:k1"

    async def test_the_call_is_the_tool_and_its_arguments_as_sent(self, issuer: MockIssuer) -> None:
        from pontive import call_digest, details_digest
        from tests.test_transactions import FakeAuthz

        api = FakeAuthz()

        @paid_tools(api)
        async def pay_invoice(invoice_id: str, amount: int, ctx: Context, memo: str = "") -> str:
            return "paid"

        # mcp 2 keeps the params as sent: the amount a string, the memo left out, an idempotency_key.
        sent = {"invoice_id": "inv_42", "amount": "12", "idempotency_key": "idem_7"}
        call = PaidCall(issuer, sent={"name": "pay_invoice", "arguments": sent})
        assert await call(pay_invoice, invoice_id="inv_42", amount=12) == "paid"
        # The params of another tool are not this call's: its own arguments are, as mcp 1 gives no others.
        other = PaidCall(issuer, sent={"name": "other", "arguments": sent})
        assert await other(pay_invoice, invoice_id="inv_42", amount=12) == "paid"
        first, second = api.bodies("/v1/transactions/authorize")
        assert (first["transaction_id"], first["call_digest"]) == ("idem_7", call_digest("pay_invoice", sent))
        assert first["approval"]["details_digest"] == details_digest(sent)
        bound = {"invoice_id": "inv_42", "amount": 12}
        # pontive-spec 56 §6.2: the session id's hash and the call's JSON-RPC id.
        assert (second["transaction_id"], second["call_digest"]) == (f"{S81}:17", call_digest("pay_invoice", bound))

    @pytest.mark.parametrize(
        ("code", "why"),
        [
            (
                "idempotency_key_reused",
                "its idempotency key was already used for a different call (idempotency_key_reused); call again"
                " with a new key",
            ),
            (
                "idempotency_key_exhausted",
                "its idempotency key can no longer be replayed (idempotency_key_exhausted); call again with a new key",
            ),
        ],
    )
    async def test_a_key_billing_will_not_replay_is_the_tools_error(
        self, issuer: MockIssuer, code: str, why: str
    ) -> None:
        from tests.test_transactions import FakeAuthz, error

        api = FakeAuthz()
        api.decision = lambda body, n: error(422, code)
        ran: list[str] = []

        @paid_tools(api)
        async def pay_invoice(invoice_id: str, amount: int, ctx: Context) -> str:
            ran.append(invoice_id)
            return "paid"

        with pytest.raises(tool_error()) as err:
            await PaidCall(issuer)(pay_invoice, invoice_id="inv_42", amount=12)
        assert str(err.value) == f'The tool "pay_invoice" was not run: {why}.'
        assert ran == []

    async def test_a_function_of_the_map_that_raises_is_never_answered_with_its_text(
        self, issuer: MockIssuer, caplog: pytest.LogCaptureFixture
    ) -> None:
        from pontive import CallerError, ResourceRef
        from tests.test_transactions import FakeAuthz

        api = FakeAuthz()

        def invoice(args: Any) -> ResourceRef:
            if not args["invoice_id"].startswith("inv_"):
                raise CallerError("call again with an invoice_id that starts with inv_")
            if args["invoice_id"] == "inv_boom":
                raise RuntimeError("db://admin:hunter2@db.internal is down")
            return ResourceRef("invoice", args["invoice_id"])

        tools = ToolDecisions(
            api.async_client().transactions,
            {
                "pay_invoice": ToolDecision(
                    permission="invoice_pay",
                    resource=invoice,
                    feature="ai_credits",
                    quantity=lambda args: int(args["amount"]),  # "lots" raises ValueError, quoting it
                ),
                "pay_by_key": ToolDecision(
                    permission="invoice_pay",
                    resource={"type": "invoice", "id": "inv_1"},
                    feature="ai_credits",
                    transaction_id=lambda args: args["missing"],  # KeyError
                ),
            },
        )
        ran: list[str] = []

        @tools
        async def pay_invoice(invoice_id: str, amount: Any, ctx: Context) -> str:
            ran.append(invoice_id)
            return "paid"

        @tools.tool("pay_by_key")
        async def pay_by_key(ctx: Context) -> str:
            ran.append("key")
            return "paid"

        with pytest.raises(tool_error()) as err:
            await PaidCall(issuer)(pay_invoice, invoice_id="INV-42", amount=1)
        assert str(err.value) == (
            'The tool "pay_invoice" was not run: it could not be decided: call again with an invoice_id that starts'
            " with inv_."
        )
        as_sent = 'The tool "pay_invoice" was not run: it could not be decided as sent.'
        for arguments in ({"invoice_id": "inv_boom", "amount": 1}, {"invoice_id": "inv_1", "amount": "lots"}):
            with pytest.raises(tool_error()) as err:
                await PaidCall(issuer)(pay_invoice, **arguments)
            assert str(err.value) == as_sent
        with pytest.raises(tool_error()) as err:
            await PaidCall(issuer)(pay_by_key)
        assert str(err.value) == 'The tool "pay_by_key" was not run: it could not be decided as sent.'
        # Logged, for the server; nothing was asked, and no tool ran.
        assert "hunter2" in caplog.text and "lots" in caplog.text
        assert api.calls == [] and ran == []

    async def test_a_call_the_sdk_cannot_decide_says_what_to_change_and_never_an_error_s_text(
        self, issuer: MockIssuer
    ) -> None:
        from tests.test_transactions import FakeAuthz, error

        api = FakeAuthz()
        tools = paid_tools(api)
        ran: list[str] = []

        @tools
        async def pay_invoice(invoice_id: str, amount: Any, ctx: Context) -> str:
            ran.append(invoice_id)
            return "paid"

        key = "k" * 129
        sent = {"name": "pay_invoice", "arguments": {"invoice_id": "inv_42", "amount": 1, "idempotency_key": key}}
        with pytest.raises(tool_error()) as err:
            await PaidCall(issuer, sent=sent)(pay_invoice, invoice_id="inv_42", amount=1)
        assert str(err.value) == (
            'The tool "pay_invoice" was not run: it could not be decided: the call\'s transaction id is invalid; call'
            " again with an idempotency_key argument of 1 to 128 printable ASCII characters."
        )
        # Arguments RFC 8785 refuses: no approval digest is made of them, and the call digest says why.
        with pytest.raises(tool_error()) as err:
            await PaidCall(issuer)(pay_invoice, invoice_id="inv_42", amount=float("inf"))
        assert str(err.value) == (
            'The tool "pay_invoice" was not run: it could not be decided: the call\'s arguments cannot be'
            " canonicalized: a member is named twice, a number is out of range, or a string is not UTF-8."
        )
        assert api.calls == []

        # A decision that fails in a way no refusal names: its text, which may be the server's, is not said.
        answers = {
            "invalid_token": (401, "Pontive did not accept the token (invalid_token)"),
            "customer_unresolved": (422, "no billing account pays for this caller (customer_unresolved)"),
            "internal_error": (500, "it could not be decided"),
        }
        for code, (status, why) in answers.items():

            def decision(body: Any, n: int, status: int = status, code: str = code) -> httpx.Response:
                return error(status, code)

            api.decision = decision
            with pytest.raises(tool_error()) as err:
                await PaidCall(
                    issuer,
                    sent={
                        "name": "pay_invoice",
                        "arguments": {"invoice_id": "inv_42", "amount": 1, "idempotency_key": f"k_{code}"},
                    },
                )(pay_invoice, invoice_id="inv_42", amount=1)
            assert str(err.value) == f'The tool "pay_invoice" was not run: {why}.', code
        # The API's own message, "internal_error" here, is not said either.
        assert "internal_error" not in str(err.value)
        assert ran == []

    async def test_a_stateless_mcp_server_names_a_call_by_its_idempotency_key(self, issuer: MockIssuer) -> None:
        from mcp.server.transport_security import TransportSecuritySettings
        from starlette.testclient import TestClient

        from pontive import call_digest
        from tests.test_transactions import FakeAuthz

        api = FakeAuthz()
        rs = make_rs(issuer)
        server = MCPServer("t", token_verifier=TokenVerifier(rs), auth=auth_settings(rs))
        ran: list[str] = []

        @server.tool()
        @paid_tools(api)
        async def pay_invoice(
            invoice_id: str, amount: int, ctx: Context, memo: str = "", idempotency_key: str | None = None
        ) -> str:
            ran.append(invoice_id)
            return "paid"

        (listed,) = await server.list_tools()
        assert listed.input_schema["properties"]["idempotency_key"]["anyOf"][0] == {"type": "string"}
        app = server.streamable_http_app(
            stateless_http=True,
            json_response=True,
            transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
        )
        token = issuer.access_token(aud=MCP, org_id="org_acme")
        headers = {
            "authorization": f"Bearer {token}",
            "accept": "application/json, text/event-stream",
            "mcp-protocol-version": "2025-06-18",
        }

        def call(arguments: dict[str, Any]) -> dict[str, Any]:
            body = {
                "jsonrpc": "2.0",
                "id": 9,
                "method": "tools/call",
                "params": {"name": "pay_invoice", "arguments": arguments},
            }
            res = client.post("/mcp", json=body, headers=headers)
            assert res.status_code == 200, res.text
            result: dict[str, Any] = res.json()["result"]
            return result

        with TestClient(app, base_url="https://mcp.acme.test") as client:
            sent = {"invoice_id": "inv_42", "amount": "12", "idempotency_key": "idem_7"}
            assert call(sent)["isError"] is False
            refused = call({"invoice_id": "inv_43", "amount": 12})
        # The MCP SDK puts its own words before a tool error's.
        assert refused["isError"] is True
        assert refused["content"][0]["text"] == (
            'Error executing tool pay_invoice: The tool "pay_invoice" was not run: it has no transaction id'
            " (transaction_id_required); call again with an idempotency_key argument."
        )
        (body,) = api.bodies("/v1/transactions/authorize")
        assert body["transaction_id"] == "idem_7"
        # The arguments as sent, not as the tool was called with them: "12", and no memo.
        assert body["call_digest"] == call_digest("pay_invoice", sent)
        assert body["audience"] == MCP
        assert ran == ["inv_42"]

    async def test_the_mcp_server_sees_the_tools_own_arguments(self, issuer: MockIssuer) -> None:
        from tests.test_transactions import FakeAuthz

        server = MCPServer("t")

        @server.tool()
        @paid_tools(FakeAuthz())
        async def pay_invoice(invoice_id: str, amount: int, ctx: Context) -> str:
            return "paid"

        (tool,) = await server.list_tools()
        assert set(tool.input_schema["properties"]) == {"invoice_id", "amount"}

    def test_a_tool_is_configured_whole(self) -> None:
        from tests.test_transactions import FakeAuthz

        with pytest.raises(ValueError, match="not both"):
            ToolDecision(permission="p", resource={"type": "t", "id": "i"})
        tools = paid_tools(FakeAuthz())
        with pytest.raises(ValueError, match="not in the ToolDecisions map"):
            tools.tool("other")
        with pytest.raises(ValueError, match="takes the MCP Context"):

            @tools
            async def pay_invoice(invoice_id: str) -> str:
                return "paid"

        with pytest.raises(TypeError, match="AsyncPontive"):
            ToolDecisions(FakeAuthz().sync_client().transactions, {})  # type: ignore[arg-type]


# --- the tool gate in front of an MCP server (pontive-spec 58 D6) -------------------------


class TestToolGate:
    """
    ``authorize_tool_calls`` in an ASGI gate before the MCP SDK's streamable HTTP transport, as a server
    holds each tools/call to its scopes: the gate must read the call the server runs, or refuse the body.
    """

    SCOPES: list[Any] = [
        {"key": "files:read", "tools": [{"name": "read_file"}]},
        {"key": "files:write", "tools": [{"name": "write_file"}]},
    ]

    def app(self, issuer: MockIssuer, ran: list[str], gated: bool = True) -> Any:
        from mcp.server.transport_security import TransportSecuritySettings

        from pontive import BearerError, JSONRPCBodyError

        rs = ResourceServer(issuer=ISSUER, resource=MCP, scopes=self.SCOPES, **issuer.clients())
        server = MCPServer("files")

        @server.tool()
        async def read_file(path: str) -> str:
            ran.append(f"read_file {path}")
            return "contents"

        @server.tool()
        async def write_file(path: str) -> str:
            ran.append(f"write_file {path}")
            return "written"

        mcp_app = server.streamable_http_app(
            stateless_http=True,
            json_response=True,
            transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
        )

        async def gate(scope: Any, receive: Any, send: Any) -> None:
            if scope["type"] != "http" or scope["method"] != "POST":
                await mcp_app(scope, receive, send)
                return
            body = b""
            while True:
                message = await receive()
                body += message.get("body", b"")
                if not message.get("more_body"):
                    break
            headers = [(k.decode("latin-1"), v.decode("latin-1")) for k, v in scope["headers"]]
            try:
                principal = await rs.averify(headers)
                await rs.aauthorize_tool_calls(principal, body)
            except (BearerError, JSONRPCBodyError) as err:
                answer = err.to_response()
                start = [(k.encode("latin-1"), v.encode("latin-1")) for k, v in answer.headers]
                await send({"type": "http.response.start", "status": answer.status, "headers": start})
                await send({"type": "http.response.body", "body": answer.body})
                return
            replayed = False

            async def replay() -> Any:
                nonlocal replayed
                if replayed:
                    return await receive()
                replayed = True
                return {"type": "http.request", "body": body, "more_body": False}

            await mcp_app(scope, replay, send)

        return gate if gated else mcp_app

    def post(self, client: Any, issuer: MockIssuer, body: bytes) -> Any:
        headers = {
            "authorization": f"Bearer {issuer.access_token(aud=MCP, scope='files:read')}",
            "accept": "application/json, text/event-stream",
            "content-type": "application/json",
            "mcp-protocol-version": "2025-06-18",
        }
        return client.post("/mcp", content=body, headers=headers)

    def call(self, *params: str, trailing: str = "") -> bytes:
        head = '{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {'
        return (head + ", ".join(params) + "}}" + trailing).encode()

    def test_a_token_for_reading_reads_and_never_writes(self, issuer: MockIssuer) -> None:
        from starlette.testclient import TestClient

        ran: list[str] = []
        with TestClient(self.app(issuer, ran), base_url="https://mcp.acme.test") as client:
            read = self.post(client, issuer, self.call('"name": "read_file"', '"arguments": {"path": "a"}'))
            assert read.status_code == 200 and read.json()["result"]["isError"] is False
            write = self.post(client, issuer, self.call('"name": "write_file"', '"arguments": {"path": "a"}'))
            assert write.status_code == 403 and 'scope="files:write"' in write.headers["www-authenticate"]
        assert ran == ["read_file a"]

    # Each body the MCP SDK reads as a call to write_file, which a reader of the first value, of the first
    # member, or of names in any case reads as read_file.
    AMBIGUOUS = [
        ('"name": "read_file"', '"name": "write_file"', '"arguments": {"path": "a"}'),
        ('"NAME": "read_file"', '"name": "write_file"', '"arguments": {"path": "a"}'),
    ]

    @pytest.mark.parametrize("params", AMBIGUOUS)
    def test_a_body_the_server_reads_another_way_is_refused(self, issuer: MockIssuer, params: tuple[str, ...]) -> None:
        from starlette.testclient import TestClient

        body = self.call(*params)
        # Unguarded, the MCP SDK runs write_file for it.
        ran: list[str] = []
        with TestClient(self.app(issuer, ran, gated=False), base_url="https://mcp.acme.test") as client:
            assert self.post(client, issuer, body).json()["result"]["isError"] is False
        assert ran == ["write_file a"]
        ran.clear()
        with TestClient(self.app(issuer, ran), base_url="https://mcp.acme.test") as client:
            res = self.post(client, issuer, body)
        assert res.status_code == 400
        assert res.json()["error"] == {
            "code": -32600,
            "message": "Invalid Request: the body can be read more than one way",
        }
        assert ran == []

    def test_data_after_the_message_is_refused(self, issuer: MockIssuer) -> None:
        from starlette.testclient import TestClient

        ran: list[str] = []
        second = '{"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "write_file", "arguments": {"path": "a"}}}'
        body = self.call('"name": "read_file"', '"arguments": {"path": "a"}', trailing=" " + second)
        with TestClient(self.app(issuer, ran), base_url="https://mcp.acme.test") as client:
            res = self.post(client, issuer, body)
        assert res.status_code == 400 and res.json()["error"]["code"] == -32600
        assert ran == []
