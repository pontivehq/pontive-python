"""
pontive.mcp's elicit_interaction (pontive-spec 62 §9): a tool's
InteractionRequiredError is sent to a client that declared URL-mode
elicitation, and the tool runs once more; otherwise it is the tool's error,
in the shared vectors' words.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest
from mcp import Client, types
from mcp.server.auth.middleware.auth_context import auth_context_var
from mcp.server.auth.middleware.bearer_auth import AuthenticatedUser
from mcp.server.mcpserver import Context, MCPServer

from pontive import InteractionRequiredError, ProviderTokens
from pontive.mcp import TokenVerifier, elicit_interaction, interaction_tool_error, require_tool
from tests.issuer import MockIssuer
from tests.test_mcp import Gate, PaidCall, Session, paid_tools, tool_error
from tests.test_provider_tokens import ISSUER, RELEASED, VECTORS, Endpoint, tokens

INTERACTIONS = [v for v in VECTORS["vectors"] if v.get("throws", {}).get("type") == "interaction_required"]
LINKED = [v for v in INTERACTIONS if v["throws"]["interaction_uri"]]
CONNECT = LINKED[0]
APPROVAL = next(v for v in LINKED if v["throws"]["reason"] == "approval_required")


def ids(vectors: list[dict[str, Any]]) -> list[str]:
    return [v["name"] for v in vectors]


class Tool:
    """A tool that gets the user's provider token with the vector's request, from the shared token endpoint."""

    def __init__(self, issuer: MockIssuer, vector: dict[str, Any], *answers: dict[str, Any]) -> None:
        self.endpoint = Endpoint(issuer, [vector["answer"], *answers])
        self.tokens: ProviderTokens = tokens(issuer, vector["client"])
        self.request = vector["request"]
        self.runs = 0

        @elicit_interaction
        async def next_meeting(day: str, ctx: Context) -> str:
            self.runs += 1
            google = await self.tokens.aget(**self.request)
            return f"{day}: {google.access_token[:4]}"

        self.fn = next_meeting


def ctx(session: Session | None) -> Any:
    return SimpleNamespace(session=session, request_id=7)


@pytest.fixture
def vissuer() -> MockIssuer:
    return MockIssuer(issuer=ISSUER)


class TestElicitInteraction:
    @pytest.mark.parametrize("vector", LINKED, ids=ids(LINKED))
    async def test_elicits_the_link_then_runs_the_tool_once_more(
        self, vector: dict[str, Any], vissuer: MockIssuer
    ) -> None:
        tool = Tool(vissuer, vector, RELEASED)
        session = Session(url_mode=True)
        assert await tool.fn("mon", ctx=ctx(session)) == "mon: ya29"
        assert tool.runs == 2 and len(tool.endpoint.requests) == 2
        (elicited,) = session.elicited
        want = vector["throws"]
        assert elicited["message"] == want["elicitation_message"]
        assert elicited["url"] == want["interaction_uri"]
        assert elicited["related_request_id"] == 7
        if want["approval_request_id"]:
            assert elicited["elicitation_id"] == want["approval_request_id"]
        else:
            assert isinstance(elicited["elicitation_id"], str) and len(elicited["elicitation_id"]) >= 16

    @pytest.mark.parametrize("vector", INTERACTIONS, ids=ids(INTERACTIONS))
    async def test_without_url_elicitation_the_tool_error_is_the_vectors(
        self, vector: dict[str, Any], vissuer: MockIssuer
    ) -> None:
        for session in (None, Session(url_mode=False)):
            tool = Tool(vissuer, vector)
            with pytest.raises(tool_error()) as err:
                await tool.fn("mon", ctx=ctx(session))
            assert str(err.value) == vector["throws"]["tool_error"]
            assert tool.runs == 1

    async def test_no_link_is_never_elicited(self, vissuer: MockIssuer) -> None:
        vector = next(v for v in INTERACTIONS if not v["throws"]["interaction_uri"])
        tool = Tool(vissuer, vector)
        session = Session(url_mode=True)
        with pytest.raises(tool_error()) as err:
            await tool.fn("mon", ctx=ctx(session))
        assert str(err.value) == vector["throws"]["tool_error"]
        assert session.elicited == [] and tool.runs == 1

    @pytest.mark.parametrize("session", ["declined", "canceled", "no-back-channel"])
    async def test_a_client_that_does_not_accept_gets_the_tool_error(self, session: str, vissuer: MockIssuer) -> None:
        sessions = {
            "declined": Session(url_mode=True, action="decline"),
            "canceled": Session(url_mode=True, action="cancel"),
            "no-back-channel": Session(url_mode=True, fail=True),
        }
        tool = Tool(vissuer, CONNECT)
        with pytest.raises(tool_error()) as err:
            await tool.fn("mon", ctx=ctx(sessions[session]))
        assert str(err.value) == CONNECT["throws"]["tool_error"]
        assert tool.runs == 1 and len(sessions[session].elicited) == 1

    async def test_it_runs_once_more_only(self, vissuer: MockIssuer) -> None:
        tool = Tool(vissuer, CONNECT, APPROVAL["answer"])
        session = Session(url_mode=True)
        with pytest.raises(tool_error()) as err:
            await tool.fn("mon", ctx=ctx(session))
        # The rerun's own interaction is the error: never a second elicitation.
        assert str(err.value) == APPROVAL["throws"]["tool_error"]
        assert tool.runs == 2 and len(session.elicited) == 1

    async def test_other_errors_pass_through(self) -> None:
        @elicit_interaction
        async def broken(ctx: Context) -> str:
            raise RuntimeError("boom")

        with pytest.raises(RuntimeError, match="boom"):
            await broken(ctx=ctx(Session(url_mode=True)))

    def test_a_tool_without_the_context_is_refused(self) -> None:
        with pytest.raises(ValueError, match="Context"):

            @elicit_interaction
            async def no_ctx(day: str) -> str:
                return day

    def test_interaction_tool_error(self) -> None:
        err = InteractionRequiredError(
            "reconnect_required", app_id="app_1", connection="slack", interaction_uri="https://a/connect?request=r"
        )
        made = interaction_tool_error(err)
        assert isinstance(made, tool_error())
        assert str(made) == (
            "The user's slack account must be connected again."
            " Ask them to open https://a/connect?request=r to reconnect it, then call the tool again."
        )


class TestComposition:
    async def test_require_tool_lets_the_rerun_through_without_asking_again(self, issuer: MockIssuer) -> None:
        gate = Gate(issuer, [{"decision": True}])
        vissuer_endpoint = Endpoint(issuer, [{**CONNECT["answer"]}, RELEASED])
        provider = ProviderTokens(
            issuer="https://acme.auth.us.pontive.test", client_id="sa_1", client_secret="s", **issuer.clients()
        )
        runs: list[str] = []

        @elicit_interaction
        async def write_file(path: str, ctx: Context) -> str:
            await require_tool(gate.rs, ctx, "write_file", {"path": path})
            runs.append(path)
            await provider.aget(subject_token=gate.token, app_id="app_cal", connection="google")
            return "written"

        access = await TokenVerifier(gate.rs).verify_token(gate.token)
        assert access is not None
        reset = auth_context_var.set(AuthenticatedUser(access))
        try:
            assert await write_file("a", ctx=ctx(Session(url_mode=True))) == "written"
            # Another call is gated again.
            gate.answers.append({"decision": True})
            vissuer_endpoint.answers.append(RELEASED)
            assert await write_file("a", ctx=ctx(Session(url_mode=True))) == "written"
        finally:
            auth_context_var.reset(reset)
        assert runs == ["a", "a", "a"]
        assert len(gate.bodies) == 2

    async def test_a_paid_tool_is_decided_once_outside_the_rerun(self, issuer: MockIssuer) -> None:
        from tests.test_transactions import FakeAuthz

        api = FakeAuthz()
        Endpoint(issuer, [{**CONNECT["answer"]}, RELEASED])
        provider = ProviderTokens(
            issuer="https://acme.auth.us.pontive.test", client_id="sa_1", client_secret="s", **issuer.clients()
        )
        ran: list[str] = []

        @paid_tools(api)
        @elicit_interaction
        async def pay_invoice(invoice_id: str, amount: int, ctx: Context) -> str:
            ran.append(invoice_id)
            await provider.aget(subject_token="a.b.c", app_id="app_cal", connection="google")
            return "paid"

        assert await PaidCall(issuer, Session(url_mode=True))(pay_invoice, invoice_id="inv_42", amount=12) == "paid"
        assert ran == ["inv_42", "inv_42"]
        assert len(api.bodies("/v1/transactions/authorize")) == 1


class TestAnMCPServer:
    """A real MCP server and client, in process: the client declares URL elicitation by answering it."""

    @staticmethod
    def server(issuer: MockIssuer, *answers: dict[str, Any]) -> tuple[MCPServer, Endpoint, list[str]]:
        server = MCPServer("acme-calendar")
        endpoint = Endpoint(issuer, list(answers))
        provider = tokens(issuer, CONNECT["client"])
        runs: list[str] = []

        @server.tool()
        @elicit_interaction
        async def next_meeting(day: str, ctx: Context) -> str:
            runs.append(day)
            google = await provider.aget(**CONNECT["request"])
            return f"{day}: {google.access_token}"

        return server, endpoint, runs

    async def test_the_tools_schema_is_its_own(self, vissuer: MockIssuer) -> None:
        server, _, _ = self.server(vissuer)
        (tool,) = await server.list_tools()
        assert set(tool.input_schema["properties"]) == {"day"}

    async def test_a_client_that_declares_url_elicitation_is_sent_the_link(self, vissuer: MockIssuer) -> None:
        server, endpoint, runs = self.server(vissuer, CONNECT["answer"], RELEASED)
        seen: list[Any] = []

        async def elicitation(context: Any, params: Any) -> types.ElicitResult:
            seen.append(params)
            return types.ElicitResult(action="accept")

        async with Client(server, mode="legacy", elicitation_callback=elicitation) as client:
            result = await client.call_tool("next_meeting", {"day": "mon"})
        assert not result.is_error
        assert [c.text for c in result.content if isinstance(c, types.TextContent)] == ["mon: ya29.shared"]
        (params,) = seen
        assert (params.mode, params.url, params.message) == (
            "url",
            CONNECT["throws"]["interaction_uri"],
            CONNECT["throws"]["elicitation_message"],
        )
        assert runs == ["mon", "mon"] and len(endpoint.requests) == 2

    @pytest.mark.parametrize("mode", ["legacy", "auto"])
    async def test_a_client_that_cannot_elicit_gets_the_tool_error(self, mode: str, vissuer: MockIssuer) -> None:
        # "auto" in process is MCP 2026-07-28, where a tool has no back channel to elicit on.
        server, endpoint, runs = self.server(vissuer, CONNECT["answer"])
        async with Client(server, mode=mode) as client:
            result = await client.call_tool("next_meeting", {"day": "mon"})
        assert result.is_error
        (text,) = [c.text for c in result.content if isinstance(c, types.TextContent)]
        assert text == f"Error executing tool next_meeting: {CONNECT['throws']['tool_error']}"
        assert runs == ["mon"] and len(endpoint.requests) == 1
