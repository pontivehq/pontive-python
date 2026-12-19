from __future__ import annotations

import base64
import json
from typing import Any
from urllib.parse import parse_qs

import httpx
import pytest

from pontive import CibaClient, ConfigurationError, PontiveError, ResourceRef, TokenEndpointError, details_digest
from pontive.ciba import CIBA_GRANT_TYPE, JWT_BEARER_ASSERTION
from tests.issuer import ISSUER, MockIssuer

BC = f"{ISSUER}/oauth2/bc-authorize"


def form_of(request: httpx.Request) -> dict[str, str]:
    return {k: v[0] for k, v in parse_qs(request.content.decode()).items()}


class Server:
    """bc-authorize, its cancel, and the token endpoint's CIBA grant."""

    def __init__(self, issuer: MockIssuer, polls: list[httpx.Response] | None = None) -> None:
        self.started: list[httpx.Request] = []
        self.canceled: list[dict[str, str]] = []
        self.polled: list[dict[str, str]] = []
        self.polls = polls or [httpx.Response(200, json={"access_token": "at", "expires_in": 900, "scope": "s"})]
        issuer.extra[BC] = self.bc
        issuer.token_handler = self.token

    def bc(self, request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/cancel"):
            self.canceled.append(form_of(request))
            return httpx.Response(200)
        self.started.append(request)
        return httpx.Response(200, json={"auth_req_id": "apr_1", "expires_in": 600, "interval": 5})

    def token(self, form: dict[str, str], request: httpx.Request) -> httpx.Response:
        self.polled.append(form)
        return self.polls.pop(0) if len(self.polls) > 1 else self.polls[0]


def pending(code: str = "authorization_pending") -> httpx.Response:
    return httpx.Response(400, json={"error": code})


def ciba(issuer: MockIssuer, **kw: Any) -> CibaClient:
    kw.setdefault("client_secret", "agent-secret")
    c = CibaClient(issuer=ISSUER + "/", client_id="agt_1", **kw, **issuer.clients())
    return c


ASK: dict[str, Any] = {
    "audience": "https://api.acme.test",
    "login_hint": "user_1",
    "organization_id": "org_1",
    "permission": "invoice_pay",
    "resource": ResourceRef("invoice", "res_inv42"),
    "summary": "Pay invoice INV-0042, $2,500.00 to Globex",
    "details_digest": details_digest({"invoice": "INV-0042", "amount": 2500.0, "currency": "AUD"}),
    "binding_message": "Pay INV-0042, $2,500",
    "requested_expiry": 600,
    "scopes": ["invoices:write"],
}


class TestStart:
    def test_the_request(self, issuer: MockIssuer) -> None:
        server = Server(issuer)
        started = ciba(issuer).start(**ASK, agent_instance="run-7")
        assert (started.auth_req_id, started.expires_in, started.interval) == ("apr_1", 600, 5)
        request = server.started[0]
        raw = base64.b64decode(request.headers["authorization"].removeprefix("Basic ")).decode()
        assert raw == "agt_1:agent-secret"
        form = form_of(request)
        details = json.loads(form.pop("authorization_details"))
        assert form == {
            "client_id": "agt_1",
            "login_hint": "user_1",
            "organization_id": "org_1",
            "binding_message": "Pay INV-0042, $2,500",
            "requested_expiry": "600",
            "resource": "https://api.acme.test",
            "scope": "invoices:write",
            "agent_instance": "run-7",
        }
        assert details == [
            {
                "type": "pontive_action",
                "action": {"type": "permission", "resource_type": "invoice", "permission": "invoice_pay"},
                "resource": {"type": "invoice", "id": "res_inv42"},
                "summary": "Pay invoice INV-0042, $2,500.00 to Globex",
                "details_digest": "sha256:1051a3b271461a58566f44778b7e1ccdb4d859bafa5aae5966b1d27de8f8a414",
            }
        ]

    async def test_scope_action_and_login_hint_token_with_an_assertion(self, issuer: MockIssuer) -> None:
        server = Server(issuer)
        assertions = iter(["a1", "a2"])

        async def assertion() -> str:
            return next(assertions)

        c = ciba(issuer, client_secret=None, client_assertion=assertion)
        await c.astart(
            audience="https://api.acme.test", login_hint_token="user.token", api_scope="files:write", tool="rm"
        )
        form = form_of(server.started[0])
        assert "authorization" not in server.started[0].headers
        assert (form["client_assertion_type"], form["client_assertion"]) == (JWT_BEARER_ASSERTION, "a1")
        assert form["login_hint_token"] == "user.token" and "login_hint" not in form
        assert json.loads(form["authorization_details"]) == [
            {"type": "pontive_action", "action": {"type": "scope", "scope": "files:write", "tool": "rm"}}
        ]
        await c.acancel("apr_1")
        assert server.canceled == [
            {
                "auth_req_id": "apr_1",
                "client_id": "agt_1",
                **{"client_assertion_type": JWT_BEARER_ASSERTION, "client_assertion": "a2"},
            }
        ]

    @pytest.mark.parametrize(
        "change",
        [
            {"login_hint": None},
            {"login_hint_token": "t"},
            {"permission": None},
            {"api_scope": "s"},
            {"resource": None},
            {"binding_message": "x" * 65},
            {"binding_message": ""},
            {"audience": ""},
        ],
    )
    def test_refuses_a_malformed_ask(self, issuer: MockIssuer, change: dict[str, Any]) -> None:
        with pytest.raises(ValueError, match="ciba"):
            ciba(issuer).start(**{**ASK, **change})

    @pytest.mark.parametrize("mode", ["sync", "async"])
    async def test_a_connection_action(self, issuer: MockIssuer, mode: str) -> None:
        # A provider token's release (pontive-spec 62 §8.3): no resource, no details digest; the token is still named.
        server = Server(issuer)
        ask: dict[str, Any] = {
            "audience": "https://api.acme.test",
            "login_hint": "user_1",
            "organization_id": "org_1",
            "app_id": "app_cal",
            "connection": "google",
            "summary": "Read Ann's calendar to prepare tomorrow's meeting",
            "scopes": ["calendar:read"],
        }
        if mode == "sync":
            ciba(issuer).start(**ask)
        else:
            await ciba(issuer).astart(**ask)
        form = form_of(server.started[0])
        assert json.loads(form.pop("authorization_details")) == [
            {
                "type": "pontive_action",
                "action": {"type": "connection", "app_id": "app_cal", "connection": "google"},
                "summary": "Read Ann's calendar to prepare tomorrow's meeting",
            }
        ]
        assert form["resource"] == "https://api.acme.test" and form["scope"] == "calendar:read"

    @pytest.mark.parametrize(
        "change",
        [
            {"resource": ResourceRef("invoice", "res_inv42")},
            {"details_digest": "sha256:" + "0" * 64},
            {"tool": "rm"},
            {"app_id": None},
            {"app_id": ""},
            {"connection": None},
            {"permission": "invoice_pay"},
            {"api_scope": "files:write"},
        ],
    )
    def test_refuses_a_malformed_connection_action(self, issuer: MockIssuer, change: dict[str, Any]) -> None:
        server = Server(issuer)
        ask = {"audience": "https://api.acme.test", "login_hint": "user_1", "app_id": "app_cal", "connection": "google"}
        with pytest.raises(ValueError, match="ciba"):
            ciba(issuer).start(**{**ask, **change})
        assert server.started == []

    def test_app_id_alone_names_no_action(self, issuer: MockIssuer) -> None:
        with pytest.raises(ValueError, match="app_id"):
            ciba(issuer).start(**{**ASK, "app_id": "app_cal"})

    def test_configuration_and_refusals(self, issuer: MockIssuer) -> None:
        with pytest.raises(ConfigurationError):
            CibaClient(issuer=ISSUER, client_id="agt_1")
        with pytest.raises(ConfigurationError):
            CibaClient(issuer=ISSUER, client_id="agt_1", client_secret="s", client_assertion="a")
        issuer.extra[BC] = lambda r: httpx.Response(
            403, json={"error": "access_denied", "error_description": "no delegation"}
        )
        with pytest.raises(TokenEndpointError) as err:
            ciba(issuer).start(**ASK)
        assert (err.value.status, err.value.code, err.value.description) == (403, "access_denied", "no delegation")
        issuer.backchannel = False
        with pytest.raises(PontiveError, match="backchannel_authentication_endpoint"):
            CibaClient(issuer=ISSUER, client_id="agt_1", client_secret="s", **issuer.clients()).start(**ASK)


class TestPoll:
    def test_waits_slows_down_and_gets_the_token(self, issuer: MockIssuer) -> None:
        server = Server(
            issuer,
            [
                pending(),
                pending("slow_down"),
                pending(),
                httpx.Response(
                    200,
                    json={
                        "access_token": "delegated",
                        "token_type": "Bearer",
                        "expires_in": 900,
                        "scope": "invoices:write",
                        "authorization_details": [{"type": "pontive_action", "approval_request_id": "apr_1"}],
                    },
                ),
            ],
        )
        c = ciba(issuer)
        slept: list[float] = []
        c._sleep = slept.append
        token = c.request_approval(**ASK)
        assert slept == [5, 5, 10, 10]
        assert (token.access_token, token.approval_request_id, token.expires_in) == ("delegated", "apr_1", 900)
        assert token.authorization_details == [{"type": "pontive_action", "approval_request_id": "apr_1"}]
        assert server.polled[0] == {"grant_type": CIBA_GRANT_TYPE, "auth_req_id": "apr_1", "client_id": "agt_1"}

    @pytest.mark.parametrize("code", ["access_denied", "expired_token", "invalid_grant"])
    async def test_a_decision_against_raises(self, issuer: MockIssuer, code: str) -> None:
        Server(issuer, [pending(), pending(code)])
        c = ciba(issuer)
        slept: list[float] = []

        async def asleep(seconds: float) -> None:
            slept.append(seconds)

        c._asleep = asleep
        with pytest.raises(TokenEndpointError) as err:
            await c.arequest_approval(**ASK)
        assert err.value.code == code and slept == [5, 5]

    def test_gives_up_past_the_expiry(self, issuer: MockIssuer, monkeypatch: pytest.MonkeyPatch) -> None:
        Server(issuer, [pending()])
        clock = {"t": 1000.0}
        monkeypatch.setattr("pontive.ciba.now", lambda: clock["t"])
        c = ciba(issuer)

        def sleep(seconds: float) -> None:
            clock["t"] += seconds

        c._sleep = sleep
        started = c.start(**ASK)
        with pytest.raises(TokenEndpointError) as err:
            c.poll_until_decided(started)
        assert err.value.code == "expired_token"
        assert clock["t"] > started.expires_at

    def test_one_poll(self, issuer: MockIssuer) -> None:
        Server(issuer, [pending()])
        with pytest.raises(TokenEndpointError) as err:
            ciba(issuer).poll("apr_1")
        assert err.value.code == "authorization_pending"
