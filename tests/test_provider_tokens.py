"""
ProviderTokens (pontive-spec 62 §6, §13) against the shared vectors,
testdata/provider-token-vectors.json, which every Pontive server SDK runs.
"""

from __future__ import annotations

import asyncio
import base64
import json
import logging
import threading
import time
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote_plus

import httpx
import pytest

from pontive import (
    PROVIDER_ACCESS_TOKEN_TYPE,
    ApprovalDeniedError,
    ApprovalRequiredError,
    ConfigurationError,
    InteractionRequiredError,
    ProviderToken,
    ProviderTokens,
    TokenEndpointError,
    _util,
)
from pontive.approval import approval_error_of
from tests.issuer import MockIssuer

VECTORS: dict[str, Any] = json.loads(
    (Path(__file__).parent / "testdata" / "provider-token-vectors.json").read_text(encoding="utf-8")
)
ISSUER = VECTORS["issuer"]
T0 = 1_800_000_000.0


def answer(spec: dict[str, Any]) -> httpx.Response:
    body = spec["body"]
    if isinstance(body, str):
        return httpx.Response(spec["status"], content=body.encode(), headers={"content-type": "text/html"})
    return httpx.Response(spec["status"], json=body)


class Endpoint:
    """The token endpoint: the queued answers in order, every request recorded."""

    def __init__(self, issuer: MockIssuer, answers: list[dict[str, Any]] | None = None, delay: float = 0) -> None:
        self.answers = list(answers or [])
        self.requests: list[httpx.Request] = []
        self.delay = delay
        self._lock = threading.Lock()
        issuer.token_handler = self.token

    def token(self, form: dict[str, str], request: httpx.Request) -> httpx.Response:
        with self._lock:
            self.requests.append(request)
            spec = self.answers.pop(0)
        if self.delay:
            time.sleep(self.delay)
        return answer(spec)


class Clock:
    """A clock that moves only when told: _util.now, which the module reads."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.at = T0
        monkeypatch.setattr(_util, "now", lambda: self.at)


@pytest.fixture
def frozen(monkeypatch: pytest.MonkeyPatch) -> Clock:
    return Clock(monkeypatch)


@pytest.fixture
def vissuer() -> MockIssuer:
    return MockIssuer(issuer=ISSUER)


def tokens(issuer: MockIssuer, client: str = "agent", **kw: Any) -> ProviderTokens:
    creds = VECTORS["clients"][client]
    kw.setdefault("client_secret", creds["client_secret"])
    return ProviderTokens(issuer=ISSUER + "/", client_id=creds["client_id"], **kw, **issuer.clients())


async def get(client: ProviderTokens, mode: str, request: dict[str, Any]) -> ProviderToken:
    if mode == "sync":
        return await asyncio.to_thread(lambda: client.get(**request))
    return await client.aget(**request)


def form_of(request: httpx.Request) -> dict[str, str]:
    parsed = parse_qs(request.content.decode(), keep_blank_values=True)
    assert all(len(v) == 1 for v in parsed.values()), parsed
    return {k: v[0] for k, v in parsed.items()}


def basic(request: httpx.Request) -> tuple[str, str]:
    raw = base64.b64decode(request.headers["authorization"].removeprefix("Basic ")).decode()
    user, _, password = raw.partition(":")
    return unquote_plus(user), unquote_plus(password)


def secrets_of(vector: dict[str, Any]) -> list[str]:
    """Every credential a vector carries, none of which may appear in an error or a log."""
    out = [c["client_secret"] for c in VECTORS["clients"].values()]
    for name in ("subject_token", "delegation_id"):
        if name in vector["request"]:
            out.append(vector["request"][name])
    body = vector["answer"]["body"]
    if isinstance(body, dict) and isinstance(body.get("access_token"), str):
        out.append(body["access_token"])
    return out


@pytest.mark.parametrize("mode", ["sync", "async"])
@pytest.mark.parametrize("vector", VECTORS["vectors"], ids=[v["name"] for v in VECTORS["vectors"]])
async def test_vector(vector: dict[str, Any], mode: str, vissuer: MockIssuer, frozen: Clock) -> None:
    endpoint = Endpoint(vissuer, [vector["answer"]])
    client = tokens(vissuer, vector["client"])
    caught: BaseException | None = None
    try:
        released = await get(client, mode, vector["request"])
    except Exception as err:
        caught = err

    (request,) = endpoint.requests
    assert str(request.url) == VECTORS["token_endpoint"]
    assert form_of(request) == vector["form"]
    creds = VECTORS["clients"][vector["client"]]
    assert basic(request) == (creds["client_id"], creds["client_secret"])

    if "returns" in vector:
        assert caught is None, caught
        want = vector["returns"]
        assert released.access_token == want["access_token"]
        assert released.connected_account_id == want["connected_account_id"]
        assert released.scopes == tuple(want["scopes"])
        assert released.expires_at == (None if want["expires_in"] is None else T0 + want["expires_in"])
        assert want["access_token"] not in repr(released) and want["access_token"] not in str(released)
        return

    want = vector["throws"]
    assert caught is not None
    for secret in secrets_of(vector):
        assert secret not in str(caught) and secret not in repr(caught)
    description = (
        vector["answer"]["body"].get("error_description") if isinstance(vector["answer"]["body"], dict) else None
    )
    kind = want["type"]
    if kind == "interaction_required":
        assert isinstance(caught, InteractionRequiredError)
        assert (caught.code, caught.status, caught.reason) == ("interaction_required", want["status"], want["reason"])
        assert caught.interaction_uri == want["interaction_uri"]
        assert caught.missing_scopes == tuple(want["missing_scopes"])
        assert caught.approval_request_id == want["approval_request_id"]
        assert (caught.app_id, caught.connection) == (vector["request"]["app_id"], vector["request"]["connection"])
        assert caught.tool_error_text() == want["tool_error"]
        if "elicitation_message" in want:
            assert caught.elicitation_message() == want["elicitation_message"]
        assert description and description not in str(caught) and description not in caught.tool_error_text()
    elif kind == "approval_denied":
        assert isinstance(caught, ApprovalDeniedError)
        assert caught.reason == want["approval_reason"]
        assert caught.request_id == want["approval_request_id"]
    elif kind == "approval_refused":
        assert isinstance(caught, ApprovalRequiredError) and not isinstance(caught, ApprovalDeniedError)
        assert caught.reason == want["approval_reason"]
        assert caught.request_id == want["approval_request_id"]
    else:
        assert kind == "oauth"
        assert type(caught) is TokenEndpointError
        assert (caught.status, caught.code) == (want["status"], want["error"])


@pytest.mark.parametrize("mode", ["sync", "async"])
@pytest.mark.parametrize("case", VECTORS["refused"], ids=[c["name"] for c in VECTORS["refused"]])
async def test_refused_before_sending(case: dict[str, Any], mode: str, vissuer: MockIssuer) -> None:
    endpoint = Endpoint(vissuer)
    with pytest.raises((TypeError, ValueError)):
        await get(tokens(vissuer), mode, case["request"])
    assert endpoint.requests == []
    assert vissuer.count("/oauth2/token") == 0


@pytest.mark.parametrize("mode", ["sync", "async"])
@pytest.mark.parametrize("case", VECTORS["cache"], ids=[c["name"] for c in VECTORS["cache"]])
async def test_cache(case: dict[str, Any], mode: str, vissuer: MockIssuer, frozen: Clock) -> None:
    endpoint = Endpoint(vissuer)
    client = tokens(vissuer)
    for n, step in enumerate(case["steps"]):
        frozen.at = T0 + step["at"]
        asked = len(endpoint.requests)
        if step["asks"]:
            endpoint.answers.append(step["answer"])
        if "throws" in step:
            with pytest.raises(InteractionRequiredError):
                await get(client, mode, step["request"])
        else:
            released = await get(client, mode, step["request"])
            assert released.access_token == step["returns"], f"step {n}"
        assert len(endpoint.requests) - asked == (1 if step["asks"] else 0), f"step {n}"


def test_the_token_type() -> None:
    assert PROVIDER_ACCESS_TOKEN_TYPE == "urn:pontive:params:oauth:token-type:provider-access-token"


RELEASED: dict[str, Any] = {
    "status": 200,
    "body": {
        "access_token": "ya29.shared",
        "issued_token_type": PROVIDER_ACCESS_TOKEN_TYPE,
        "token_type": "Bearer",
        "expires_in": 3600,
        "scope": "s",
        "connected_account_id": "cac_1",
    },
}
DENIED: dict[str, Any] = {"status": 400, "body": {"error": "invalid_grant"}}
REQUEST = VECTORS["vectors"][0]["request"]


class TestConcurrency:
    def test_threads_with_one_key_share_one_request(self, vissuer: MockIssuer) -> None:
        endpoint = Endpoint(vissuer, [RELEASED], delay=0.2)
        client = tokens(vissuer)
        barrier = threading.Barrier(8)
        results: list[str] = []

        def one() -> None:
            barrier.wait()
            results.append(client.get(**REQUEST).access_token)

        threads = [threading.Thread(target=one) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert results == ["ya29.shared"] * 8
        assert len(endpoint.requests) == 1

    def test_threads_share_a_refusal_and_the_next_get_asks_again(self, vissuer: MockIssuer) -> None:
        endpoint = Endpoint(vissuer, [DENIED, RELEASED], delay=0.2)
        client = tokens(vissuer)
        barrier = threading.Barrier(4)
        errors: list[BaseException] = []

        def one() -> None:
            barrier.wait()
            try:
                client.get(**REQUEST)
            except TokenEndpointError as err:
                errors.append(err)

        threads = [threading.Thread(target=one) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert len(errors) == 4 and len(endpoint.requests) == 1
        assert client.get(**REQUEST).access_token == "ya29.shared"
        assert len(endpoint.requests) == 2

    async def test_coroutines_with_one_key_share_one_request(self, vissuer: MockIssuer) -> None:
        endpoint = Endpoint(vissuer, [RELEASED])
        client = tokens(vissuer)
        results = await asyncio.gather(*(client.aget(**REQUEST) for _ in range(8)))
        assert {r.access_token for r in results} == {"ya29.shared"}
        assert len(endpoint.requests) == 1

    async def test_coroutines_with_other_keys_ask_each(self, vissuer: MockIssuer) -> None:
        endpoint = Endpoint(vissuer, [RELEASED, RELEASED])
        client = tokens(vissuer)
        await asyncio.gather(client.aget(**REQUEST), client.aget(**{**REQUEST, "connection": "slack"}))
        assert len(endpoint.requests) == 2

    async def test_coroutines_share_a_refusal(self, vissuer: MockIssuer) -> None:
        endpoint = Endpoint(vissuer, [DENIED, RELEASED])
        client = tokens(vissuer)
        results = await asyncio.gather(*(client.aget(**REQUEST) for _ in range(3)), return_exceptions=True)
        assert all(isinstance(r, TokenEndpointError) for r in results)
        assert len(endpoint.requests) == 1
        assert (await client.aget(**REQUEST)).access_token == "ya29.shared"


class TestTheCache:
    def test_at_most_a_thousand_releases_the_oldest_dropped_first(
        self, vissuer: MockIssuer, frozen: Clock, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from pontive import provider_tokens

        monkeypatch.setattr(provider_tokens, "CACHE_MAX_ENTRIES", 3)
        endpoint = Endpoint(vissuer, [RELEASED] * 5)
        client = tokens(vissuer)
        for connection in ("a", "b", "c", "d"):
            client.get(**{**REQUEST, "connection": connection})
        assert len(endpoint.requests) == 4
        client.get(**{**REQUEST, "connection": "d"})  # kept
        client.get(**{**REQUEST, "connection": "b"})  # kept
        assert len(endpoint.requests) == 4
        client.get(**{**REQUEST, "connection": "a"})  # the oldest, dropped
        assert len(endpoint.requests) == 5

    def test_an_expired_release_is_dropped_before_a_live_one(
        self, vissuer: MockIssuer, frozen: Clock, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from pontive import provider_tokens

        monkeypatch.setattr(provider_tokens, "CACHE_MAX_ENTRIES", 2)
        short = {**RELEASED, "body": {**RELEASED["body"], "expires_in": 90}}
        endpoint = Endpoint(vissuer, [short, RELEASED, RELEASED])
        client = tokens(vissuer)
        client.get(**{**REQUEST, "connection": "short"})  # kept 30 seconds
        frozen.at += 10
        client.get(**{**REQUEST, "connection": "long"})
        frozen.at += 30
        client.get(**{**REQUEST, "connection": "new"})  # the short one expired: dropped, not the long one
        client.get(**{**REQUEST, "connection": "long"})
        assert len(endpoint.requests) == 3


class TestCredentials:
    def test_configuration(self) -> None:
        with pytest.raises(ConfigurationError):
            ProviderTokens(issuer="", client_id="agt_1", client_secret="s")
        with pytest.raises(ConfigurationError):
            ProviderTokens(issuer=ISSUER, client_id="", client_secret="s")
        with pytest.raises(ConfigurationError):
            ProviderTokens(issuer=ISSUER, client_id="agt_1")
        with pytest.raises(ConfigurationError):
            ProviderTokens(issuer=ISSUER, client_id="agt_1", client_secret="s", client_assertion="a")

    def test_the_repr_never_shows_the_secret(self, vissuer: MockIssuer) -> None:
        client = tokens(vissuer)
        assert "agent-secret" not in repr(client) and "agent-secret" not in str(client)
        assert repr(client) == f"ProviderTokens(issuer={ISSUER!r}, client_id='agt_calendar')"

    async def test_a_client_assertion_is_fresh_per_request(self, vissuer: MockIssuer) -> None:
        endpoint = Endpoint(vissuer, [RELEASED, RELEASED])
        made = iter(["assertion-1", "assertion-2"])

        async def assertion() -> str:
            return next(made)

        client = tokens(vissuer, client_secret=None, client_assertion=assertion)
        await client.aget(**REQUEST)
        await client.aget(**{**REQUEST, "connection": "slack"})
        forms = [form_of(r) for r in endpoint.requests]
        assert [f["client_assertion"] for f in forms] == ["assertion-1", "assertion-2"]
        assert {f["client_assertion_type"] for f in forms} == {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"}
        assert all("authorization" not in r.headers for r in endpoint.requests)

    def test_an_async_assertion_needs_aget(self, vissuer: MockIssuer) -> None:
        async def assertion() -> str:
            return "a"

        Endpoint(vissuer, [RELEASED])
        with pytest.raises(ConfigurationError, match="aget"):
            tokens(vissuer, client_secret=None, client_assertion=assertion).get(**REQUEST)

    def test_scopes_as_one_string_is_refused(self, vissuer: MockIssuer) -> None:
        with pytest.raises(ValueError, match="list of scopes"):
            tokens(vissuer).get(**{**REQUEST, "scopes": "calendar"})


class TestNeverLogged:
    @pytest.mark.parametrize("mode", ["sync", "async"])
    async def test_no_token_or_secret_reaches_a_log(
        self, mode: str, vissuer: MockIssuer, caplog: pytest.LogCaptureFixture
    ) -> None:
        caplog.set_level(logging.DEBUG)
        interaction = next(v for v in VECTORS["vectors"] if v.get("throws", {}).get("type") == "interaction_required")
        Endpoint(vissuer, [RELEASED, interaction["answer"]])
        client = tokens(vissuer)
        released = await get(client, mode, REQUEST)
        with pytest.raises(InteractionRequiredError):
            await get(client, mode, {**REQUEST, "connection": "other"})
        logging.getLogger("test").info("released %r from %r", released, client)
        for secret in ("ya29.shared", "agent-secret", REQUEST["subject_token"]):
            assert secret not in caplog.text


def test_a_checks_denial_is_an_approval_denied_error() -> None:
    answer = {"decision": False, "context": {"reason": "approval_denied", "approval_request": {"id": "apr_1"}}}
    err = approval_error_of(answer, "invoice_pay")
    assert isinstance(err, ApprovalDeniedError) and err.reason == "approval_denied" and err.request_id == "apr_1"
    pending = {"decision": False, "context": {"reason": "approval_required"}}
    assert type(approval_error_of(pending, "invoice_pay")) is ApprovalRequiredError
