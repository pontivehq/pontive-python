"""
Usage attribution: ``client.usage`` and ``client.entitlements``, sync and
async (pontive-spec 33, *SDK*; 53 §5.2, §8).
"""

from __future__ import annotations

import asyncio
import json
import threading
import time
from collections.abc import Callable, Iterator
from datetime import datetime, timezone
from decimal import Decimal
from typing import Any
from urllib.parse import parse_qs

import httpx
import pytest

from pontive import BearerError, Principal, PrincipalActor, ResourceServer, ThirdPartyClient
from pontive.management import (
    AsyncPontive,
    ConsumeBusyError,
    CustomerUnresolvedError,
    NotFoundError,
    PermissionDeniedError,
    Pontive,
    RateLimitError,
    UsageDeliveryError,
    _usage,
    actor_limit_reached,
    metered_limit,
)
from tests.conftest import Clock
from tests.issuer import ISSUER, RESOURCE, MockIssuer

# pontive-spec 33-metering.md, API Surface, SDK, Shared vectors: the block as it stands, shared with
# @pontive/server and pontive-go, so the three SDKs map a verified token identically.
SHARED_VECTORS = r"""
{
  "vectors": [
    {
      "name": "a user's token from a first-party app is the user, billed to its organization",
      "row": 1,
      "claims": {"sub": "user_alice", "client_id": "app_web", "org_id": "org_acme"},
      "options": {},
      "attribution": {"actor": {"type": "user", "id": "user_alice"}, "on_behalf_of": null, "third_party_client_id": null, "via": null},
      "customer": "org"
    },
    {
      "name": "a user's token with no organization, a b2c user's while it is suspended, bills the Customer the caller names",
      "row": 1,
      "claims": {"sub": "user_bob", "client_id": "app_web"},
      "options": {"customer_id": "cus_globex"},
      "attribution": {"actor": {"type": "user", "id": "user_bob"}, "on_behalf_of": null, "third_party_client_id": null, "via": null},
      "customer": "option"
    },
    {
      "name": "a user's token from a third-party client names the client's app_ id, never its CIMD URL",
      "row": 2,
      "claims": {"sub": "user_alice", "client_id": "https://client.example.com/oauth/metadata.json", "org_id": "org_acme", "third_party_client": {"id": "app_mcpclient", "origin": "cimd"}},
      "options": {},
      "attribution": {"actor": {"type": "user", "id": "user_alice"}, "on_behalf_of": null, "third_party_client_id": "app_mcpclient", "via": null},
      "customer": "org"
    },
    {
      "name": "a b2b third-party token the client profile keeps out of organizations is unresolved",
      "row": 2,
      "claims": {"sub": "user_alice", "client_id": "app_dcrclient", "third_party_client": {"id": "app_dcrclient", "origin": "dcr"}},
      "options": {},
      "attribution": {"actor": {"type": "user", "id": "user_alice"}, "on_behalf_of": null, "third_party_client_id": "app_dcrclient", "via": null},
      "customer": "unresolved"
    },
    {
      "name": "an agent's own token is the agent and its running copy; outside any organization it bills the Customer the caller names",
      "row": 3,
      "claims": {"sub": "agt_research", "client_id": "agt_research", "agent_instance": "pod-7f3"},
      "options": {"customer_id": "cus_globex"},
      "attribution": {"actor": {"type": "agent", "id": "agt_research", "instance": "pod-7f3"}, "on_behalf_of": null, "third_party_client_id": null, "via": null},
      "customer": "option"
    },
    {
      "name": "an agent's own token with no running copy names no instance; in an organization it bills the organization",
      "row": 3,
      "claims": {"sub": "agt_research", "client_id": "agt_research", "org_id": "org_acme"},
      "options": {},
      "attribution": {"actor": {"type": "agent", "id": "agt_research"}, "on_behalf_of": null, "third_party_client_id": null, "via": null},
      "customer": "org"
    },
    {
      "name": "an explicit customerId wins over the token's organization; the attribution still comes from the token",
      "row": 1,
      "claims": {"sub": "user_alice", "client_id": "app_web", "org_id": "org_acme"},
      "options": {"customer_id": "cus_globex"},
      "attribution": {"actor": {"type": "user", "id": "user_alice"}, "on_behalf_of": null, "third_party_client_id": null, "via": null},
      "customer": "option"
    },
    {
      "name": "a token delegated to an agent is the agent with act's running copy, never a top-level one, on behalf of the user",
      "row": 4,
      "claims": {"sub": "user_alice", "client_id": "agt_research", "org_id": "org_acme", "agent_instance": "ignored", "act": {"sub": "agt_research", "agent_instance": "pod-7f3"}},
      "options": {},
      "attribution": {"actor": {"type": "agent", "id": "agt_research", "instance": "pod-7f3"}, "on_behalf_of": {"type": "user", "id": "user_alice"}, "third_party_client_id": null, "via": null},
      "customer": "org"
    },
    {
      "name": "a token delegated to an agent names no third-party client, even when it carries the claim",
      "row": 4,
      "claims": {"sub": "user_alice", "client_id": "agt_research", "org_id": "org_acme", "third_party_client": {"id": "app_mcpclient", "origin": "cimd"}, "act": {"sub": "agt_research"}},
      "options": {},
      "attribution": {"actor": {"type": "agent", "id": "agt_research"}, "on_behalf_of": {"type": "user", "id": "user_alice"}, "third_party_client_id": null, "via": null},
      "customer": "org"
    },
    {
      "name": "a call a service account relayed is the user via the service account, through the third-party client the exchange copied",
      "row": 5,
      "claims": {"sub": "user_alice", "client_id": "sa_backend", "org_id": "org_acme", "act": {"sub": "sa_backend"}, "third_party_client": {"id": "app_mcpclient", "origin": "cimd"}},
      "options": {},
      "attribution": {"actor": {"type": "user", "id": "user_alice"}, "on_behalf_of": null, "third_party_client_id": "app_mcpclient", "via": {"type": "service_account", "id": "sa_backend"}},
      "customer": "org"
    },
    {
      "name": "a relayed call from a first-party app names no client; with no organization it is unresolved",
      "row": 5,
      "claims": {"sub": "user_alice", "client_id": "sa_backend", "act": {"sub": "sa_backend"}},
      "options": {},
      "attribution": {"actor": {"type": "user", "id": "user_alice"}, "on_behalf_of": null, "third_party_client_id": null, "via": {"type": "service_account", "id": "sa_backend"}},
      "customer": "unresolved"
    },
    {
      "name": "a service account's own token is the service account; with no organization and no customerId it is unresolved",
      "row": 6,
      "claims": {"sub": "sa_backend", "client_id": "sa_backend"},
      "options": {},
      "attribution": {"actor": {"type": "service_account", "id": "sa_backend"}, "on_behalf_of": null, "third_party_client_id": null, "via": null},
      "customer": "unresolved"
    },
    {
      "name": "a subject the table does not know is sent unattributed",
      "row": null,
      "claims": {"sub": "usr_legacy", "client_id": "app_web", "org_id": "org_acme"},
      "options": {},
      "attribution": {"actor": null, "on_behalf_of": null, "third_party_client_id": null, "via": null},
      "customer": "org"
    },
    {
      "name": "an actor the table does not know is sent unattributed",
      "row": null,
      "claims": {"sub": "user_alice", "client_id": "app_x", "org_id": "org_acme", "act": {"sub": "app_x"}},
      "options": {},
      "attribution": {"actor": null, "on_behalf_of": null, "third_party_client_id": null, "via": null},
      "customer": "org"
    }
  ]
}
"""

VECTORS: list[dict[str, Any]] = json.loads(SHARED_VECTORS)["vectors"]
ATTRIBUTION_KEYS = ("actor", "on_behalf_of", "third_party_client_id", "via")

KEY = "pontive_sk_sandbox_us_abcdefghijklmnopqrstuvwxyz012345"
API = "https://api.test.example"
AUTHZ = "https://authz.test.example"
INGEST = "https://ingest.test.example"


def reply(status: int, body: Any = None, headers: dict[str, str] | None = None) -> httpx.Response:
    return httpx.Response(status, json=body, headers=headers) if body is not None else httpx.Response(status)


def accepted(request: httpx.Request, _: int) -> httpx.Response:
    return reply(202, {"object": "ingest_result", "accepted": len(json.loads(request.content)), "results": []})


class FakePontive:
    """The authz and ingest hosts: the Customer lookup, check, consume and ingest."""

    def __init__(self, customers: dict[str, str] | None = None) -> None:
        self.customers = {"org_acme": "cus_acme"} if customers is None else customers
        self.calls: list[httpx.Request] = []
        self.ingest: Callable[[httpx.Request, int], httpx.Response] = accepted
        self.consume: Callable[[httpx.Request, int], httpx.Response] = lambda r, n: reply(
            200, {"object": "entitlement_consumption", "allowed": True, "event_id": "usage_1", "warnings": []}
        )
        self.check: Callable[[httpx.Request, int], httpx.Response] = lambda r, n: reply(
            200, {"object": "entitlement_check", "allowed": True, "warnings": []}
        )
        self.lookup_error: httpx.Response | None = None
        self.sleeps: list[float] = []
        self.errors: list[UsageDeliveryError] = []
        self._lock = threading.Lock()

    def __call__(self, request: httpx.Request) -> httpx.Response:
        with self._lock:
            self.calls.append(request)
        url = str(request.url).split("?")[0]
        if url == f"{AUTHZ}/v1/entitlements/customer":
            if self.lookup_error is not None:
                return self.lookup_error
            query = parse_qs(request.url.query.decode())
            assert query["subject_type"] == ["organization"]
            customer = self.customers.get(query["subject_id"][0])
            if customer is None:
                return reply(404, {"error": {"type": "not_found", "code": "customer_not_found", "message": "none"}})
            return reply(200, {"object": "entitlement_customer", "customer_id": customer, "status": "active"})
        if url == f"{INGEST}/v1/usage/events":
            return self.ingest(request, len(self.to("/v1/usage/events")))
        if url == f"{AUTHZ}/v1/entitlements/consume":
            return self.no_customer(request) or self.consume(request, len(self.to("/v1/entitlements/consume")))
        if url == f"{AUTHZ}/v1/entitlements/check":
            return self.no_customer(request) or self.check(request, len(self.to("/v1/entitlements/check")))
        return reply(404, {"error": {"code": "not_found"}})

    def no_customer(self, request: httpx.Request) -> httpx.Response | None:
        """Billing resolving a check's or a consume's subject: an organization with no Customer is not found."""
        subject = json.loads(request.content).get("subject")
        if subject is None or subject["id"] in self.customers:
            return None
        return reply(404, {"error": {"type": "not_found", "code": "customer_not_found", "message": "none"}})

    def to(self, path: str) -> list[httpx.Request]:
        with self._lock:
            return [r for r in self.calls if r.url.path == path]

    def lookups(self) -> list[str]:
        return [parse_qs(r.url.query.decode())["subject_id"][0] for r in self.to("/v1/entitlements/customer")]

    def batches(self) -> list[list[dict[str, Any]]]:
        return [json.loads(r.content) for r in self.to("/v1/usage/events")]

    def events(self) -> list[dict[str, Any]]:
        return [e for batch in self.batches() for e in batch]

    def body(self, path: str) -> dict[str, Any]:
        (request,) = self.to(path)
        return json.loads(request.content)  # type: ignore[no-any-return]

    def sync_client(self) -> Pontive:
        client = Pontive(
            secret_key=KEY,
            management_url=API,
            env={},
            http_client=httpx.Client(transport=httpx.MockTransport(self)),
            on_usage_error=self.errors.append,
        )
        client._core.config.sleep = self.sleeps.append
        return client

    def async_client(self) -> AsyncPontive:
        async def sleep(seconds: float) -> None:
            self.sleeps.append(seconds)

        client = AsyncPontive(
            secret_key=KEY,
            management_url=API,
            env={},
            http_client=httpx.AsyncClient(transport=httpx.MockTransport(self)),
            on_usage_error=self.errors.append,
        )
        client._core.config.async_sleep = sleep
        return client


@pytest.fixture(autouse=True)
def _isolated() -> Iterator[None]:
    # Batchers other tests left behind are no business of this one, nor of the interpreter's exit.
    _usage._live.clear()
    yield
    _usage._live.clear()


@pytest.fixture
def api() -> FakePontive:
    return FakePontive()


@pytest.fixture
def slow_timer(monkeypatch: pytest.MonkeyPatch) -> None:
    """Batches wait a minute for the timer, so only the size limit, a flush or exit sends them."""
    monkeypatch.setattr(_usage, "FLUSH_INTERVAL", 60.0)


def wait_for(condition: Callable[[], bool], seconds: float = 5.0) -> None:
    deadline = time.monotonic() + seconds
    while not condition():
        if time.monotonic() > deadline:
            raise AssertionError("timed out")
        time.sleep(0.005)


async def await_for(condition: Callable[[], bool], seconds: float = 5.0) -> None:
    deadline = time.monotonic() + seconds
    while not condition():
        if time.monotonic() > deadline:
            raise AssertionError("timed out")
        await asyncio.sleep(0.005)


def principal_of(issuer: MockIssuer, claims: dict[str, Any]) -> Principal:
    """
    The principal the resource-server middleware builds from a token carrying ``claims``. The middleware
    refuses a subject or an actor that is not a user, service account or agent as ``invalid_token``, so a
    token outside 33's table reaches ``from_token`` only as a principal built some other way: those two
    vectors' principals are built from the claims directly.
    """
    rs = ResourceServer(issuer=ISSUER, resource=RESOURCE, **issuer.clients())
    known = claims["sub"].split("_")[0] in ("user", "agt", "sa")
    act = claims.get("act")
    if known and (act is None or act["sub"].split("_")[0] in ("agt", "sa")):
        return rs.verify_token(issuer.access_token(**claims))
    with pytest.raises(BearerError) as refused:
        rs.verify_token(issuer.access_token(**claims))
    assert refused.value.code == "invalid_token"
    tpc = claims.get("third_party_client")
    return Principal(
        sub=claims["sub"],
        # kind is the middleware's reading of a prefix it does not know; from_token reads the ids' prefixes.
        kind="user",
        client_id=claims["client_id"],
        roles=(),
        permissions=(),
        scopes=(),
        token="",
        claims=claims,
        actor=PrincipalActor(act["sub"], "service_account", act.get("agent_instance")) if act else None,
        org_id=claims.get("org_id"),
        agent_instance=claims.get("agent_instance"),
        third_party_client=ThirdPartyClient(tpc["id"], tpc["origin"]) if tpc else None,
    )


def expected_attribution(vector: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in vector["attribution"].items() if v is not None}


def sent_attribution(body: dict[str, Any]) -> dict[str, Any]:
    return {k: body[k] for k in ATTRIBUTION_KEYS if k in body}


def expected_customer(vector: dict[str, Any]) -> str | None:
    """Who pays: the organization's Customer, the caller's customer_id, or nobody (customer_unresolved)."""
    option: str | None = vector["options"].get("customer_id")
    return {"org": "cus_acme", "option": option, "unresolved": None}[vector["customer"]]


def expected_payer(vector: dict[str, Any]) -> dict[str, Any]:
    """
    Who pays, as a check or a consume names it: the caller's customer_id, else the token's organization as
    the subject billing resolves inside the call, with no lookup of the SDK's (pontive-spec 56 §5.7).
    """
    if vector["customer"] == "option":
        return {"customer_id": vector["options"]["customer_id"]}
    return {"subject": {"type": "organization", "id": vector["claims"]["org_id"]}}


def sent_payer(body: dict[str, Any]) -> dict[str, Any]:
    return {k: body[k] for k in ("customer_id", "subject") if k in body}


# --- the shared vectors ---------------------------------------------------------------


def test_the_vectors_cover_every_row_of_the_table() -> None:
    assert len(VECTORS) == 14
    assert {v["row"] for v in VECTORS} == {1, 2, 3, 4, 5, 6, None}
    assert {v["customer"] for v in VECTORS} == {"org", "option", "unresolved"}
    assert all(set(v["attribution"]) == set(ATTRIBUTION_KEYS) for v in VECTORS)


@pytest.mark.parametrize("vector", VECTORS, ids=[v["name"] for v in VECTORS])
def test_shared_vector(vector: dict[str, Any], issuer: MockIssuer, api: FakePontive, slow_timer: None) -> None:
    principal = principal_of(issuer, vector["claims"])
    client = api.sync_client()
    option = vector["options"].get("customer_id")
    usage = client.usage.from_token(principal, customer_id=option)
    entitlements = client.entitlements.from_token(principal, customer_id=option)
    assert dict(usage.attribution) == expected_attribution(vector)
    assert dict(entitlements.attribution) == expected_attribution(vector)

    customer = expected_customer(vector)
    if customer is None:
        for call in (
            lambda: usage.track(transaction_id="tx_1", event_type="llm_completion"),
            lambda: entitlements.check("ai_credits"),
            lambda: entitlements.consume("ai_credits", transaction_id="tx_2"),
            usage.resolve_customer,
        ):
            with pytest.raises(CustomerUnresolvedError) as err:
                call()
            assert err.value.code == "customer_unresolved"
        client.close()
        assert api.calls == []  # nothing sent, nothing looked up: none of these tokens names an organization
        return

    assert usage.resolve_customer() == customer
    usage.track(transaction_id="tx_1", event_type="llm_completion", properties={"model": "gpt-5"})
    check = entitlements.check("ai_credits", quantity=2)
    consume = entitlements.consume("ai_credits", transaction_id="tx_2", quantity=2)
    client.close()

    assert check["warnings"] == []
    assert consume["warnings"] == []
    (event,) = api.events()
    assert event["customer_id"] == customer
    for body in (event, api.body("/v1/entitlements/check"), api.body("/v1/entitlements/consume")):
        assert sent_attribution(body) == expected_attribution(vector)
    for body in (api.body("/v1/entitlements/check"), api.body("/v1/entitlements/consume")):
        assert sent_payer(body) == expected_payer(vector)
    # Only track looks the token's organization up, since ingest takes a customer_id alone; never when the
    # caller names the Customer.
    assert api.lookups() == (["org_acme"] if vector["customer"] == "org" else [])


@pytest.mark.parametrize("vector", VECTORS, ids=[v["name"] for v in VECTORS])
async def test_shared_vector_async(
    vector: dict[str, Any], issuer: MockIssuer, api: FakePontive, slow_timer: None
) -> None:
    principal = principal_of(issuer, vector["claims"])
    client = api.async_client()
    option = vector["options"].get("customer_id")
    usage = client.usage.from_token(principal, customer_id=option)
    entitlements = client.entitlements.from_token(principal, customer_id=option)
    assert dict(usage.attribution) == expected_attribution(vector)
    assert dict(entitlements.attribution) == expected_attribution(vector)

    customer = expected_customer(vector)
    if customer is None:
        with pytest.raises(CustomerUnresolvedError):
            await usage.track(transaction_id="tx_1", event_type="llm_completion")
        with pytest.raises(CustomerUnresolvedError):
            await entitlements.check("ai_credits")
        with pytest.raises(CustomerUnresolvedError):
            await entitlements.consume("ai_credits", transaction_id="tx_2")
        await client.close()
        assert api.calls == []
        return

    assert await usage.resolve_customer() == customer
    await usage.track(transaction_id="tx_1", event_type="llm_completion")
    await entitlements.check("ai_credits")
    await entitlements.consume("ai_credits", transaction_id="tx_2")
    await client.close()

    (event,) = api.events()
    assert event["customer_id"] == customer
    for body in (event, api.body("/v1/entitlements/check"), api.body("/v1/entitlements/consume")):
        assert sent_attribution(body) == expected_attribution(vector)
    for body in (api.body("/v1/entitlements/check"), api.body("/v1/entitlements/consume")):
        assert sent_payer(body) == expected_payer(vector)
    assert api.lookups() == (["org_acme"] if vector["customer"] == "org" else [])


# --- the principal ----------------------------------------------------------------------


def test_from_token_takes_a_verified_principal_never_a_raw_token(api: FakePontive) -> None:
    client = api.sync_client()
    with pytest.raises(TypeError, match="Principal"):
        client.usage.from_token("eyJ...")  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="Principal"):
        client.entitlements.from_token({"sub": "user_1"})  # type: ignore[arg-type]


def test_a_relayed_tokens_third_party_client_reaches_the_principal(issuer: MockIssuer) -> None:
    rs = ResourceServer(issuer=ISSUER, resource=RESOURCE, **issuer.clients())
    claim = {"id": "app_mcpclient", "origin": "cimd"}
    relayed = rs.verify_token(issuer.access_token(act={"sub": "sa_backend"}, third_party_client=claim))
    assert relayed.third_party_client == ThirdPartyClient("app_mcpclient", "cimd")


# --- who pays -------------------------------------------------------------------------------


def test_the_lookup_is_cached(issuer: MockIssuer, api: FakePontive, clock: Clock, slow_timer: None) -> None:
    api.customers = {"org_acme": "cus_acme"}
    client = api.sync_client()
    alice = principal_of(issuer, {"sub": "user_alice", "org_id": "org_acme"})
    bob = principal_of(issuer, {"sub": "user_bob", "org_id": "org_acme"})
    client.usage.from_token(alice).track(transaction_id="tx_1", event_type="api_call")
    client.usage.from_token(bob).track(transaction_id="tx_2", event_type="api_call")
    client.entitlements.from_token(bob).check("ai_credits")
    assert api.lookups() == ["org_acme"]
    clock.advance(_usage.CUSTOMER_TTL + 1)
    client.usage.from_token(alice).track(transaction_id="tx_3", event_type="api_call")
    assert api.lookups() == ["org_acme", "org_acme"]
    client.close()
    assert [e["customer_id"] for e in api.events()] == ["cus_acme"] * 3


def test_customer_not_found_is_customer_unresolved_and_kept_briefly(
    issuer: MockIssuer, api: FakePontive, clock: Clock, slow_timer: None
) -> None:
    api.customers = {}
    client = api.sync_client()
    usage = client.usage.from_token(principal_of(issuer, {"sub": "user_alice", "org_id": "org_new"}))
    for _ in range(2):
        with pytest.raises(CustomerUnresolvedError) as err:
            usage.track(transaction_id="tx_1", event_type="api_call")
        assert err.value.org_id == "org_new"
        assert "create it or pass customer_id" in str(err.value)
    assert api.lookups() == ["org_new"]
    # The Customer is created: it is found once the miss has aged out.
    api.customers["org_new"] = "cus_new"
    clock.advance(_usage.NO_CUSTOMER_TTL + 1)
    usage.track(transaction_id="tx_1", event_type="api_call")
    client.close()
    assert api.lookups() == ["org_new", "org_new"]
    assert [e["customer_id"] for e in api.events()] == ["cus_new"]


def test_another_lookup_refusal_is_raised(issuer: MockIssuer, api: FakePontive) -> None:
    api.lookup_error = reply(403, {"error": {"type": "authorization_error", "code": "permission_denied"}})
    client = api.sync_client()
    usage = client.usage.from_token(principal_of(issuer, {"sub": "user_alice", "org_id": "org_acme"}))
    with pytest.raises(PermissionDeniedError):
        usage.track(transaction_id="tx_1", event_type="api_call")
    assert api.to("/v1/usage/events") == []


def test_check_and_consume_name_the_organization_and_look_nothing_up(issuer: MockIssuer, api: FakePontive) -> None:
    client = api.sync_client()
    credits = client.entitlements.from_token(principal_of(issuer, {"sub": "user_alice", "org_id": "org_acme"}))
    credits.check("ai_credits")
    credits.consume("ai_credits", transaction_id="tx_1")
    assert api.lookups() == []
    for path in ("/v1/entitlements/check", "/v1/entitlements/consume"):
        body = api.body(path)
        assert body["subject"] == {"type": "organization", "id": "org_acme"}
        assert "customer_id" not in body


def test_an_organization_with_no_customer_is_customer_unresolved(issuer: MockIssuer, api: FakePontive) -> None:
    api.customers = {}
    client = api.sync_client()
    credits = client.entitlements.from_token(principal_of(issuer, {"sub": "user_alice", "org_id": "org_new"}))
    with pytest.raises(CustomerUnresolvedError) as err:
        credits.consume("ai_credits", transaction_id="tx_1")
    assert err.value.org_id == "org_new"
    assert isinstance(err.value.__cause__, NotFoundError)
    with pytest.raises(CustomerUnresolvedError):
        credits.check("ai_credits")
    assert api.lookups() == []


async def test_an_organization_with_no_customer_is_customer_unresolved_async(
    issuer: MockIssuer, api: FakePontive
) -> None:
    api.customers = {}
    client = api.async_client()
    credits = client.entitlements.from_token(principal_of(issuer, {"sub": "user_alice", "org_id": "org_new"}))
    with pytest.raises(CustomerUnresolvedError):
        await credits.consume("ai_credits", transaction_id="tx_1")
    with pytest.raises(CustomerUnresolvedError):
        await credits.check("ai_credits")
    assert api.lookups() == []


async def test_the_lookup_is_cached_async(issuer: MockIssuer, api: FakePontive, clock: Clock) -> None:
    api.customers = {"org_acme": "cus_acme"}
    client = api.async_client()
    alice = principal_of(issuer, {"sub": "user_alice", "org_id": "org_acme"})
    await client.usage.from_token(alice).track(transaction_id="tx_1", event_type="api_call")
    await client.usage.from_token(alice).track(transaction_id="tx_2", event_type="api_call")
    assert api.lookups() == ["org_acme"]
    clock.advance(_usage.CUSTOMER_TTL + 1)
    await client.usage.from_token(alice).track(transaction_id="tx_3", event_type="api_call")
    assert api.lookups() == ["org_acme", "org_acme"]
    api.customers = {}
    with pytest.raises(CustomerUnresolvedError):
        await client.usage.from_token(principal_of(issuer, {"sub": "user_bob", "org_id": "org_x"})).track(
            transaction_id="tx_4", event_type="api_call"
        )
    await client.close()


# --- track: batching, flushing, retries ---------------------------------------------------------


def test_track_sends_the_event_as_built(api: FakePontive, slow_timer: None) -> None:
    client = api.sync_client()
    at = datetime(2026, 12, 15, 9, 41, 7, 250000, tzinfo=timezone.utc)
    client.usage.track(
        transaction_id="req_1",
        customer_id="cus_1",
        event_type="llm_completion",
        timestamp=at,
        properties={"model": "gpt-5", "input_tokens": 1830},
    )
    client.usage.track(transaction_id="req_2", customer_id="cus_1", event_type="llm_completion")
    client.usage.flush()
    first, second = api.events()
    assert first == {
        "transaction_id": "req_1",
        "customer_id": "cus_1",
        "event_type": "llm_completion",
        "timestamp": "2026-12-15T09:41:07.250Z",
        "properties": {"model": "gpt-5", "input_tokens": 1830},
    }
    assert second["timestamp"].endswith("Z")
    assert "properties" not in second
    assert sent_attribution(second) == {}
    assert api.to("/v1/usage/events")[0].headers["authorization"] == f"Bearer {KEY}"


def test_track_never_makes_up_a_transaction_id(issuer: MockIssuer, api: FakePontive) -> None:
    client = api.sync_client()
    with pytest.raises(ValueError, match="transaction_id"):
        client.usage.track(transaction_id="", customer_id="cus_1", event_type="api_call")
    with pytest.raises(ValueError, match="customer_id"):
        client.usage.track(transaction_id="tx_1", customer_id="", event_type="api_call")
    usage = client.usage.from_token(principal_of(issuer, {"sub": "user_alice", "org_id": "org_acme"}))
    with pytest.raises(ValueError, match="transaction_id"):
        usage.track(transaction_id="", event_type="api_call")
    with pytest.raises(ValueError, match="event_type"):
        usage.track(transaction_id="tx_1", event_type="")
    with pytest.raises(ValueError, match="transaction_id"):
        client.entitlements.from_token(principal_of(issuer, {"sub": "user_alice"})).consume("f", transaction_id="")
    client.close()
    assert api.calls == []  # refused before the lookup


def test_500_events_go_at_once(api: FakePontive, slow_timer: None) -> None:
    client = api.sync_client()
    for i in range(500):
        client.usage.track(transaction_id=f"tx_{i}", customer_id="cus_1", event_type="api_call")
    wait_for(lambda: len(api.batches()) == 1)  # not waiting the minute
    assert [e["transaction_id"] for e in api.batches()[0]] == [f"tx_{i}" for i in range(500)]


def test_a_batch_never_holds_more_than_500(api: FakePontive, slow_timer: None) -> None:
    client = api.sync_client()
    for i in range(1201):
        client.usage.track(transaction_id=f"tx_{i}", customer_id="cus_1", event_type="api_call")
    client.usage.flush()
    batches = api.batches()
    assert all(len(b) <= 500 for b in batches)
    assert sorted(len(b) for b in batches)[-2:] == [500, 500]
    assert sorted(e["transaction_id"] for e in api.events()) == sorted(f"tx_{i}" for i in range(1201))


def test_events_go_a_second_after_the_first(api: FakePontive, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_usage, "FLUSH_INTERVAL", 0.05)
    client = api.sync_client()
    started = time.monotonic()
    client.usage.track(transaction_id="tx_1", customer_id="cus_1", event_type="api_call")
    client.usage.track(transaction_id="tx_2", customer_id="cus_1", event_type="api_call")
    wait_for(lambda: len(api.batches()) == 1)
    assert time.monotonic() - started >= 0.05
    assert [e["transaction_id"] for e in api.batches()[0]] == ["tx_1", "tx_2"]
    # The worker ends with the queue, and the next event starts another.
    client.usage.track(transaction_id="tx_3", customer_id="cus_1", event_type="api_call")
    wait_for(lambda: len(api.batches()) == 2)


def test_close_and_exit_send_what_is_queued(api: FakePontive, slow_timer: None) -> None:
    client = api.sync_client()
    client.usage.track(transaction_id="tx_1", customer_id="cus_1", event_type="api_call")
    client.close()
    assert [e["transaction_id"] for e in api.events()] == ["tx_1"]

    with api.sync_client() as scoped:
        scoped.usage.track(transaction_id="tx_2", customer_id="cus_1", event_type="api_call")
    assert [e["transaction_id"] for e in api.events()] == ["tx_1", "tx_2"]

    # The client stays usable after close, and interpreter exit sends what is left.
    client.usage.track(transaction_id="tx_3", customer_id="cus_1", event_type="api_call")
    _usage._flush_at_exit()
    assert [e["transaction_id"] for e in api.events()] == ["tx_1", "tx_2", "tx_3"]


def test_a_batch_is_retried_with_its_transaction_ids(api: FakePontive, slow_timer: None) -> None:
    def flaky(request: httpx.Request, n: int) -> httpx.Response:
        if n == 1:
            return reply(503, {"error": {"code": "service_unavailable"}}, {"retry-after": "3"})
        if n == 2:
            return reply(429, {"error": {"type": "rate_limit_error", "code": "rate_limit_error"}}, {"retry-after": "2"})
        return accepted(request, n)

    api.ingest = flaky
    client = api.sync_client()
    for i in range(3):
        client.usage.track(transaction_id=f"tx_{i}", customer_id="cus_1", event_type="api_call")
    client.usage.flush()
    attempts = api.to("/v1/usage/events")
    assert len(attempts) == 3
    assert len({r.content for r in attempts}) == 1  # the same events, the same transaction ids, byte for byte
    assert len({r.headers["x-idempotency-key"] for r in attempts}) == 1
    assert [e["transaction_id"] for e in json.loads(attempts[0].content)] == ["tx_0", "tx_1", "tx_2"]
    assert api.sleeps == [3.0, 2.0]  # Retry-After honoured
    assert api.errors == []


def test_a_batch_still_failing_is_reported_with_its_events(api: FakePontive, slow_timer: None) -> None:
    api.ingest = lambda r, n: reply(503, {"error": {"code": "service_unavailable"}})
    client = api.sync_client()
    client.usage.track(transaction_id="tx_1", customer_id="cus_1", event_type="api_call")
    client.usage.flush()
    assert len(api.to("/v1/usage/events")) == 1 + _usage.INGEST_RETRIES
    (error,) = api.errors
    assert error.code == "service_unavailable"
    assert [e["transaction_id"] for e in error.events] == ["tx_1"]
    assert error.__cause__ is not None


def test_rejected_events_are_reported(api: FakePontive, slow_timer: None) -> None:
    api.ingest = lambda r, n: reply(
        202,
        {
            "object": "ingest_result",
            "accepted": 1,
            "duplicates": 1,
            "rejected": 1,
            "results": [
                {"index": 0, "status": "duplicate", "id": "usage_1"},
                {"index": 1, "status": "rejected", "code": "customer_not_found", "message": "no such Customer"},
                {
                    "index": 2,
                    "status": "accepted",
                    "id": "usage_3",
                    "warnings": [{"code": "invalid_actor", "property": "via"}],
                },
            ],
        },
    )
    client = api.sync_client()
    for i in range(3):
        client.usage.track(transaction_id=f"tx_{i}", customer_id="cus_1", event_type="api_call")
    client.usage.flush()
    (error,) = api.errors
    assert error.code == "customer_not_found"
    assert [e["transaction_id"] for e in error.events] == ["tx_1"]
    assert "1 usage event not stored: customer_not_found: no such Customer" in str(error)


def test_a_handler_may_track_and_flush(api: FakePontive, slow_timer: None) -> None:
    rejected = {"results": [{"index": 0, "status": "rejected", "code": "time_machine_ending", "message": "later"}]}
    api.ingest = lambda r, n: reply(202, rejected) if n == 1 else accepted(r, n)
    resent: list[str] = []
    returned = threading.Event()

    def resend(error: UsageDeliveryError) -> None:
        # Runs on the worker thread, which is sending the batch: a flush must not wait for that batch.
        resent.append(error.events[0]["transaction_id"])
        client.usage.track(**{k: error.events[0][k] for k in ("transaction_id", "customer_id", "event_type")})
        client.usage.flush()
        returned.set()

    client = Pontive(
        secret_key=KEY,
        management_url=API,
        env={},
        http_client=httpx.Client(transport=httpx.MockTransport(api)),
        on_usage_error=resend,
    )
    for i in range(500):  # the 500th wakes the worker thread
        client.usage.track(transaction_id=f"tx_{i}", customer_id="cus_1", event_type="api_call")
    assert returned.wait(5)
    assert resent == ["tx_0"]
    assert [e["transaction_id"] for e in api.batches()[1]] == ["tx_0"]


def test_without_a_handler_failures_are_logged(
    api: FakePontive, slow_timer: None, warnings_log: pytest.LogCaptureFixture
) -> None:
    api.ingest = lambda r, n: reply(400, {"error": {"code": "batch_too_large", "message": "too large"}})
    client = Pontive(
        secret_key=KEY, management_url=API, env={}, http_client=httpx.Client(transport=httpx.MockTransport(api))
    )
    client.usage.track(transaction_id="tx_1", customer_id="cus_1", event_type="api_call")
    client.usage.flush()
    assert "1 usage event not stored: batch_too_large" in warnings_log.text


def test_events_past_the_limit_are_turned_away(
    api: FakePontive, slow_timer: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(_usage, "MAX_PENDING", 3)
    client = api.sync_client()
    for i in range(4):
        client.usage.track(transaction_id=f"tx_{i}", customer_id="cus_1", event_type="api_call")
    (error,) = api.errors
    assert error.code == "usage_queue_full"
    assert [e["transaction_id"] for e in error.events] == ["tx_3"]
    client.usage.flush()
    assert [e["transaction_id"] for e in api.events()] == ["tx_0", "tx_1", "tx_2"]


# --- check and consume ----------------------------------------------------------------------


def test_consume_busy_is_retried_after_its_retry_after(issuer: MockIssuer, api: FakePontive) -> None:
    api.consume = lambda r, n: (
        reply(429, {"error": {"type": "rate_limit_error", "code": "consume_busy"}}, {"retry-after": "2"})
        if n == 1
        else reply(200, {"object": "entitlement_consumption", "allowed": True, "replayed": False, "warnings": []})
    )
    client = api.sync_client()
    principal = principal_of(issuer, {"sub": "user_alice", "org_id": "org_acme"})
    result = client.entitlements.from_token(principal).consume(
        "ai_credits",
        transaction_id="req_1",
        quantity=Decimal("12.5"),
        event_type="llm_completion",
        properties={"model": "gpt-5"},
    )
    assert result["allowed"] is True
    attempts = api.to("/v1/entitlements/consume")
    assert len(attempts) == 2
    assert attempts[0].content == attempts[1].content
    assert json.loads(attempts[0].content) == {
        "subject": {"type": "organization", "id": "org_acme"},
        "feature": "ai_credits",
        "transaction_id": "req_1",
        "quantity": "12.5",
        "event_type": "llm_completion",
        "properties": {"model": "gpt-5"},
        "actor": {"type": "user", "id": "user_alice"},
    }
    assert api.sleeps == [2.0]


def test_check_answers_its_warnings(issuer: MockIssuer, api: FakePontive) -> None:
    warning = {"code": "invalid_actor", "property": "actor.instance"}
    api.check = lambda r, n: reply(
        200, {"object": "entitlement_check", "allowed": False, "reason": "allowance_exhausted", "warnings": [warning]}
    )
    client = api.sync_client()
    agent = principal_of(issuer, {"sub": "agt_research", "agent_instance": "pod 7", "org_id": "org_acme"})
    result = client.entitlements.from_token(agent).check("ai_credits", quantity=1.5)
    assert (result["allowed"], result.get("reason"), result["warnings"]) == (False, "allowance_exhausted", [warning])
    assert api.body("/v1/entitlements/check") == {
        "subject": {"type": "organization", "id": "org_acme"},
        "feature": "ai_credits",
        "quantity": "1.5",
        "actor": {"type": "agent", "id": "agt_research", "instance": "pod 7"},
    }


def test_consume_busy_after_the_retries_is_consume_busy_error(issuer: MockIssuer, api: FakePontive) -> None:
    api.consume = lambda r, n: reply(
        429, {"error": {"type": "rate_limit_error", "code": "consume_busy"}}, {"retry-after": "3"}
    )
    client = api.sync_client()
    principal = principal_of(issuer, {"sub": "user_alice", "org_id": "org_acme"})
    with pytest.raises(ConsumeBusyError) as busy:
        client.entitlements.from_token(principal).consume("ai_credits", transaction_id="req_1")
    assert isinstance(busy.value, RateLimitError)
    assert (busy.value.status, busy.value.code, busy.value.retry_after) == (429, "consume_busy", 3.0)
    attempts = api.to("/v1/entitlements/consume")
    assert len(attempts) == 3
    assert len({a.content for a in attempts}) == 1
    assert api.sleeps == [3.0, 3.0]


# pontive-spec 39, Actor limits, Decision: on actor_limit_reached a decision's limit is the actor limit
# that refused, the first in the order plan, manual, customer, never the feature's.
REFUSED = {
    "actor_limit_id": "alim_01",
    "source": "customer",
    "target": {"type": "actor", "actor_type": "agent", "actor_id": "agt_research", "per": None},
    "counts": None,
    "measure": {"feature": "ai_credits", "pricing_unit": None},
    "allowance": "100",
    "used": "96",
}
METERED = {
    "allowance": "1000",
    "used": "12",
    "remaining": "988",
    "limit": "hard",
    "overage": "block",
    "meter_id": "mtr_1",
    "period_start": "2026-12-01T00:00:00Z",
    "period_end": "2027-01-01T00:00:00Z",
}


def denial(obj: str) -> dict[str, Any]:
    return {
        "object": obj,
        "allowed": False,
        "value": "1000",
        "reason": "actor_limit_reached",
        "limit": REFUSED,
        "warnings": [],
    }


def test_an_actor_limits_denial_names_the_limit_that_refused(issuer: MockIssuer, api: FakePontive) -> None:
    api.check = lambda r, n: reply(200, denial("entitlement_check"))
    api.consume = lambda r, n: reply(200, {**denial("entitlement_consumption"), "event_id": None, "replayed": False})
    client = api.sync_client()
    delegated = principal_of(issuer, {"sub": "user_alice", "org_id": "org_acme", "act": {"sub": "agt_research"}})
    credits = client.entitlements.from_token(delegated)
    for result in (
        credits.check("ai_credits", quantity=5),
        credits.consume("ai_credits", quantity=5, transaction_id="req_1"),
    ):
        assert result["allowed"] is False
        assert result.get("reason") == "actor_limit_reached"
        refused = actor_limit_reached(result)
        assert refused is not None
        assert (refused["actor_limit_id"], refused["source"], refused["used"]) == ("alim_01", "customer", "96")
        target = refused["target"]
        assert target is not None
        assert target["actor_id"] == "agt_research"
        assert metered_limit(result) is None


def test_any_other_answers_limit_is_the_metered_features(issuer: MockIssuer, api: FakePontive) -> None:
    answers: Iterator[dict[str, Any]] = iter(
        [
            {"allowed": True, "value": "1000", "reason": None, "limit": METERED},
            {
                "allowed": False,
                "value": "1000",
                "reason": "allowance_exhausted",
                "limit": {**METERED, "remaining": "0"},
            },
            {"allowed": True, "value": True, "reason": None, "limit": None},
        ]
    )
    api.check = lambda r, n: reply(200, {"object": "entitlement_check", "warnings": [], **next(answers)})
    client = api.sync_client()
    credits = client.entitlements.from_token(principal_of(issuer, {"sub": "user_alice", "org_id": "org_acme"}))
    allowed, exhausted, flag = (credits.check(f) for f in ("ai_credits", "ai_credits", "sso"))
    assert metered_limit(allowed) == METERED
    assert actor_limit_reached(allowed) is None
    limit = metered_limit(exhausted)
    assert limit is not None and limit["remaining"] == "0"
    assert actor_limit_reached(exhausted) is None
    assert (metered_limit(flag), actor_limit_reached(flag)) == (None, None)


def test_the_generated_check_and_consume_read_alike(api: FakePontive) -> None:
    api.check = lambda r, n: reply(200, denial("entitlement_check"))
    api.consume = lambda r, n: reply(200, {**denial("entitlement_consumption"), "event_id": None, "replayed": False})
    client = api.sync_client()
    checked = client.billing.entitlements.check(
        {"customer_id": "cus_1", "feature": "ai_credits", "actor": {"type": "agent", "id": "agt_research"}}
    )
    consumed = client.billing.entitlements.consume(
        {"customer_id": "cus_1", "feature": "ai_credits", "transaction_id": "t"}
    )
    assert actor_limit_reached(checked) == REFUSED
    assert actor_limit_reached(consumed) == REFUSED


def test_quantities_are_decimal_strings() -> None:
    assert _usage._decimal(12) == "12"
    assert _usage._decimal(1e20) == "100000000000000000000"
    assert _usage._decimal(0.1) == "0.1"
    assert _usage._decimal(Decimal("1E+2")) == "100"
    assert _usage._decimal("0.0000025") == "0.0000025"
    with pytest.raises(ValueError, match="finite"):
        _usage._decimal(float("nan"))
    with pytest.raises(TypeError):
        _usage._decimal(True)


# --- async ---------------------------------------------------------------------------------------


async def test_async_500_events_go_at_once_and_the_rest_on_close(api: FakePontive, slow_timer: None) -> None:
    client = api.async_client()
    for i in range(501):
        await client.usage.track(transaction_id=f"tx_{i}", customer_id="cus_1", event_type="api_call")
    await await_for(lambda: len(api.batches()) == 1)
    assert len(api.batches()[0]) == 500
    await client.close()
    assert [len(b) for b in api.batches()] == [500, 1]


async def test_async_events_go_a_second_after_the_first(api: FakePontive, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_usage, "FLUSH_INTERVAL", 0.05)
    client = api.async_client()
    await client.usage.track(transaction_id="tx_1", customer_id="cus_1", event_type="api_call")
    await client.usage.track(transaction_id="tx_2", customer_id="cus_1", event_type="api_call")
    assert api.batches() == []
    await await_for(lambda: len(api.batches()) == 1)
    assert [e["transaction_id"] for e in api.batches()[0]] == ["tx_1", "tx_2"]


async def test_async_context_manager_flushes(api: FakePontive, slow_timer: None) -> None:
    async with api.async_client() as client:
        await client.usage.track(transaction_id="tx_1", customer_id="cus_1", event_type="api_call")
    assert [e["transaction_id"] for e in api.events()] == ["tx_1"]


async def test_async_a_batch_is_retried_with_its_transaction_ids(api: FakePontive, slow_timer: None) -> None:
    api.ingest = lambda r, n: (
        reply(502, {"error": {"code": "bad_gateway"}}, {"retry-after": "1"}) if n == 1 else accepted(r, n)
    )
    client = api.async_client()
    await client.usage.track(transaction_id="tx_1", customer_id="cus_1", event_type="api_call")
    await client.usage.flush()
    attempts = api.to("/v1/usage/events")
    assert len(attempts) == 2
    assert attempts[0].content == attempts[1].content
    assert api.sleeps == [1.0]
    assert api.errors == []


async def test_async_failures_are_reported(api: FakePontive, slow_timer: None) -> None:
    api.ingest = lambda r, n: reply(
        202, {"results": [{"index": 0, "status": "rejected", "code": "timestamp_too_old", "message": "old"}]}
    )
    client = api.async_client()
    await client.usage.track(
        transaction_id="tx_1", customer_id="cus_1", event_type="api_call", timestamp="2020-01-01T00:00:00Z"
    )
    await client.close()
    (error,) = api.errors
    assert (error.code, error.events[0]["timestamp"]) == ("timestamp_too_old", "2020-01-01T00:00:00Z")


async def test_async_consume_busy_is_retried(issuer: MockIssuer, api: FakePontive) -> None:
    api.consume = lambda r, n: (
        reply(429, {"error": {"code": "consume_busy"}}, {"retry-after": "1"})
        if n == 1
        else reply(200, {"object": "entitlement_consumption", "allowed": True, "replayed": True, "warnings": []})
    )
    client = api.async_client()
    principal = principal_of(issuer, {"sub": "user_alice", "org_id": "org_acme"})
    result = await client.entitlements.from_token(principal).consume("ai_credits", transaction_id="req_1")
    assert result["replayed"] is True
    attempts = api.to("/v1/entitlements/consume")
    assert len(attempts) == 2
    assert attempts[0].content == attempts[1].content
    assert api.sleeps == [1.0]


async def test_async_consume_busy_after_the_retries_is_consume_busy_error(issuer: MockIssuer, api: FakePontive) -> None:
    api.consume = lambda r, n: reply(429, {"error": {"code": "consume_busy"}}, {"retry-after": "1"})
    client = api.async_client()
    principal = principal_of(issuer, {"sub": "user_alice", "org_id": "org_acme"})
    with pytest.raises(ConsumeBusyError) as busy:
        await client.entitlements.from_token(principal).consume("ai_credits", transaction_id="req_1")
    assert busy.value.retry_after == 1.0
    assert len(api.to("/v1/entitlements/consume")) == 3


async def test_async_an_actor_limits_denial_names_the_limit_that_refused(issuer: MockIssuer, api: FakePontive) -> None:
    api.check = lambda r, n: reply(200, denial("entitlement_check"))
    api.consume = lambda r, n: reply(200, {**denial("entitlement_consumption"), "event_id": None, "replayed": False})
    client = api.async_client()
    agent = principal_of(issuer, {"sub": "agt_research", "org_id": "org_acme"})
    credits = client.entitlements.from_token(agent)
    checked = await credits.check("ai_credits")
    consumed = await credits.consume("ai_credits", transaction_id="req_1")
    assert actor_limit_reached(checked) == REFUSED
    assert actor_limit_reached(consumed) == REFUSED
    assert metered_limit(consumed) is None


def test_async_events_left_when_the_loop_ends_are_sent_at_exit(api: FakePontive, slow_timer: None) -> None:
    client = api.async_client()

    async def track() -> None:
        await client.usage.track(transaction_id="tx_1", customer_id="cus_1", event_type="api_call")

    asyncio.run(track())  # the loop ends with the event queued
    assert api.events() == []
    _usage._flush_at_exit()
    assert [e["transaction_id"] for e in api.events()] == ["tx_1"]

    # The client goes on in a new loop.
    async def again() -> None:
        await client.usage.track(transaction_id="tx_2", customer_id="cus_1", event_type="api_call")
        await client.close()

    asyncio.run(again())
    assert [e["transaction_id"] for e in api.events()] == ["tx_1", "tx_2"]
