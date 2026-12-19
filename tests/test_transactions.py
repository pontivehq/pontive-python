"""
A paid call's transaction: ``client.transactions.require_and_consume`` and
``require_and_hold``, sync and async (pontive-spec 56 §5, §6.1; 33, *SDK*).
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import threading
from collections.abc import Callable, Iterator
from typing import Any

import httpx
import pytest

from pontive import (
    ApprovalContext,
    ApprovalRequiredError,
    AuthorizationRefusedError,
    BearerError,
    CallerError,
    EntitlementRefusedError,
    Principal,
    PrincipalActor,
    ResourceRef,
    ThirdPartyClient,
    TransactionIdRequiredError,
    call_digest,
    details_digest,
)
from pontive.management import (
    IDEMPOTENCY_KEY_ARGUMENT,
    AsyncDecisionHold,
    AsyncPontive,
    AuthorizationUnavailableError,
    ConsumeBusyError,
    DecisionCall,
    DecisionHold,
    DecisionHoldLine,
    EntitlementUnavailableError,
    IdempotencyKeyExhaustedError,
    IdempotencyKeyReusedError,
    Pontive,
    RateLimitError,
    SettleDeliveryError,
    Transactions,
    UnprocessableEntityError,
    UsageDeliveryError,
    _transactions,
    _usage,
    decision_response,
    session_transaction_id,
    tool_transaction_id,
)
from pontive.management._generated.namespaces import Transactions as GeneratedTransactions

KEY = "pontive_sk_sandbox_us_abcdefghijklmnopqrstuvwxyz012345"
API = "https://api.test.example"
AUTHZ = "https://authz.test.example"
INGEST = "https://ingest.test.example"
TOKEN = "eyJ.the-access-token.sig"
AUDIENCE = "https://api.acme.example"
INVOICE = ResourceRef("invoice", "res_inv42")
CALL = DecisionCall("pay_invoice", {"invoice_id": "res_inv42"})
DIGEST = call_digest("pay_invoice", {"invoice_id": "res_inv42"})


def principal(**kw: Any) -> Principal:
    base: dict[str, Any] = {
        "sub": "user_alice",
        "kind": "user",
        "client_id": "agt_research",
        "roles": (),
        "permissions": (),
        "scopes": ("invoices:pay",),
        "token": TOKEN,
        "claims": {},
        "org_id": "org_acme",
        "is_delegated": True,
        "actor": PrincipalActor("agt_research", "agent", "pod-7f3"),
        "audience": AUDIENCE,
    }
    base.update(kw)
    return Principal(**base)


def reply(status: int, body: Any = None, headers: dict[str, str] | None = None) -> httpx.Response:
    return httpx.Response(status, json=body, headers=headers) if body is not None else httpx.Response(status)


def error(status: int, code: str, details: list[dict[str, str]] | None = None, **headers: str) -> httpx.Response:
    env: dict[str, Any] = {"type": "error", "code": code, "message": code}
    if details is not None:
        env["details"] = details
    return reply(status, {"error": env}, {k.replace("_", "-"): v for k, v in headers.items()})


AUTHORIZED = {"allowed": True, "reason": None, "refused_side": None, "approval_request": None, "retry_after": None}
ECHO = {
    "sub": "user_alice",
    "act": {"sub": "agt_research", "agent_instance": "pod-7f3"},
    "aud": ["https://api.acme.com/mcp"],
    "scope": "invoices:pay",
    "client_id": "agt_research",
    "org_id": "org_acme",
    "third_party_client": None,
}


def consumed(on_unavailable: str | None = "allow", **kw: Any) -> dict[str, Any]:
    entitlement = {
        "object": "entitlement_consumption",
        "allowed": True,
        "reason": None,
        "value": "500",
        "limit": None,
        "event_id": "usage_1",
        "replayed": False,
        "warnings": [],
        "on_unavailable": on_unavailable,
    }
    return {
        "object": "decision",
        "allowed": True,
        "refused_by": None,
        "reason": None,
        "transaction_id": "mcp_s81:17",
        "customer_id": None,
        "principal": ECHO,
        "authorization": AUTHORIZED,
        "entitlement": entitlement,
        "explanation": None,
        **kw,
    }


def held(hold_id: str = "hold_1", on_unavailable: dict[str, str] | None = None, **kw: Any) -> dict[str, Any]:
    entitlement = {
        "object": "entitlement_hold",
        "allowed": True,
        "reason": None,
        "feature": None,
        "limit": None,
        "hold": {
            "hold_id": hold_id,
            "status": "held",
            "expires_at": "2099-01-01T00:00:00Z",
            "lines": [{"feature": "llm_output_tokens", "quantity": "1000", "event_type": "llm_call", "properties": {}}],
        },
        "near_limit": True,
        "replayed": False,
        "warnings": [],
        "on_unavailable": on_unavailable if on_unavailable is not None else {"llm_output_tokens": "allow"},
    }
    return {**consumed(), "entitlement": entitlement, **kw}


LIMIT = {
    "actor_limit_id": "alim_1",
    "source": "customer",
    "target": {"type": "actor", "actor_type": "agent", "actor_id": "agt_research"},
    "counts": None,
    "measure": {"feature": "ai_credits"},
    "allowance": "500",
    "used": "496",
}


def refused(by: str, reason: str, **kw: Any) -> dict[str, Any]:
    authorization: dict[str, Any] = dict(AUTHORIZED)
    entitlement: dict[str, Any] | None = None
    if by == "authorization":
        authorization.update(allowed=False, reason=reason, refused_side="actor")
    elif by == "approval":
        request = {"id": "apr_1", "status": "pending", "url": "https://acme.test/approve?r=apr_1", "retry_after": 5}
        authorization.update(allowed=False, reason=reason, approval_request=request, retry_after=5)
    else:
        entitlement = {
            "object": "entitlement_consumption",
            "allowed": False,
            "reason": reason,
            "limit": LIMIT,
            "event_id": None,
            "replayed": False,
            "warnings": [],
            "on_unavailable": "deny",
        }
    return {
        **consumed(),
        "allowed": False,
        "refused_by": by,
        "reason": reason,
        "authorization": authorization,
        "entitlement": entitlement,
        "explanation": {"authorization": {"steps": ["secret"]}, "entitlement": None},
        **kw,
    }


class FakeAuthz:
    """The authz and ingest hosts: decisions, holds, the Customer lookup and ingest."""

    def __init__(self) -> None:
        self.calls: list[httpx.Request] = []
        self.decision: Callable[[dict[str, Any], int], httpx.Response] = lambda body, n: reply(200, consumed())
        self.settle: Callable[[str, dict[str, Any], int], httpx.Response] = lambda hold, body, n: reply(
            200, {"object": "hold_settlement", "hold": {"id": hold, "status": "settled"}, "event_ids": ["usage_9"]}
        )
        self.release: Callable[[str, int], httpx.Response] = lambda hold, n: reply(
            200, {"object": "hold", "id": hold, "status": "released"}
        )
        self.release_by_transaction: Callable[[dict[str, Any], int], httpx.Response] = lambda body, n: error(
            404, "hold_not_found"
        )
        self.consume: Callable[[dict[str, Any], int], httpx.Response] = lambda body, n: reply(
            200, consumed()["entitlement"]
        )
        self.create_hold: Callable[[dict[str, Any], int], httpx.Response] = lambda body, n: reply(
            200, held("hold_late")["entitlement"]
        )
        self.customers = {"org_acme": "cus_acme"}
        self.lookup: Callable[[], httpx.Response] | None = None
        self.sleeps: list[float] = []
        self.usage_errors: list[UsageDeliveryError] = []
        self.settle_errors: list[SettleDeliveryError] = []
        self._lock = threading.Lock()

    def __call__(self, request: httpx.Request) -> httpx.Response:
        with self._lock:
            self.calls.append(request)
        url = str(request.url).split("?")[0]
        path = request.url.path
        body = json.loads(request.content) if request.content else {}
        if url == f"{AUTHZ}/v1/transactions/authorize":
            return self.decision(body, len(self.to(path)))
        if url == f"{AUTHZ}/v1/entitlements/consume":
            return self.consume(body, len(self.to(path)))
        if url == f"{AUTHZ}/v1/entitlements/holds":
            return self.create_hold(body, len(self.to(path)))
        if url == f"{AUTHZ}/v1/entitlements/holds/release":
            return self.release_by_transaction(body, len(self.to(path)))
        if url.startswith(f"{AUTHZ}/v1/entitlements/holds/"):
            hold, action = path.split("/")[-2:]
            if action == "settle":
                return self.settle(hold, body, len(self.to(path)))
            return self.release(hold, len(self.to(path)))
        if url == f"{AUTHZ}/v1/entitlements/customer":
            if self.lookup is not None:
                return self.lookup()
            org = request.url.params["subject_id"]
            if org not in self.customers:
                return error(404, "customer_not_found")
            return reply(200, {"object": "entitlement_customer", "customer_id": self.customers[org]})
        if url == f"{INGEST}/v1/usage/events":
            return reply(202, {"object": "ingest_result", "accepted": len(json.loads(request.content)), "results": []})
        return error(404, "not_found")

    def to(self, path: str) -> list[httpx.Request]:
        with self._lock:
            return [r for r in self.calls if r.url.path == path]

    def bodies(self, path: str) -> list[dict[str, Any]]:
        return [json.loads(r.content) if r.content else {} for r in self.to(path)]

    def events(self) -> list[dict[str, Any]]:
        batches: list[list[dict[str, Any]]] = [json.loads(r.content) for r in self.to("/v1/usage/events")]
        return [e for batch in batches for e in batch]

    def sync_client(self) -> Pontive:
        client = Pontive(
            secret_key=KEY,
            management_url=API,
            env={},
            http_client=httpx.Client(transport=httpx.MockTransport(self)),
            on_usage_error=self.usage_errors.append,
            on_settle_error=self.settle_errors.append,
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
            on_usage_error=self.usage_errors.append,
            on_settle_error=self.settle_errors.append,
        )
        client._core.config.async_sleep = sleep
        return client


@pytest.fixture(autouse=True)
def _isolated(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    # Background work other tests left is no business of this one; and a retry waits a moment, not seconds.
    monkeypatch.setattr(_transactions, "MAX_BACKGROUND_WAIT", 0.01)
    monkeypatch.setattr(_usage, "FLUSH_INTERVAL", 60.0)
    _transactions._live.clear()
    _usage._live.clear()
    yield
    _transactions._live.clear()
    _usage._live.clear()


@pytest.fixture
def api() -> FakeAuthz:
    return FakeAuthz()


def pay(client: Pontive, who: Principal | None = None, **kw: Any) -> Any:
    options: dict[str, Any] = {
        "permission": "invoice_pay",
        "resource": INVOICE,
        "feature": "ai_credits",
        "quantity": 12,
        "transaction_id": "mcp_s81:17",
        "call": CALL,
    }
    options.update(kw)
    return client.transactions.require_and_consume(who or principal(), **options)


def hold(client: Pontive, who: Principal | None = None, **kw: Any) -> DecisionHold:
    options: dict[str, Any] = {
        "permission": "invoice_pay",
        "resource": INVOICE,
        "lines": [{"feature": "llm_output_tokens", "quantity": 1000, "event_type": "llm_call"}],
        "transaction_id": "mcp_s81:17",
        "call": CALL,
    }
    options.update(kw)
    return client.transactions.require_and_hold(who or principal(), **options)


# --- the namespace ------------------------------------------------------------------


def test_transactions_extends_the_generated_namespace(api: FakeAuthz) -> None:
    client = api.sync_client()
    assert isinstance(client.transactions, Transactions)
    assert isinstance(client.transactions, GeneratedTransactions)
    answer = client.transactions.authorize(
        {"token": TOKEN, "permission": "p", "transaction_id": "t", "call_digest": "sha256:" + "0" * 64}
    )
    assert answer["object"] == "decision"


# --- consume ------------------------------------------------------------------------


def test_require_and_consume_asks_once_and_returns_the_decision(api: FakeAuthz) -> None:
    client = api.sync_client()
    decision = pay(
        client,
        event_type="tool_call",
        properties={"tool": "pay_invoice"},
        approval=ApprovalContext(
            summary="Pay invoice INV-0042", details_digest=details_digest({"invoice": "INV-0042", "amount": 2500})
        ),
    )
    assert decision["allowed"] is True
    (body,) = api.bodies("/v1/transactions/authorize")
    assert body == {
        "token": TOKEN,
        "permission": "invoice_pay",
        "resource": {"type": "invoice", "id": "res_inv42"},
        "mode": "consume",
        "transaction_id": "mcp_s81:17",
        "call_digest": DIGEST,
        "audience": AUDIENCE,
        "feature": "ai_credits",
        "quantity": "12",
        "event_type": "tool_call",
        "properties": {"tool": "pay_invoice"},
        "approval": {
            "summary": "Pay invoice INV-0042",
            "details_digest": details_digest({"invoice": "INV-0042", "amount": 2500}),
        },
    }
    # Attribution is the token's, never the body's; one request, and nothing else is asked.
    assert not {"actor", "on_behalf_of", "via", "third_party_client_id"} & set(body)
    assert [r.url.path for r in api.calls] == ["/v1/transactions/authorize"]


def test_the_customer_named_and_explain_are_sent(api: FakeAuthz) -> None:
    client = api.sync_client()
    pay(client, customer_id="cus_globex", explain=True, resource={"type": "sys_api", "id": "api_1"})
    (body,) = api.bodies("/v1/transactions/authorize")
    assert body["customer_id"] == "cus_globex"
    assert body["explain"] is True
    assert body["resource"] == {"type": "sys_api", "id": "api_1"}
    assert "approval" not in body


def test_scopes_are_tested_first_and_nothing_is_asked(api: FakeAuthz) -> None:
    client = api.sync_client()
    with pytest.raises(BearerError) as err:
        pay(client, scopes=["invoices:pay", "invoices:admin"])
    assert (err.value.status, err.value.code) == (403, "insufficient_scope")
    assert 'scope="invoices:pay invoices:admin"' in err.value.www_authenticate
    pay(client, scopes=["invoices:pay"])
    assert len(api.calls) == 1


def test_the_decision_names_its_call_and_the_api_the_token_was_verified_for(api: FakeAuthz) -> None:
    client = api.sync_client()
    # A mapping is taken for the call; arguments of None digest as {}.
    pay(client, call={"name": "POST /v1/invoices/{id}/pay", "arguments": None})
    # A principal verified for no API, as one made by hand: no audience is sent.
    hold(client, who=principal(audience=None), call=DecisionCall("summarize", {"doc": "d1"}), transaction_id="t2")
    first, second = api.bodies("/v1/transactions/authorize")
    assert (first["call_digest"], first["audience"]) == (call_digest("POST /v1/invoices/{id}/pay", {}), AUDIENCE)
    assert second["call_digest"] == DecisionCall("summarize", {"doc": "d1"}).digest()
    assert "audience" not in second


@pytest.mark.parametrize(
    ("call", "kind"),
    [
        (None, ValueError),
        (DecisionCall(""), ValueError),
        ({"arguments": {}}, ValueError),
        # Arguments RFC 8785 refuses are as the caller sent them: the caller's to fix.
        (DecisionCall("pay_invoice", {"amount": float("nan")}), CallerError),
        (DecisionCall("pay_invoice", {"amount": 10**400}), CallerError),
        (DecisionCall("pay_invoice", {"when": object()}), ValueError),
        ("pay_invoice", TypeError),
    ],
)
def test_a_call_that_cannot_be_digested_asks_nothing(api: FakeAuthz, call: Any, kind: type[Exception]) -> None:
    client = api.sync_client()
    for decide in (pay, hold):
        with pytest.raises(kind) as raised:
            decide(client, call=call)
        # Only the arguments as sent are the caller's: the server's own mistakes say nothing to it.
        assert isinstance(raised.value, CallerError) == (kind is CallerError)
        if isinstance(raised.value, CallerError):
            assert raised.value.message == (
                "the call's arguments cannot be canonicalized: a member is named twice, a number is out of range,"
                " or a string is not UTF-8"
            )
            assert raised.value.__cause__ is not None
    assert api.calls == []


def test_a_caller_error_answers_its_message_and_never_its_cause() -> None:
    import pontive.management
    from pontive.management import decision_response

    assert pontive.management.CallerError is CallerError
    cause = ValueError("amount: 1e400 is out of range, sent by db://admin:hunter2@db")
    err = CallerError("call again with an amount of at most 10 digits", cause)
    assert isinstance(err, ValueError) and err.code == "invalid_request"
    assert err.message == "call again with an amount of at most 10 digits" and err.__cause__ is cause
    # Its text says the cause, for the log; its answer never does.
    assert "hunter2" in str(err)
    for answered in (err.to_response(), decision_response(err)):
        assert answered is not None and answered.status == 400
        assert answered.header("cache-control") == "no-store"
        assert answered.header("content-type") == "application/json"
        assert answered.json() == {
            "error": {"code": "invalid_request", "message": "call again with an amount of at most 10 digits"}
        }
    bare = CallerError(cause=cause).to_response().json()
    assert bare == {"error": {"code": "invalid_request", "message": "The call could not be decided as sent."}}
    required = TransactionIdRequiredError("pontive: the tool's map gives no transaction id, internal detail")
    assert required.to_response().json() == {
        "error": {
            "code": "transaction_id_required",
            "message": "The call needs a transaction id, the same on every retry of it.",
        }
    }
    # The server's own mistakes are no CallerError: decision_response leaves them to the framework.
    assert decision_response(ValueError("pontive: a decision needs its permission")) is None


@pytest.mark.parametrize("transaction_id", ["t" * 129, "tab\there", "r\u00e9sum\u00e9", "\x7f"])
def test_a_transaction_id_out_of_bounds_is_the_caller_s_and_asks_nothing(api: FakeAuthz, transaction_id: str) -> None:
    client = api.sync_client()
    for decide in (pay, hold):
        with pytest.raises(CallerError) as raised:
            decide(client, transaction_id=transaction_id)
        assert raised.value.message == "the call's transaction id is not 1 to 128 printable ASCII characters"
    # 128 printable ASCII characters, a space and a tilde among them, are taken.
    pay(client, transaction_id=" ~" * 64)
    assert len(api.calls) == 1


@pytest.mark.parametrize(
    ("code", "kind", "message"),
    [
        (
            "idempotency_key_reused",
            IdempotencyKeyReusedError,
            "This idempotency key was already used for a different call. Send the call again with a new key.",
        ),
        (
            "idempotency_key_exhausted",
            IdempotencyKeyExhaustedError,
            "This idempotency key can no longer be replayed. Send the call again with a new key.",
        ),
    ],
)
def test_a_transaction_id_billing_will_not_replay_is_422(
    api: FakeAuthz, code: str, kind: type[Exception], message: str
) -> None:
    api.decision = lambda body, n: error(422, code)
    client = api.sync_client()
    with pytest.raises(kind) as err:
        pay(client)
    assert isinstance(err.value, UnprocessableEntityError)
    answered = decision_response(err.value)
    assert answered is not None and answered.status == 422
    assert answered.json() == {"error": {"code": code, "message": message}}
    # Never retried, and nothing else is asked or released: nothing was consumed or held.
    with pytest.raises(kind):
        hold(client, transaction_id="t2")
    assert [r.url.path for r in api.calls] == ["/v1/transactions/authorize", "/v1/transactions/authorize"]


def test_a_paid_tool_calls_transaction_id() -> None:
    args = {"idempotency_key": "idem_7", "invoice_id": "inv_1"}
    s81 = "add25a570d4811bffcf02b652dc73fd8"  # SHA-256 of "s81", its first 32 hex characters
    # The map's wins, then the argument, then the session id's hash and the request id.
    assert tool_transaction_id("txn_map", args, "s81", 17) == "txn_map"
    assert tool_transaction_id("", args, "s81", 17) == "idem_7"
    assert tool_transaction_id(None, {"idempotency_key": 7}, "s81", 17) == f"{s81}:17"
    assert tool_transaction_id(None, {"idempotency_key": ""}, "s81", "r-9") == f"{s81}:r-9"
    assert tool_transaction_id(None, None, "s81", 0) == f"{s81}:0"
    for session, request_id in ((None, 17), ("", 17), ("s81", None), ("s81", True)):
        with pytest.raises(TransactionIdRequiredError, match="no idempotency_key argument"):
            tool_transaction_id(None, {"idempotency_key": None}, session, request_id)
    assert IDEMPOTENCY_KEY_ARGUMENT == "idempotency_key"
    # A key, or a request id, the decision route would refuse is the caller's to fix with a key of its own.
    asks = (
        "the call's transaction id is invalid; call again with an idempotency_key argument of 1 to 128 printable"
        " ASCII characters"
    )
    cases: list[tuple[str | None, str | int]] = [("k" * 129, 17), ("cl\u00e9", 17), (None, "r" * 96)]
    for key, json_rpc_id in cases:
        with pytest.raises(CallerError) as raised:
            tool_transaction_id(None, {"idempotency_key": key}, "s81", json_rpc_id)
        assert raised.value.message == asks
    assert tool_transaction_id(None, {"idempotency_key": "k" * 128}, "s81", 17) == "k" * 128
    # The map's is the server's, returned as it is: the decision refuses it if it must.
    assert tool_transaction_id("m" * 200, args, "s81", 17) == "m" * 200


#: A session id as long as agentgateway's, the decision vectors' own.
LONG_SESSION = (
    "UnJfiZ2k1AoBhv1y3cY2aX2AkwHa7exQCXHkqk4Kms3u7jbQmYcEcJnQvXbQ0TqBshg3QMsAd7cwbt_kOSeUJCcbvqeORkgIbJYl-j21J07"
    "VxlPK2u1OBbCSXzKgtzSzT4dwD4yT819lnCuWD-ZqD3HUBhiTs4MhH-fB7w3atqlDZ5ahx9z0A6WAaTM6FOA1_sXMgQW2qQnSVZxU4Ng8EN"
    "bWF-oj0woeArgN"
)


@pytest.mark.parametrize(
    ("session", "request_id", "want"),
    [
        pytest.param("s81Hq2", 17, "923eea59b0961ff10b5218f5cebc54a2:17", id="a number id"),
        pytest.param("s81Hq2", "c-18", "923eea59b0961ff10b5218f5cebc54a2:c-18", id="a string id, its value"),
        pytest.param(
            "s81Hq2",
            json.loads('"c\\u002d18"'),
            "923eea59b0961ff10b5218f5cebc54a2:c-18",
            id="a string id with an escape, its value",
        ),
        pytest.param("s81Hq2", "a:b", "923eea59b0961ff10b5218f5cebc54a2:a:b", id="a string id holding a colon"),
        pytest.param("s81Hq2", 0, "923eea59b0961ff10b5218f5cebc54a2:0", id="a zero id"),
        pytest.param("s1", 7, "e8bc163c82eee18733288c7d4ac636db:7", id="a short session id is hashed too"),
        pytest.param(LONG_SESSION, 17, "242194db950d82097357cf033f91d0cf:17", id="a 228-character session id"),
    ],
)
def test_session_transaction_id(session: str, request_id: str | int, want: str) -> None:
    # pontive-spec 56 §6.2: "{h}:{id}", h the first 32 lowercase hex characters of the SHA-256 of the
    # session id, whatever its length, so agentgateway's 228-character session ids fit the 128 characters
    # a transaction id may hold.
    got = session_transaction_id(session, request_id)
    assert got == want
    h = got.split(":", 1)[0]
    assert len(h) == 32 and h == h.lower() and h == hashlib.sha256(session.encode()).hexdigest()[:32]


def test_a_long_session_ids_transaction_id_fits() -> None:
    assert len(LONG_SESSION) == 228
    assert len(session_transaction_id(LONG_SESSION, 17)) == 35


@pytest.mark.parametrize(
    ("session", "request_id", "why"),
    [
        pytest.param(None, 17, "no MCP session id", id="no session id"),
        pytest.param("", 17, "no MCP session id", id="an empty session id"),
        pytest.param("s81Hq2", None, "no JSON-RPC request id", id="no request id, or a null one"),
        pytest.param("s81Hq2", json.loads("null"), "no JSON-RPC request id", id="a null request id"),
        pytest.param("s81Hq2", True, "no JSON-RPC request id", id="a boolean is no request id"),
    ],
)
def test_session_transaction_id_refuses(session: str | None, request_id: str | int | None, why: str) -> None:
    with pytest.raises(TransactionIdRequiredError, match=why):
        session_transaction_id(session, request_id)


def test_a_transaction_id_is_never_made_up(api: FakeAuthz) -> None:
    client = api.sync_client()
    with pytest.raises(TransactionIdRequiredError, match="transaction_id"):
        pay(client, transaction_id="")
    with pytest.raises(TypeError, match="Principal"):
        client.transactions.require_and_consume(
            TOKEN,  # type: ignore[arg-type]
            permission="p",
            resource=INVOICE,
            feature="f",
            transaction_id="t",
            call=CALL,
        )
    assert api.calls == []


def test_a_refusal_by_authorization(api: FakeAuthz) -> None:
    api.decision = lambda body, n: reply(200, refused("authorization", "not_permitted"))
    client = api.sync_client()
    with pytest.raises(AuthorizationRefusedError) as err:
        pay(client)
    refusal = err.value
    assert isinstance(refusal, BearerError)
    assert (refusal.status, refusal.code, refusal.reason, refusal.refused_side) == (
        403,
        "insufficient_permission",
        "not_permitted",
        "actor",
    )
    assert refusal.decision["refused_by"] == "authorization"
    assert "explanation" not in refusal.decision  # never the explanation (56 §7.4)
    assert refusal.to_response().status == 403
    assert json.loads(refusal.to_response().body)["error"] == "insufficient_permission"
    # A consume leaves nothing to release.
    client.close()
    assert api.to("/v1/entitlements/holds/release") == []


def test_a_refusal_for_approval(api: FakeAuthz) -> None:
    api.decision = lambda body, n: reply(200, refused("approval", "approval_required"))
    client = api.sync_client()
    with pytest.raises(ApprovalRequiredError) as err:
        pay(client)
    approval = err.value
    assert (approval.reason, approval.request_id, approval.retry_after) == ("approval_required", "apr_1", 5)
    assert approval.approval_url == "https://acme.test/approve?r=apr_1"
    assert (approval.permission, approval.resource) == ("invoice_pay", INVOICE)
    assert approval.decision is not None and approval.decision["refused_by"] == "approval"
    assert "explanation" not in approval.decision
    assert approval.to_response().status == 403


def test_a_refusal_by_billing(api: FakeAuthz) -> None:
    api.decision = lambda body, n: reply(200, refused("entitlement", "actor_limit_reached"))
    client = api.sync_client()
    with pytest.raises(EntitlementRefusedError) as err:
        pay(client)
    refusal = err.value
    assert (refusal.reason, refusal.code, refusal.limit) == ("actor_limit_reached", "actor_limit_reached", LIMIT)
    assert "explanation" not in refusal.decision
    response = refusal.to_response()
    assert response.status == 402
    assert json.loads(response.body) == {"error": {"code": "actor_limit_reached", "limit": LIMIT}}


def test_consume_busy_is_retried_after_its_retry_after_up_to_the_deadline(api: FakeAuthz) -> None:
    api.decision = lambda body, n: error(429, "consume_busy", retry_after="2") if n < 3 else reply(200, consumed())
    client = api.sync_client()
    assert pay(client)["allowed"] is True
    attempts = api.to("/v1/transactions/authorize")
    assert len(attempts) == 3
    assert len({a.content for a in attempts}) == 1  # the same transaction_id each time
    assert api.sleeps == [2.0, 2.0]

    api.decision = lambda body, n: error(429, "consume_busy", retry_after="3")
    api.sleeps.clear()
    with pytest.raises(ConsumeBusyError) as busy:
        pay(client, deadline=7)
    assert isinstance(busy.value, RateLimitError)
    assert busy.value.retry_after == 3.0
    assert api.sleeps == [3.0, 3.0]


def test_hold_limit_reached_is_not_retried(api: FakeAuthz) -> None:
    api.decision = lambda body, n: error(429, "hold_limit_reached", retry_after="1")
    client = api.sync_client()
    with pytest.raises(RateLimitError):
        hold(client)
    assert len(api.to("/v1/transactions/authorize")) == 1


def test_customer_unresolved_and_authorization_unavailable(api: FakeAuthz) -> None:
    client = api.sync_client()
    api.decision = lambda body, n: error(422, "customer_unresolved")
    with pytest.raises(UnprocessableEntityError) as unresolved:
        pay(client)
    assert unresolved.value.code == "customer_unresolved"  # the route's refusal, as it is
    api.decision = lambda body, n: error(503, "authorization_unavailable")
    with pytest.raises(AuthorizationUnavailableError):
        pay(client)


# --- billing does not answer (56 §5.8, U2) --------------------------------------------


AUTHZ_ALLOWED = [{"field": "authorization.allowed", "message": "true"}]


def test_a_feature_never_seen_is_refused_while_billing_is_down(api: FakeAuthz) -> None:
    api.decision = lambda body, n: error(503, "entitlement_unavailable", AUTHZ_ALLOWED)
    client = api.sync_client()
    with pytest.raises(EntitlementUnavailableError) as err:
        pay(client)
    assert err.value.details == AUTHZ_ALLOWED
    client.close()
    assert api.to("/v1/usage/events") == []


def test_on_unavailable_allow_lets_the_call_through_and_sends_its_usage(api: FakeAuthz) -> None:
    client = api.sync_client()
    pay(client, event_type="tool_call", properties={"tool": "pay_invoice"})  # billing answers allow
    api.decision = lambda body, n: error(503, "entitlement_unavailable", AUTHZ_ALLOWED)
    decision = pay(client, transaction_id="mcp_s81:18", event_type="tool_call", properties={"tool": "pay_invoice"})
    assert decision["allowed"] is True
    assert decision["entitlement"] is None
    assert decision.get("entitlement_unavailable") is True
    assert decision["transaction_id"] == "mcp_s81:18"
    client.close()
    # Recorded without deciding once billing answers, under the same transaction_id: a consume that
    # landed recorded its event under that id, and billing answers it replayed.
    assert api.bodies("/v1/entitlements/consume") == [
        {
            "subject": {"type": "organization", "id": "org_acme"},
            "feature": "ai_credits",
            "quantity": "12",
            "transaction_id": "mcp_s81:18",
            "event_type": "tool_call",
            "properties": {"tool": "pay_invoice"},
            "actor": {"type": "agent", "id": "agt_research", "instance": "pod-7f3"},
            "on_behalf_of": {"type": "user", "id": "user_alice"},
            "call_digest": DIGEST,
            "record_only": True,
        }
    ]
    assert api.settle_errors == []


def test_on_unavailable_is_kept_per_customer_and_feature(api: FakeAuthz) -> None:
    client = api.sync_client()
    pay(client)  # org_acme's ai_credits: allow
    api.decision = lambda body, n: reply(200, consumed("deny"))
    pay(client, feature="llm_tokens")  # org_acme's llm_tokens: deny
    api.decision = lambda body, n: error(503, "entitlement_unavailable", AUTHZ_ALLOWED)
    assert pay(client, transaction_id="t2")["entitlement"] is None
    with pytest.raises(EntitlementUnavailableError):
        pay(client, transaction_id="t3", feature="llm_tokens")
    with pytest.raises(EntitlementUnavailableError):
        pay(client, transaction_id="t4", who=principal(org_id="org_globex"))  # another Customer: never seen
    with pytest.raises(EntitlementUnavailableError):
        pay(client, transaction_id="t5", customer_id="cus_globex")


def test_on_unavailable_learned_from_from_token(api: FakeAuthz, monkeypatch: pytest.MonkeyPatch) -> None:
    client = api.sync_client()
    consume = client.billing.entitlements.consume
    monkeypatch.setattr(
        client.billing.entitlements, "consume", lambda body, **kw: {**consumed()["entitlement"], **{"allowed": True}}
    )
    client.entitlements.from_token(principal()).consume("ai_credits", transaction_id="tx_0")
    monkeypatch.setattr(client.billing.entitlements, "consume", consume)
    api.decision = lambda body, n: error(503, "entitlement_unavailable", AUTHZ_ALLOWED)
    assert pay(client)["entitlement"] is None


def test_billing_down_before_the_approval_is_refused(api: FakeAuthz) -> None:
    client = api.sync_client()
    pay(client)
    gated = [
        {"field": "authorization.allowed", "message": "false"},
        {"field": "authorization.reason", "message": "approval_required"},
    ]
    api.decision = lambda body, n: error(503, "entitlement_unavailable", gated)
    with pytest.raises(EntitlementUnavailableError):
        pay(client, transaction_id="t2")


def test_a_late_write_billing_refuses_once_it_answers_is_reported(api: FakeAuthz) -> None:
    client = api.sync_client()
    pay(client)
    api.decision = lambda body, n: error(503, "entitlement_unavailable", AUTHZ_ALLOWED)
    # Retried while billing does not answer; a record-only consume is refused only on validation, or
    # while billing is off.
    api.consume = lambda body, n: error(503, "unavailable") if n == 1 else error(403, "module_required")
    pay(client, transaction_id="t2")
    _decisions_wait(lambda: len(api.to("/v1/entitlements/consume")) == 2)
    client.close()
    (failure,) = api.settle_errors
    assert (failure.action, failure.code, failure.transaction_id) == ("record_only", "module_required", "t2")
    assert all(body["record_only"] is True for body in api.bodies("/v1/entitlements/consume"))


# --- hold -----------------------------------------------------------------------------


def test_require_and_hold_returns_a_handle_that_settles_off_the_path(api: FakeAuthz) -> None:
    api.decision = lambda body, n: reply(200, held())
    client = api.sync_client()
    handle = hold(client, hold_ttl=120, estimate_margin="0.5")
    (body,) = api.bodies("/v1/transactions/authorize")
    assert body["mode"] == "hold"
    assert body["lines"] == [{"feature": "llm_output_tokens", "quantity": "1000", "event_type": "llm_call"}]
    assert (body["hold_ttl"], body["estimate_margin"]) == (120, "0.5")
    assert "feature" not in body
    assert (handle.hold_id, handle.near_limit, handle.transaction_id) == ("hold_1", True, "mcp_s81:17")
    handle.settle([{"feature": "llm_output_tokens", "quantity": 412, "properties": {"model": "m"}}])
    client.close()
    assert api.bodies("/v1/entitlements/holds/hold_1/settle") == [
        {"lines": [{"feature": "llm_output_tokens", "quantity": "412", "properties": {"model": "m"}}]}
    ]
    with pytest.raises(RuntimeError, match="already settled"):
        handle.release()
    assert api.settle_errors == []


def test_a_one_line_hold_and_its_release(api: FakeAuthz) -> None:
    api.decision = lambda body, n: reply(200, held())
    client = api.sync_client()
    handle = client.transactions.require_and_hold(
        principal(),
        permission="invoice_pay",
        resource=INVOICE,
        feature="llm_output_tokens",
        quantity=1000,
        transaction_id="t1",
        call=CALL,
    )
    (body,) = api.bodies("/v1/transactions/authorize")
    assert (body["feature"], body["quantity"], "lines" in body) == ("llm_output_tokens", "1000", False)
    handle.release()
    client.close()
    assert len(api.to("/v1/entitlements/holds/hold_1/release")) == 1


def test_a_block_that_raises_releases_the_hold(api: FakeAuthz) -> None:
    api.decision = lambda body, n: reply(200, held())
    client = api.sync_client()
    with pytest.raises(KeyError), hold(client) as handle:
        raise KeyError("the provider failed")
    assert handle.closed
    client.close()
    assert len(api.to("/v1/entitlements/holds/hold_1/release")) == 1


def test_a_settle_is_retried_until_billing_answers(api: FakeAuthz) -> None:
    api.decision = lambda body, n: reply(200, held())
    previous = api.settle
    api.settle = lambda h, body, n: error(503, "unavailable") if n < 3 else previous(h, body, n)
    client = api.sync_client()
    hold(client).settle([{"feature": "llm_output_tokens", "quantity": 5}])
    _decisions_wait(lambda: len(api.to("/v1/entitlements/holds/hold_1/settle")) == 3)
    client.close()
    assert api.settle_errors == []
    assert len({r.content for r in api.to("/v1/entitlements/holds/hold_1/settle")}) == 1


def _decisions_wait(condition: Callable[[], bool]) -> None:
    import time

    deadline = time.monotonic() + 5
    while not condition():
        assert time.monotonic() < deadline, "timed out"
        time.sleep(0.005)


def test_a_settle_billing_refuses_goes_to_on_settle_error(api: FakeAuthz) -> None:
    api.decision = lambda body, n: reply(200, held())
    api.settle = lambda h, body, n: error(409, "hold_closed")
    client = api.sync_client()
    hold(client).settle([{"feature": "llm_output_tokens", "quantity": 5}])
    client.close()
    (failure,) = api.settle_errors
    assert (failure.code, failure.action, failure.hold_id, failure.transaction_id) == (
        "hold_closed",
        "settle",
        "hold_1",
        "mcp_s81:17",
    )
    assert len(api.to("/v1/entitlements/holds/hold_1/settle")) == 1


def test_a_settle_still_failing_at_close_is_given_up(api: FakeAuthz) -> None:
    api.decision = lambda body, n: reply(200, held())
    api.settle = lambda h, body, n: error(503, "unavailable")
    client = api.sync_client()
    hold(client).settle([{"feature": "llm_output_tokens", "quantity": 5}])
    client.close()
    (failure,) = api.settle_errors
    assert failure.code == "unavailable"


def test_a_refusal_by_authorization_releases_the_transactions_hold(api: FakeAuthz) -> None:
    api.decision = lambda body, n: reply(200, refused("authorization", "delegation_inactive"))
    client = api.sync_client()
    with pytest.raises(AuthorizationRefusedError):
        hold(client)
    client.close()
    assert api.bodies("/v1/entitlements/holds/release") == [
        {"subject": {"type": "organization", "id": "org_acme"}, "transaction_id": "mcp_s81:17"}
    ]
    assert api.settle_errors == []  # hold_not_found: nothing was held

    with pytest.raises(AuthorizationRefusedError):
        hold(client, customer_id="cus_globex", transaction_id="t2")
    client.close()
    assert api.bodies("/v1/entitlements/holds/release")[1] == {"customer_id": "cus_globex", "transaction_id": "t2"}


def test_other_refusals_release_nothing(api: FakeAuthz) -> None:
    client = api.sync_client()
    for answer in (refused("entitlement", "balance_exhausted"), refused("approval", "approval_required")):
        api.decision = lambda body, n, answer=answer: reply(200, answer)  # type: ignore[misc]
        with pytest.raises((EntitlementRefusedError, ApprovalRequiredError)):
            hold(client)
    client.close()
    assert api.to("/v1/entitlements/holds/release") == []


def test_a_hold_billing_did_not_answer_records_each_settled_line_once_it_does(api: FakeAuthz) -> None:
    api.decision = lambda body, n: reply(200, held())
    client = api.sync_client()
    lines = [
        {"feature": "llm_input_tokens", "quantity": 2000, "event_type": "llm_call", "properties": {"model": "m"}},
        {"feature": "llm_output_tokens", "quantity": 1000, "event_type": "llm_call"},
    ]
    api.decision = lambda body, n: reply(
        200, held(on_unavailable={"llm_input_tokens": "allow", "llm_output_tokens": "allow"})
    )
    hold(client, lines=lines).settle([{"feature": "llm_output_tokens", "quantity": 1}])
    api.decision = lambda body, n: error(503, "entitlement_unavailable", AUTHZ_ALLOWED)
    handle = hold(client, lines=lines, transaction_id="t2", hold_ttl=120)
    assert handle.hold_id is None
    assert handle.decision["entitlement"] is None
    assert handle.decision.get("entitlement_unavailable") is True
    settled = [
        {"feature": "llm_output_tokens", "quantity": 412},
        {"feature": "llm_input_tokens", "quantity": 1830, "properties": {"cached": False}},
    ]
    handle.settle(settled)  # type: ignore[arg-type]
    client.close()
    # Nothing is held or settled: each line is recorded without deciding, under the id billing's settle
    # or expiry gives the event of the held line it settles, {transaction_id}:{n}. Each settle line takes
    # the first held line of its feature, so output is line 2 and input line 1, whatever the settle's
    # order. The held line's event type and properties are set under the settle line's.
    assert api.to("/v1/entitlements/holds") == []
    assert api.to("/v1/entitlements/holds/hold_late/settle") == []
    who = {
        "subject": {"type": "organization", "id": "org_acme"},
        "actor": {"type": "agent", "id": "agt_research", "instance": "pod-7f3"},
        "on_behalf_of": {"type": "user", "id": "user_alice"},
        "call_digest": DIGEST,
        "record_only": True,
        "event_type": "llm_call",
    }
    assert api.bodies("/v1/entitlements/consume") == [
        {**who, "feature": "llm_output_tokens", "transaction_id": "t2:2", "quantity": "412"},
        {
            **who,
            "feature": "llm_input_tokens",
            "transaction_id": "t2:1",
            "quantity": "1830",
            "properties": {"model": "m", "cached": False},
        },
    ]
    # Once every line is recorded, a hold that landed with its answer lost is released by its
    # transaction id, so it never expires at its held amounts; hold_not_found is nothing to release.
    assert api.bodies("/v1/entitlements/holds/release") == [
        {"subject": {"type": "organization", "id": "org_acme"}, "transaction_id": "t2"}
    ]
    assert [r.url.path for r in api.calls][-3:] == [
        "/v1/entitlements/consume",
        "/v1/entitlements/consume",
        "/v1/entitlements/holds/release",
    ]
    assert api.settle_errors == []
    # Each record-only answer's on_unavailable is learned for its line's feature.
    assert client.transactions._on_unavailable.get("organization:org_acme", "llm_input_tokens") == "allow"


def test_a_late_hold_numbers_lines_as_billing_settles_them(api: FakeAuthz) -> None:
    api.decision = lambda body, n: reply(
        200, held(on_unavailable={"llm_input_tokens": "allow", "llm_output_tokens": "allow"})
    )
    client = api.sync_client()
    hold(client).release()
    lines = [
        {"feature": "llm_input_tokens", "quantity": 2000, "properties": {"part": "a"}},
        {"feature": "llm_output_tokens", "quantity": 1000},
        {"feature": "llm_input_tokens", "quantity": 500, "properties": {"part": "b"}},
    ]
    api.decision = lambda body, n: error(503, "entitlement_unavailable", AUTHZ_ALLOWED)
    # Two lines of one feature take its held lines in order; a line of zero records nothing, as in a settle.
    hold(client, lines=lines, transaction_id="t2").settle(
        [
            {"feature": "llm_input_tokens", "quantity": 1800},
            {"feature": "llm_output_tokens", "quantity": 0},
            {"feature": "llm_input_tokens", "quantity": 450, "properties": {"part": "c"}},
        ]
    )
    # A settle naming a feature the hold has not is refused before anything is sent.
    hold(client, lines=lines, transaction_id="t3").settle([{"feature": "llm_cached_input_tokens", "quantity": 1}])
    client.close()
    assert [
        (b["transaction_id"], b["quantity"], b.get("properties")) for b in api.bodies("/v1/entitlements/consume")
    ] == [
        ("t2:1", "1800", {"part": "a"}),
        ("t2:3", "450", {"part": "c"}),
    ]
    # The settle's line of zero is not recorded, and t2's hold is released; t3 sent nothing to release.
    assert [b["transaction_id"] for b in api.bodies("/v1/entitlements/holds/release")] == ["t2"]
    (failure,) = api.settle_errors
    assert (failure.action, failure.code, failure.transaction_id, failure.hold_id) == (
        "record_only",
        "hold_lines_invalid",
        "t3",
        None,
    )
    assert failure.lines == [{"feature": "llm_cached_input_tokens", "quantity": "1"}]


def test_a_late_hold_line_billing_refuses_is_reported_and_the_rest_recorded(api: FakeAuthz) -> None:
    api.decision = lambda body, n: reply(
        200, held(on_unavailable={"llm_input_tokens": "allow", "llm_output_tokens": "allow"})
    )
    client = api.sync_client()
    hold(client).release()
    lines = [{"feature": "llm_input_tokens", "quantity": 2000}, {"feature": "llm_output_tokens", "quantity": 1000}]
    api.decision = lambda body, n: error(503, "entitlement_unavailable", AUTHZ_ALLOWED)
    api.consume = lambda body, n: (
        error(422, "quantity_invalid")
        if body["feature"] == "llm_input_tokens"
        else reply(200, consumed()["entitlement"])
    )
    hold(client, lines=lines, transaction_id="t2").settle(
        [{"feature": "llm_input_tokens", "quantity": 1830}, {"feature": "llm_output_tokens", "quantity": 7}]
    )
    client.close()
    # The refused line is told, the next still recorded, and the hold left to expire: no release.
    assert [b["transaction_id"] for b in api.bodies("/v1/entitlements/consume")] == ["t2:1", "t2:2"]
    assert api.to("/v1/entitlements/holds/release") == []
    (failure,) = api.settle_errors
    assert (failure.action, failure.code, failure.transaction_id) == ("record_only", "quantity_invalid", "t2")
    assert failure.lines == [{"feature": "llm_input_tokens", "quantity": "1830"}]


def test_a_late_holds_release_refused_is_told_and_one_closed_is_not(api: FakeAuthz) -> None:
    api.decision = lambda body, n: reply(200, held(on_unavailable={"llm_output_tokens": "allow"}))
    client = api.sync_client()
    hold(client).release()
    api.decision = lambda body, n: error(503, "entitlement_unavailable", AUTHZ_ALLOWED)
    # hold_closed: settled or expired first, its usage kept; nothing to release.
    api.release_by_transaction = lambda body, n: error(409, "hold_closed") if n == 1 else error(403, "forbidden")
    hold(client, transaction_id="t2").settle([{"feature": "llm_output_tokens", "quantity": 7}])
    _decisions_wait(lambda: len(api.to("/v1/entitlements/holds/release")) == 1)
    hold(client, transaction_id="t3").settle([{"feature": "llm_output_tokens", "quantity": 7}])
    client.close()
    assert [b["transaction_id"] for b in api.bodies("/v1/entitlements/holds/release")] == ["t2", "t3"]
    (failure,) = api.settle_errors
    assert (failure.action, failure.code, failure.transaction_id, failure.lines) == (
        "release_by_transaction",
        "forbidden",
        "t3",
        [],
    )


def test_a_hold_billing_did_not_answer_and_released_is_released_by_its_transaction(api: FakeAuthz) -> None:
    api.decision = lambda body, n: reply(200, held())
    client = api.sync_client()
    hold(client).release()
    api.decision = lambda body, n: error(503, "entitlement_unavailable", AUTHZ_ALLOWED)
    hold(client, transaction_id="t2").release()
    client.close()
    # Nothing is recorded; a hold that landed with its answer lost is released.
    assert api.to("/v1/entitlements/holds") == []
    assert api.to("/v1/entitlements/consume") == []
    assert len(api.to("/v1/entitlements/holds/hold_1/release")) == 1
    assert api.bodies("/v1/entitlements/holds/release") == [
        {"subject": {"type": "organization", "id": "org_acme"}, "transaction_id": "t2"}
    ]
    assert api.settle_errors == []


def test_a_hold_with_a_feature_denied_is_refused_while_billing_is_down(api: FakeAuthz) -> None:
    api.decision = lambda body, n: reply(200, held(on_unavailable={"llm_output_tokens": "deny"}))
    client = api.sync_client()
    hold(client).release()
    api.decision = lambda body, n: error(503, "entitlement_unavailable", AUTHZ_ALLOWED)
    with pytest.raises(EntitlementUnavailableError):
        hold(client, transaction_id="t2")


# --- async ----------------------------------------------------------------------------


async def test_async_require_and_consume(api: FakeAuthz) -> None:
    api.decision = lambda body, n: error(429, "consume_busy", retry_after="1") if n == 1 else reply(200, consumed())
    client = api.async_client()
    decision = await client.transactions.require_and_consume(
        principal(), permission="invoice_pay", resource=INVOICE, feature="ai_credits", transaction_id="t1", call=CALL
    )
    assert decision["allowed"] is True
    assert api.sleeps == [1.0]
    api.decision = lambda body, n: reply(200, refused("entitlement", "allowance_exhausted"))
    with pytest.raises(EntitlementRefusedError):
        await client.transactions.require_and_consume(
            principal(),
            permission="invoice_pay",
            resource=INVOICE,
            feature="ai_credits",
            transaction_id="t2",
            call=CALL,
        )
    with pytest.raises(BearerError):
        await client.transactions.require_and_consume(
            principal(),
            permission="invoice_pay",
            resource=INVOICE,
            feature="ai_credits",
            transaction_id="t3",
            call=CALL,
            scopes=["other"],
        )
    await client.close()


async def test_async_require_and_hold_settles_and_releases_in_tasks(api: FakeAuthz) -> None:
    api.decision = lambda body, n: reply(200, held())
    client = api.async_client()
    lines: Any = [{"feature": "llm_output_tokens", "quantity": 1000}]
    handle = await client.transactions.require_and_hold(
        principal(), permission="invoice_pay", resource=INVOICE, lines=lines, transaction_id="t1", call=CALL
    )
    assert isinstance(handle, AsyncDecisionHold)
    await handle.settle([{"feature": "llm_output_tokens", "quantity": 7}])
    async with await client.transactions.require_and_hold(
        principal(), permission="invoice_pay", resource=INVOICE, lines=lines, transaction_id="t2", call=CALL
    ) as second:
        await asyncio.sleep(0)
    assert not second.closed  # a block left without a settle leaves the hold to expire
    with pytest.raises(ValueError, match="boom"):
        async with await client.transactions.require_and_hold(
            principal(), permission="invoice_pay", resource=INVOICE, lines=lines, transaction_id="t3", call=CALL
        ):
            raise ValueError("boom")
    await client.close()
    assert len(api.to("/v1/entitlements/holds/hold_1/settle")) == 1
    assert len(api.to("/v1/entitlements/holds/hold_1/release")) == 1


async def test_async_settle_retried_then_given_up(api: FakeAuthz) -> None:
    api.decision = lambda body, n: reply(200, held())
    api.settle = lambda h, body, n: error(502, "bad_gateway")
    client = api.async_client()
    handle = await client.transactions.require_and_hold(
        principal(),
        permission="invoice_pay",
        resource=INVOICE,
        lines=[{"feature": "llm_output_tokens", "quantity": 1000}],
        transaction_id="t1",
        call=CALL,
    )
    await handle.settle([{"feature": "llm_output_tokens", "quantity": 7}])
    await asyncio.sleep(0.05)
    await client.close()
    (failure,) = api.settle_errors
    assert failure.code == "bad_gateway"
    assert len(api.to("/v1/entitlements/holds/hold_1/settle")) >= 2


async def test_async_refusal_by_authorization_releases_by_transaction(api: FakeAuthz) -> None:
    api.decision = lambda body, n: reply(200, refused("authorization", "outside_organization"))
    client = api.async_client()
    with pytest.raises(AuthorizationRefusedError) as err:
        await client.transactions.require_and_hold(
            principal(),
            permission="invoice_pay",
            resource=INVOICE,
            lines=[{"feature": "llm_output_tokens", "quantity": 1000}],
            transaction_id="t1",
            call=CALL,
        )
    assert err.value.reason == "outside_organization"
    await client.close()
    assert api.bodies("/v1/entitlements/holds/release") == [
        {"subject": {"type": "organization", "id": "org_acme"}, "transaction_id": "t1"}
    ]


async def test_async_on_unavailable(api: FakeAuthz) -> None:
    client = api.async_client()
    await client.transactions.require_and_consume(
        principal(), permission="p", resource=INVOICE, feature="ai_credits", transaction_id="t1", call=CALL
    )
    api.decision = lambda body, n: error(503, "entitlement_unavailable", AUTHZ_ALLOWED)
    decision = await client.transactions.require_and_consume(
        principal(),
        permission="p",
        resource=INVOICE,
        feature="ai_credits",
        transaction_id="t2",
        call=CALL,
        event_type="e",
    )
    assert decision["entitlement"] is None
    await client.close()
    assert [(b["transaction_id"], b["record_only"]) for b in api.bodies("/v1/entitlements/consume")] == [("t2", True)]


async def test_async_a_late_hold_records_each_line(api: FakeAuthz) -> None:
    api.decision = lambda body, n: reply(200, held())
    client = api.async_client()
    lines: list[DecisionHoldLine] = [
        {"feature": "llm_input_tokens", "quantity": 2000, "event_type": "llm_call", "properties": {"call": True}},
        {"feature": "llm_output_tokens", "quantity": 1000, "event_type": "llm_call"},
    ]
    api.decision = lambda body, n: reply(
        200, held(on_unavailable={"llm_input_tokens": "allow", "llm_output_tokens": "allow"})
    )
    await (
        await client.transactions.require_and_hold(
            principal(), permission="p", resource=INVOICE, lines=lines, transaction_id="t1", call=CALL
        )
    ).release()
    api.decision = lambda body, n: error(503, "entitlement_unavailable", AUTHZ_ALLOWED)
    api.consume = lambda body, n: error(503, "unavailable") if n == 2 else reply(200, consumed()["entitlement"])
    handle = await client.transactions.require_and_hold(
        principal(), permission="p", resource=INVOICE, lines=lines, transaction_id="t2", call=CALL
    )
    assert handle.hold_id is None
    await handle.settle(
        [{"feature": "llm_input_tokens", "quantity": 1830}, {"feature": "llm_output_tokens", "quantity": 7}]
    )
    for _ in range(500):  # the retry, on the loop
        if api.to("/v1/entitlements/holds/release"):
            break
        await asyncio.sleep(0.005)
    await client.close()
    # The second line got no answer: the retry resumes there, the first line recorded is not sent again.
    assert [
        (b["transaction_id"], b["quantity"], b["record_only"], b.get("properties"))
        for b in api.bodies("/v1/entitlements/consume")
    ] == [
        ("t2:1", "1830", True, {"call": True}),
        ("t2:2", "7", True, None),
        ("t2:2", "7", True, None),
    ]
    assert api.to("/v1/entitlements/holds") == []
    assert api.bodies("/v1/entitlements/holds/release") == [
        {"subject": {"type": "organization", "id": "org_acme"}, "transaction_id": "t2"}
    ]
    assert api.settle_errors == []


def test_async_settles_left_when_the_loop_ends_are_sent_at_exit(api: FakeAuthz) -> None:
    api.decision = lambda body, n: reply(200, held())
    api.settle = lambda h, body, n: error(503, "unavailable") if n == 1 else reply(200, {"object": "hold_settlement"})
    client = api.async_client()

    async def run() -> None:
        handle = await client.transactions.require_and_hold(
            principal(),
            permission="p",
            resource=INVOICE,
            lines=[{"feature": "llm_output_tokens", "quantity": 1000}],
            transaction_id="t1",
            call=CALL,
        )
        await handle.settle([{"feature": "llm_output_tokens", "quantity": 7}])
        await asyncio.sleep(0)

    asyncio.run(run())
    _transactions._send_at_exit()
    assert api.settle_errors == []
    assert len(api.to("/v1/entitlements/holds/hold_1/settle")) == 2


def test_a_third_party_clients_token_is_decided_by_its_token(api: FakeAuthz) -> None:
    client = api.sync_client()
    user = principal(
        client_id="https://client.example.com/oauth/metadata.json",
        is_delegated=False,
        actor=None,
        third_party_client=ThirdPartyClient("app_mcpclient", "cimd"),
    )
    pay(client, who=user)
    (body,) = api.bodies("/v1/transactions/authorize")
    assert body["token"] == TOKEN
    assert "third_party_client_id" not in body
