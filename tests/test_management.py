from __future__ import annotations

import email.utils
import json
import time
from collections.abc import Callable
from typing import Any
from urllib.parse import parse_qs

import httpx
import pytest

from pontive import ClientCredentials, ConfigurationError
from pontive.management import (
    ActorLimitConflictError,
    ActorLimitFromPlanError,
    ActorLimitMeasureUnsupportedError,
    ActorLimitNotAllowedError,
    ActorLimitNotEditableError,
    ActorLimitQuotaReachedError,
    ActorLimitTargetInvalidError,
    APIConnectionError,
    APIError,
    AsyncPontive,
    ConflictError,
    ConsumeBusyError,
    IdempotencyKeyExhaustedError,
    IdempotencyKeyReusedError,
    NotFoundError,
    PermissionDeniedError,
    Pontive,
    RateLimitError,
    UnprocessableEntityError,
    secret_key_region,
)
from pontive.management import types as t

KEY = "pontive_sk_sandbox_eu_abcdefghijklmnopqrstuvwxyz012345"
API = "https://api.test.example"

Handler = Callable[[httpx.Request, int], httpx.Response]


def reply(status: int, body: Any = None, headers: dict[str, str] | None = None) -> httpx.Response:
    return (
        httpx.Response(status, json=body, headers=headers)
        if body is not None
        else httpx.Response(status, headers=headers)
    )


class Recorder:
    def __init__(self, handle: Handler) -> None:
        self.handle = handle
        self.calls: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        request.read()
        self.calls.append(request)
        return self.handle(request, len(self.calls))


def client(handle: Handler, **kwargs: Any) -> tuple[Pontive, Recorder]:
    rec = Recorder(handle)
    options: dict[str, Any] = {"secret_key": KEY, "management_url": f"{API}/v1", "env": {}, **kwargs}
    c = Pontive(http_client=httpx.Client(transport=httpx.MockTransport(rec)), **options)
    c._core.config.sleep = lambda _: None
    return c, rec


def test_hosts_come_from_the_secret_keys_region() -> None:
    rec = Recorder(lambda r, n: reply(200, {}))
    c = Pontive(secret_key=KEY, env={}, http_client=httpx.Client(transport=httpx.MockTransport(rec)))
    c.users.get("user_1")
    c.authz.evaluate_access({})
    c.billing.usage.create_events([{"event_type": "api_call"}])
    assert [str(r.url) for r in rec.calls] == [
        "https://api.eu.pontive.com/v1/users/user_1",
        "https://authz.eu.pontive.com/access/v1/evaluation",
        "https://ingest.eu.pontive.com/v1/usage/events",
    ]
    assert secret_key_region("pontive_sk_au_x") == "au"
    assert secret_key_region("pontive_sk_sandbox_us_x") == "us"
    assert secret_key_region("pontive_sk_live_au_x") is None
    assert secret_key_region("sk_live_x") is None


def test_config_falls_back_to_the_environment() -> None:
    rec = Recorder(lambda r, n: reply(200, {}))
    c = Pontive(
        env={"PONTIVE_SECRET_KEY": "pontive_sk_au_k", "PONTIVE_INSTANCE_ID": "ins_1"},
        http_client=httpx.Client(transport=httpx.MockTransport(rec)),
    )
    c.users.get("user_1")
    assert rec.calls[0].url.host == "api.au.pontive.com"
    assert rec.calls[0].headers["authorization"] == "Bearer pontive_sk_au_k"
    assert rec.calls[0].headers["x-pontive-instance-id"] == "ins_1"


def test_config_errors() -> None:
    with pytest.raises(ConfigurationError, match="no credential"):
        Pontive(env={})
    with pytest.raises(ConfigurationError, match="no region"):
        Pontive(token="t", env={})
    with pytest.raises(ConfigurationError, match="issuer"):
        Pontive(client_credentials=ClientCredentials("svc", "s"), region="us", env={})
    Pontive(token="t", issuer="https://acme.auth.us.pontive.app", env={})


def test_a_get_sends_the_key_escapes_and_decodes() -> None:
    c, rec = client(lambda r, n: reply(200, {"id": "user_1", "email": "a@example.com"}))
    user = c.users.get("a/b c")
    assert user["email"] == "a@example.com"
    assert rec.calls[0].url.raw_path == b"/v1/users/a%2Fb%20c"
    assert rec.calls[0].headers["authorization"] == f"Bearer {KEY}"
    assert rec.calls[0].headers["user-agent"].startswith("pontive-python/")
    assert "x-idempotency-key" not in rec.calls[0].headers


def test_query_arrays_booleans_and_headers() -> None:
    c, rec = client(lambda r, n: reply(200, {"data": [], "pagination": {"page": 1, "total_pages": 1}}))
    c.organizations.list_members("org_1", roles=["admin", "member"], limit=5)
    assert parse_qs(rec.calls[0].url.query.decode()) == {"roles": ["admin", "member"], "limit": ["5"]}
    c.users.list(exclude_any_organization=False)
    assert rec.calls[1].url.query == b"exclude_any_organization=false"
    c.authn.password_policy.update({"min_length": 12}, if_match='"v3"')
    assert rec.calls[2].method == "PATCH"
    assert rec.calls[2].headers["if-match"] == '"v3"'
    assert json.loads(rec.calls[2].content) == {"min_length": 12}


def test_a_503_is_retried_with_the_same_idempotency_key() -> None:
    c, rec = client(
        lambda r, n: (
            reply(503, {"error": {"code": "service_unavailable"}}, {"retry-after": "1"})
            if n < 3
            else reply(201, {"id": "cus_1"})
        )
    )
    waits: list[float] = []
    c._core.config.sleep = waits.append
    customer = c.billing.customers.create({"name": "Acme"})
    assert customer["id"] == "cus_1"
    keys = [r.headers["x-idempotency-key"] for r in rec.calls]
    assert len(keys) == 3
    assert len(set(keys)) == 1
    assert len(keys[0]) == 36
    assert waits == [1.0, 1.0]
    c.billing.customers.create({}, request_options={"idempotency_key": "mine"})
    assert rec.calls[3].headers["x-idempotency-key"] == "mine"


def test_a_post_without_a_key_is_retried_only_on_a_429() -> None:
    status = {"value": 500}
    c, rec = client(lambda r, n: reply(status["value"], {"error": {"code": "x"}}))
    with pytest.raises(Exception, match="500"):
        c.users.unlock("user_1")
    assert len(rec.calls) == 1
    status["value"] = 429
    with pytest.raises(RateLimitError):
        c.users.unlock("user_1")
    assert len(rec.calls) == 4
    status["value"] = 503
    with pytest.raises(Exception, match="503"):
        c.users.get("user_1", request_options={"max_retries": 0})
    assert len(rec.calls) == 5


def test_errors_carry_the_envelope() -> None:
    c, _ = client(
        lambda r, n: reply(
            422,
            {
                "error": {
                    "type": "validation_error",
                    "code": "invalid_email",
                    "message": "not an email",
                    "param": "email",
                    "details": [{"field": "email", "code": "invalid_email"}],
                }
            },
            {"x-request-id": "req_42"},
        )
    )
    with pytest.raises(UnprocessableEntityError) as caught:
        c.users.create({"email": "nope"})
    err = caught.value
    assert (err.status, err.code, err.type, err.param, err.request_id) == (
        422,
        "invalid_email",
        "validation_error",
        "email",
        "req_42",
    )
    assert len(err.details) == 1
    assert "invalid_email" in str(err)
    nf, _ = client(lambda r, n: reply(404, {"error": {"code": "not_found"}}))
    with pytest.raises(NotFoundError):
        nf.users.get("user_x")


@pytest.mark.parametrize(
    ("code", "status", "kind", "parent"),
    [
        ("actor_limit_conflict", 409, ActorLimitConflictError, ConflictError),
        ("actor_limit_quota_reached", 409, ActorLimitQuotaReachedError, ConflictError),
        ("actor_limit_from_plan", 409, ActorLimitFromPlanError, ConflictError),
        ("actor_limit_not_allowed", 403, ActorLimitNotAllowedError, PermissionDeniedError),
        ("actor_limit_not_editable", 403, ActorLimitNotEditableError, PermissionDeniedError),
        ("actor_limit_target_invalid", 422, ActorLimitTargetInvalidError, UnprocessableEntityError),
        ("actor_limit_measure_unsupported", 422, ActorLimitMeasureUnsupportedError, UnprocessableEntityError),
        ("consume_busy", 429, ConsumeBusyError, RateLimitError),
        ("idempotency_key_reused", 422, IdempotencyKeyReusedError, UnprocessableEntityError),
        ("idempotency_key_exhausted", 422, IdempotencyKeyExhaustedError, UnprocessableEntityError),
    ],
)
def test_actor_limit_refusals_are_typed(code: str, status: int, kind: type[APIError], parent: type[APIError]) -> None:
    """pontive-spec 39, Error Handling: each actor-limit refusal, consume_busy and the two replay codes is its own class."""
    c, _ = client(
        lambda r, n: reply(status, {"error": {"code": code, "param": "target.actor_id"}}, {"retry-after": "0"})
    )
    with pytest.raises(kind) as caught:
        c.billing.actor_limits.update("alim_1", {"allowance": "10"})
    assert isinstance(caught.value, parent)
    assert (caught.value.status, caught.value.code, caught.value.param) == (status, code, "target.actor_id")


def test_a_code_keeps_its_class_to_its_documented_status() -> None:
    c, _ = client(lambda r, n: reply(422, {"error": {"code": "actor_limit_conflict"}}))
    with pytest.raises(UnprocessableEntityError) as caught:
        c.billing.actor_limits.create({"customer_id": "cus_1"})
    assert not isinstance(caught.value, ActorLimitConflictError)
    odd, _ = client(lambda r, n: reply(409, {"error": {"code": ["not", "a", "string"]}}))
    with pytest.raises(ConflictError):
        odd.billing.actor_limits.create({})


def test_a_429_left_after_the_retries_names_its_retry_after() -> None:
    busy, rec = client(lambda r, n: reply(429, {"error": {"code": "consume_busy"}}, {"retry-after": "0"}))
    with pytest.raises(ConsumeBusyError) as caught:
        busy.billing.entitlements.consume({"customer_id": "cus_1", "feature": "f", "transaction_id": "tx_1"})
    assert caught.value.retry_after == 0.0
    assert len(rec.calls) == 3
    assert len({r.content for r in rec.calls}) == 1

    date = email.utils.formatdate(time.time() + 30, usegmt=True)
    limited, _ = client(lambda r, n: reply(429, {"error": {"code": "rate_limited"}}, {"retry-after": date}))
    with pytest.raises(RateLimitError) as late:
        limited.users.get("user_1", request_options={"max_retries": 0})
    assert not isinstance(late.value, ConsumeBusyError)
    assert late.value.retry_after is not None and 25 < late.value.retry_after <= 30

    bare, _ = client(lambda r, n: reply(429, {"error": {"code": "rate_limited"}}))
    with pytest.raises(RateLimitError) as none:
        bare.users.get("user_1", request_options={"max_retries": 0})
    assert none.value.retry_after is None


def test_a_network_failure_is_a_connection_error() -> None:
    def fail(request: httpx.Request, n: int) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    c, rec = client(fail)
    with pytest.raises(APIConnectionError):
        c.users.get("user_1")
    assert len(rec.calls) == 3


def test_on_response_reads_the_etag_and_files_are_bytes() -> None:
    def handle(r: httpx.Request, n: int) -> httpx.Response:
        if r.url.path.endswith("/pdf"):
            return httpx.Response(200, content=b"%PDF-1.7", headers={"content-type": "application/pdf"})
        return reply(200, {"min_length": 10}, {"etag": '"v7"'})

    c, rec = client(handle)
    seen: list[httpx.Response] = []
    policy = c.authn.password_policy.get(request_options={"on_response": seen.append})
    assert policy["min_length"] == 10
    assert seen[0].headers["etag"] == '"v7"'
    assert c.billing.invoices.get_pdf("in_1") == b"%PDF-1.7"
    assert rec.calls[1].headers["accept"] == "*/*"


def test_no_content_is_none() -> None:
    c, _ = client(lambda r, n: httpx.Response(204))
    c.users.delete("user_1")


def test_entitlements_are_checked_for_an_organization_with_no_context_organization() -> None:
    # There is no user billing subject: a subject is an organization or an
    # external id, resolved to its own Customer, with no context organization
    # to act in (pontive-spec 54-personal-organizations.md, D10).
    c, rec = client(lambda r, n: reply(200, {"object": "entitlement_check", "allowed": True}))
    c.billing.entitlements.check({"subject": {"type": "organization", "id": "org_1"}, "feature": "sso"})
    assert str(rec.calls[0].url) == "https://authz.test.example/v1/entitlements/check"
    assert json.loads(rec.calls[0].content) == {"subject": {"type": "organization", "id": "org_1"}, "feature": "sso"}
    c.billing.entitlements.get(subject_type="organization", subject_id="org_1")
    assert parse_qs(rec.calls[1].url.query.decode()) == {"subject_type": ["organization"], "subject_id": ["org_1"]}

    assert "context_organization_id" not in t.CheckEntitlementRequest.__annotations__
    assert "context_organization_id" not in t.EntitlementSet.__annotations__
    get: Any = c.billing.entitlements.get
    with pytest.raises(TypeError, match="context_organization_id"):
        get(subject_type="organization", subject_id="org_1", context_organization_id="org_1")


def page_handler(r: httpx.Request, n: int) -> httpx.Response:
    if r.url.params.get("page") == "2":
        return reply(200, {"data": [{"id": "user_3"}], "pagination": {"page": 2, "total_pages": 2}})
    return reply(200, {"data": [{"id": "user_1"}, {"id": "user_2"}], "pagination": {"page": 1, "total_pages": 2}})


def test_pages_are_walked() -> None:
    c, rec = client(page_handler)
    assert [u["id"] for u in c.users.list(limit=2)] == ["user_1", "user_2", "user_3"]
    assert [dict(r.url.params) for r in rec.calls] == [{"limit": "2"}, {"limit": "2", "page": "2"}]
    first = c.users.list()
    assert [u["id"] for u in first.data] == ["user_1", "user_2"]
    assert first.has_next_page()
    assert not first.next_page().has_next_page()


def test_cursors_are_walked() -> None:
    c, rec = client(
        lambda r, n: (
            reply(200, {"data": [{"id": "b"}], "next_cursor": ""})
            if r.url.params.get("after") == "c1"
            else reply(200, {"data": [{"id": "a"}], "next_cursor": "c1"})
        )
    )
    assert [e["id"] for e in c.logs.list_audit_logs(action=["user.*"])] == ["a", "b"]
    assert rec.calls[1].url.params.get_list("action") == ["user.*"]
    assert rec.calls[1].url.params["after"] == "c1"


def test_client_credentials_are_exchanged_and_renewed_on_a_401() -> None:
    issuer = "https://acme.auth.us.pontive.app"
    issued = {"n": 0}
    forms: list[dict[str, list[str]]] = []
    api_calls = {"n": 0}

    def handle(r: httpx.Request, n: int) -> httpx.Response:
        if r.url.path == "/.well-known/openid-configuration":
            return reply(
                200,
                {
                    "issuer": issuer,
                    "token_endpoint": f"{issuer}/oauth2/token",
                    "jwks_uri": f"{issuer}/jwks",
                    "authorization_endpoint": f"{issuer}/a",
                },
            )
        if r.url.path == "/oauth2/token":
            forms.append(parse_qs(r.content.decode()))
            issued["n"] += 1
            return reply(200, {"access_token": f"tok{issued['n']}", "token_type": "Bearer", "expires_in": 3600})
        api_calls["n"] += 1
        if r.headers["authorization"] == "Bearer tok1" and api_calls["n"] > 1:
            return reply(401, {"error": {"code": "invalid_token"}})
        return reply(200, {"id": "user_1"})

    rec = Recorder(handle)
    c = Pontive(
        client_credentials=ClientCredentials("sa_1", "s"),
        issuer=issuer,
        env={},
        http_client=httpx.Client(transport=httpx.MockTransport(rec)),
    )
    c.users.get("user_1")
    c.users.get("user_1")
    assert issued["n"] == 2
    assert forms[0]["grant_type"] == ["client_credentials"]
    assert forms[0]["resource"] == ["https://api.us.pontive.com"]
    auths = [r.headers["authorization"] for r in rec.calls if r.url.host == "api.us.pontive.com"]
    assert auths == ["Bearer tok1", "Bearer tok1", "Bearer tok2"]


def test_me_is_served_on_the_auth_domain() -> None:
    rec = Recorder(lambda r, n: reply(200, {"id": "user_1"}))
    c = Pontive(
        token="me-token",
        issuer="https://login.acme.com/",
        env={},
        http_client=httpx.Client(transport=httpx.MockTransport(rec)),
    )
    c.me.get()
    assert str(rec.calls[0].url) == "https://login.acme.com/v1/me"
    assert rec.calls[0].headers["authorization"] == "Bearer me-token"
    with pytest.raises(ConfigurationError, match="no region"):
        c.users.get("user_1")
    keyed, _ = client(lambda r, n: reply(200, {}))
    with pytest.raises(ConfigurationError, match="issuer"):
        keyed.me.get()


async def test_the_async_client() -> None:
    calls: list[httpx.Request] = []

    async def handle(r: httpx.Request) -> httpx.Response:
        calls.append(r)
        if r.url.path == "/v1/users":
            return page_handler(r, len(calls))
        if r.url.path == "/v1/users/user_x":
            return reply(404, {"error": {"code": "not_found"}})
        return reply(200, {"id": "user_1"})

    c = AsyncPontive(
        secret_key=KEY,
        management_url=API,
        env={},
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(handle)),
    )
    user = await c.users.get("user_1")
    assert user["id"] == "user_1"
    ids = [u["id"] async for u in c.users.list()]
    assert ids == ["user_1", "user_2", "user_3"]
    first = await c.users.list()
    assert len(first.data) == 2
    assert first.has_next_page()
    second = await first.next_page()
    assert not second.has_next_page()
    with pytest.raises(NotFoundError):
        await c.users.get("user_x")
