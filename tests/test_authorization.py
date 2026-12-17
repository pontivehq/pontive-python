from __future__ import annotations

import dataclasses
import json
import math
from collections.abc import Callable
from typing import Any

import httpx
import pytest

from pontive import (
    ApprovalContext,
    ApprovalRequiredError,
    ApprovalUnavailableError,
    AuthorizationClient,
    AuthorizationError,
    CheckDecision,
    CheckItem,
    ClientCredentials,
    ListingTooLargeError,
    Principal,
    PrincipalActor,
    ResourceRef,
    management_audience,
)
from pontive.authorization import authz_url_for
from tests.issuer import ISSUER, MockIssuer

AUTHZ = "https://authz.us.pontive.test/access/v1"


def principal(**kw: Any) -> Principal:
    base: dict[str, Any] = {
        "sub": "user_1",
        "kind": "user",
        "client_id": "app_1",
        "roles": (),
        "permissions": (),
        "scopes": ("docs:read",),
        "token": "the.access.token",
        "claims": {},
    }
    base.update(kw)
    return Principal(**base)


DELEGATED = principal(is_delegated=True, actor=PrincipalActor("agt_1", "agent"))


class Authz:
    def __init__(self, answer: Callable[[str, Any], httpx.Response]) -> None:
        self.answer = answer
        self.calls: list[tuple[str, Any, httpx.Request]] = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content) if request.content else None
        self.calls.append((request.url.path, body, request))
        return self.answer(request.url.path, body)


def client(authz: Authz, **kw: Any) -> AuthorizationClient:
    transport = httpx.MockTransport(authz.handler)
    kw.setdefault("management_url", "https://api.us.pontive.test")
    kw.setdefault("credential", "sk_test")
    return AuthorizationClient(
        **kw, http_client=httpx.Client(transport=transport), async_http_client=httpx.AsyncClient(transport=transport)
    )


def allow(path: str, body: Any) -> httpx.Response:
    if path.endswith("/evaluations"):
        return httpx.Response(200, json={"evaluations": [{"decision": True} for _ in body["evaluations"]]})
    return httpx.Response(200, json={"decision": True})


class TestCheck:
    def test_undelegated_by_subject(self) -> None:
        authz = Authz(allow)
        assert client(authz).check(principal(), "doc:read", ResourceRef("doc", "doc_1"))
        _, body, request = authz.calls[0]
        assert str(request.url) == f"{AUTHZ}/evaluation"
        assert request.headers["authorization"] == "Bearer sk_test"
        assert body == {
            "subject": {"type": "user", "id": "user_1"},
            "action": {"name": "doc:read"},
            "resource": {"type": "doc", "id": "doc_1"},
        }

    async def test_delegated_by_token_never_names_the_user(self) -> None:
        authz = Authz(
            lambda p, b: httpx.Response(200, json={"decision": True, "context": {"principal": {"scope": "docs:read"}}})
        )
        assert await client(authz).acheck(DELEGATED, "doc:read", ResourceRef("doc", "d"), scopes=["docs:read"])
        body = authz.calls[0][1]
        assert body["subject"] == {"type": "token", "id": "the.access.token"}
        assert "user_1" not in json.dumps(body)
        assert "the.access.token" not in str(authz.calls[0][2].url)

    async def test_a_check_by_token_names_the_api_the_token_was_verified_for(self) -> None:
        # pontive-spec 58 §12 finding 2: Pontive refuses a token minted for another API too.
        authz = Authz(
            lambda p, b: httpx.Response(200, json={"results": []} if p.endswith("/resource") else {"decision": True})
        )
        delegated = dataclasses.replace(DELEGATED, audience="https://api.acme.test")
        assert await client(authz).acheck(delegated, "doc:read", ResourceRef("doc", "d"))
        own = dataclasses.replace(principal(), audience="https://api.acme.test")
        assert client(authz).check(own, "doc:read", ResourceRef("doc", "d"), approval=ApprovalContext())
        client(authz).list_accessible(delegated, resource_type="doc", permission="doc:read")
        token = {"type": "token", "id": "the.access.token", "properties": {"audience": "https://api.acme.test"}}
        assert [call[1]["subject"] for call in authz.calls] == [token, token, token]
        # By subject, the audience is not sent: Pontive reads no token.
        client(authz).check(own, "doc:read", ResourceRef("doc", "d"))
        assert authz.calls[-1][1]["subject"] == {"type": "user", "id": "user_1"}

    def test_hosts(self) -> None:
        assert authz_url_for("https://api.us.pontive.com/v1") == "https://authz.us.pontive.com"
        assert authz_url_for("https://api.us.pontive.com/mgmt/v1/") == "https://authz.us.pontive.com"
        assert authz_url_for("http://localhost:8080/v1") == "http://localhost:8080"
        authz = Authz(allow)
        client(authz, authz_url="https://pdp.test/").check(principal(), "p", ResourceRef("doc", "d"))
        assert str(authz.calls[0][2].url) == "https://pdp.test/access/v1/evaluation"
        assert management_audience("https://api.us.pontive.com/v1/") == "https://api.us.pontive.com"

    def test_denial_and_scopes(self) -> None:
        deny = Authz(lambda p, b: httpx.Response(200, json={"decision": False}))
        assert not client(deny).check(principal(), "p", ResourceRef("doc", "d"))
        # Held to the scopes Pontive echoes for a delegated check, not the verified token's own.
        echo = Authz(
            lambda p, b: httpx.Response(200, json={"decision": True, "context": {"principal": {"scope": "x"}}})
        )
        assert not client(echo).check(DELEGATED, "p", ResourceRef("doc", "d"), scopes=["docs:read"])
        assert client(Authz(allow)).check(principal(), "p", ResourceRef("doc", "d"), scopes=["docs:read"])
        assert not client(Authz(allow)).check(principal(), "p", ResourceRef("doc", "d"), scopes=["docs:write"])

    @pytest.mark.parametrize(
        ("status", "body", "code"),
        [
            (400, {"error": {"code": "invalid_token", "message": "expired"}}, "invalid_token"),
            (403, {"error": "forbidden", "error_description": "no"}, "forbidden"),
            (403, {"code": "missing_permission", "message": "m"}, "missing_permission"),
            (502, None, None),
        ],
    )
    def test_refusals_raise(self, status: int, body: Any, code: str | None) -> None:
        authz = Authz(lambda p, b: httpx.Response(status, json=body) if body else httpx.Response(status, text="x"))
        with pytest.raises(AuthorizationError) as err:
            client(authz).check(principal(), "p", ResourceRef("doc", "d"))
        assert (err.value.status, err.value.code) == (status, code)

    def test_client_credentials_exchanged_once(self, issuer: MockIssuer) -> None:
        def token(form: dict[str, str], request: httpx.Request) -> httpx.Response:
            assert form["resource"] == "https://api.us.pontive.test"
            return httpx.Response(200, json={"access_token": "mgmt", "expires_in": 3600})

        issuer.token_handler = token
        authz = Authz(allow)

        def route(request: httpx.Request) -> httpx.Response:
            return issuer.handler(request) if str(request.url).startswith(ISSUER) else authz.handler(request)

        transport = httpx.MockTransport(route)
        c = AuthorizationClient(
            management_url="https://api.us.pontive.test/v1",
            issuer=ISSUER + "/",
            credential=ClientCredentials("sa_1", "s"),
            http_client=httpx.Client(transport=transport),
        )
        c.check(principal(), "p", ResourceRef("doc", "d"))
        c.check(principal(), "p", ResourceRef("doc", "d"))
        assert issuer.count("/oauth2/token") == 1
        assert authz.calls[1][2].headers["authorization"] == "Bearer mgmt"

    async def test_credential_functions(self) -> None:
        authz = Authz(allow)

        async def fetch() -> str:
            return "async-token"

        await client(authz, credential=fetch).acheck(principal(), "p", ResourceRef("doc", "d"))
        assert authz.calls[0][2].headers["authorization"] == "Bearer async-token"
        client(authz, credential=lambda: "sync-token").check(principal(), "p", ResourceRef("doc", "d"))
        assert authz.calls[1][2].headers["authorization"] == "Bearer sync-token"


class TestBatch:
    def test_chunks_of_100_in_order(self) -> None:
        authz = Authz(
            lambda p, b: httpx.Response(
                200, json={"evaluations": [{"decision": e["resource"]["id"].endswith("0")} for e in b["evaluations"]]}
            )
        )
        items = [CheckItem("p", ResourceRef("doc", f"d{i}")) for i in range(150)]
        answers = client(authz).check_batch(DELEGATED, items)
        assert len(authz.calls) == 2
        assert len(authz.calls[0][1]["evaluations"]) == 100
        assert authz.calls[0][1]["options"] == {"evaluations_semantic": "execute_all"}
        assert [bool(a) for a in answers] == [i % 10 == 0 for i in range(150)]
        assert client(authz).check_batch(DELEGATED, []) == []
        assert len(authz.calls) == 2

    def test_refuses_a_short_answer(self) -> None:
        authz = Authz(lambda p, b: httpx.Response(200, json={"evaluations": []}))
        with pytest.raises(AuthorizationError, match="0 of 1"):
            client(authz).check_batch(principal(), [CheckItem("p", ResourceRef("doc", "d"))])


def listing(
    ids: list[str], next_token: str | None = None, total: int | None = None, via: set[str] | None = None
) -> httpx.Response:
    page: dict[str, Any] = {}
    if next_token:
        page["next_token"] = next_token
    if total is not None:
        page["total"] = total
    results = [
        {
            "type": "doc",
            "id": i,
            "properties": {"name": i.upper(), "roles": ["viewer"], "via_descendant": i in (via or set())},
        }
        for i in ids
    ]
    return httpx.Response(200, json={"results": results, "page": page})


class TestList:
    def test_lists_by_token_with_context(self) -> None:
        authz = Authz(lambda p, b: listing(["d1", "d2"], "n1", 2))
        page = client(authz).list_accessible(
            DELEGATED, resource_type="doc", permission="doc:read", organization_id="org_1", limit=10, page_token="p0"
        )
        assert [r["id"] for r in page.data] == ["d1", "d2"]
        assert page.data[0]["name"] == "D1" and page.data[0]["resource_type"] == "doc"
        assert (page.next_page_token, page.total) == ("n1", 2)
        body = authz.calls[0][1]
        assert body == {
            "subject": {"type": "token", "id": "the.access.token"},
            "action": {"name": "doc:read"},
            "resource": {"type": "doc"},
            "context": {"organization_id": "org_1"},
            "page": {"token": "p0", "limit": 10},
        }

    def test_delegated_needs_a_permission_and_scopes_short_circuit(self) -> None:
        authz = Authz(allow)
        with pytest.raises(AuthorizationError) as err:
            client(authz).list_accessible(DELEGATED, resource_type="doc")
        assert err.value.code == "delegated_permission_required"
        assert client(authz).list_accessible(principal(), resource_type="doc", scopes=["docs:write"]).data == []
        assert authz.calls == []


class TestFilter:
    def test_batch_below_the_threshold(self) -> None:
        authz = Authz(
            lambda p, b: httpx.Response(
                200, json={"evaluations": [{"decision": e["resource"]["id"] != "b"} for e in b["evaluations"]]}
            )
        )
        chunks: list[dict[str, Any]] = [
            {"doc": "a", "n": 1},
            {"doc": "b", "n": 2},
            {"doc": "a", "n": 3},
            {"doc": None, "n": 4},
        ]
        kept = client(authz).filter_accessible(
            principal(), chunks, lambda c: c["doc"], resource_type="doc", permission="doc:read"
        )
        assert [c["n"] for c in kept] == [1, 3]
        assert len(authz.calls[0][1]["evaluations"]) == 2

    async def test_lists_above_the_threshold_and_drops_ancestors(self) -> None:
        pages = {None: listing(["a", "b"], "t2", via={"b"}), "t2": listing(["c"])}
        authz = Authz(lambda p, b: pages[b.get("page", {}).get("token")])
        items = ["a", "b", "c", "d"]
        kept = await client(authz).afilter_accessible(
            principal(), items, lambda i: i, resource_type="doc", permission="doc:read", threshold=0
        )
        assert kept == ["a", "c"]
        assert len(authz.calls) == 2

    def test_gives_up_past_max_listed(self) -> None:
        authz = Authz(lambda p, b: listing(["a"], "n", total=20_000))
        with pytest.raises(ListingTooLargeError):
            client(authz).filter_accessible(
                principal(), ["a"], lambda i: i, resource_type="doc", permission="p", threshold=0
            )
        endless = Authz(lambda p, b: listing(["a", "b"], "n"))
        with pytest.raises(ListingTooLargeError):
            client(endless).filter_accessible(
                principal(), ["a"], lambda i: i, resource_type="doc", permission="p", threshold=0, max_listed=5
            )

    def test_infinite_threshold_always_checks(self) -> None:
        authz = Authz(allow)
        ids = [str(i) for i in range(250)]
        kept = client(authz).filter_accessible(
            principal(), ids, lambda i: i, resource_type="doc", permission="p", threshold=math.inf
        )
        assert kept == ids and len(authz.calls) == 3

    def test_needs_type_and_permission(self) -> None:
        with pytest.raises(ValueError, match="permission"):
            client(Authz(allow)).filter_accessible(principal(), ["a"], lambda i: i, resource_type="doc", permission="")


APPROVAL_CONTEXT: dict[str, Any] = {
    "reason": "approval_required",
    "approval_request": {
        "id": "apr_1",
        "status": "pending",
        "url": "https://auth.acme.test/approve?approval_request=apr_1",
        "expires_at": "2026-12-09T05:10:00Z",
        "retry_after": 5,
    },
}


def needs_approval(path: str, body: Any) -> httpx.Response:
    return httpx.Response(200, json={"decision": False, "context": APPROVAL_CONTEXT})


class TestApprovals:
    def test_check_raises_with_the_request(self) -> None:
        authz = Authz(needs_approval)
        with pytest.raises(ApprovalRequiredError) as err:
            client(authz).check(principal(), "invoice_pay", ResourceRef("invoice", "res_1"))
        assert err.value.request_id == "apr_1" and err.value.retry_after == 5
        assert err.value.approval_url == "https://auth.acme.test/approve?approval_request=apr_1"
        assert err.value.resource == ResourceRef("invoice", "res_1")
        # A plain check carries no approval context: it never creates a request.
        assert "context" not in authz.calls[0][1]

    async def test_action_check_goes_by_token_with_the_context(self) -> None:
        authz = Authz(allow)
        approval = ApprovalContext(summary="Pay INV-0042", details_digest="sha256:ab", request_id="apr_1")
        assert await client(authz).acheck(
            principal(), "invoice_pay", ResourceRef("invoice", "res_1"), approval=approval
        )
        assert authz.calls[0][1] == {
            "subject": {"type": "token", "id": "the.access.token"},
            "action": {"name": "invoice_pay"},
            "resource": {"type": "invoice", "id": "res_1"},
            "context": {
                "approval": {"summary": "Pay INV-0042", "details_digest": "sha256:ab"},
                "approval_request_id": "apr_1",
            },
        }
        client(authz).check(principal(), "p", ResourceRef("doc", "d"), approval=ApprovalContext())
        assert authz.calls[1][1]["context"] == {"approval": {}}

    def test_denied_and_limits_raise_with_their_reason(self) -> None:
        denied = Authz(
            lambda p, b: httpx.Response(
                200,
                json={"decision": False, "context": {"reason": "approval_denied", "approval_request": {"id": "apr_9"}}},
            )
        )
        with pytest.raises(ApprovalRequiredError) as err:
            client(denied).check(principal(), "p", ResourceRef("doc", "d"), approval=ApprovalContext())
        assert (err.value.reason, err.value.request_id) == ("approval_denied", "apr_9")
        # Another reason for a denial stays a denial.
        other = Authz(lambda p, b: httpx.Response(200, json={"decision": False, "context": {"reason": "no_grant"}}))
        assert not client(other).check(principal(), "p", ResourceRef("doc", "d"))

    def test_without_the_scopes_there_is_nothing_to_approve(self) -> None:
        assert not client(Authz(needs_approval)).check(principal(), "p", ResourceRef("doc", "d"), scopes=["docs:write"])

    async def test_scopes_are_tested_before_anything_is_asked(self) -> None:
        # pontive-spec 56 D7: an action check without the scopes never makes or spends an approval.
        authz = Authz(needs_approval)
        c = client(authz)
        doc = ResourceRef("doc", "d")
        assert not c.check(principal(), "p", doc, scopes=["docs:write"], approval=ApprovalContext())
        assert not await c.acheck(DELEGATED, "p", doc, scopes=["docs:write"], approval=ApprovalContext())
        assert c.check_batch(principal(), [CheckItem("p", doc)], scopes=["docs:write"]) == [CheckDecision(False)]
        assert authz.calls == []

    def test_api_scope_check(self) -> None:
        authz = Authz(allow)
        assert client(authz).check_api_scope(
            DELEGATED, "files:write", api_id="api_1", tool="write_file", approval=ApprovalContext(summary="Call Write")
        )
        assert authz.calls[0][1] == {
            "subject": {"type": "token", "id": "the.access.token"},
            "action": {"name": "files:write"},
            "resource": {"type": "sys_api", "id": "api_1"},
            "context": {"tool": "write_file", "approval": {"summary": "Call Write"}},
        }
        with pytest.raises(ApprovalRequiredError) as err:
            client(Authz(needs_approval)).check_api_scope(DELEGATED, "files:write", api_id="api_1")
        assert err.value.permission == "files:write" and err.value.resource is None

    def test_batch_answers_per_item(self) -> None:
        authz = Authz(
            lambda p, b: httpx.Response(
                200,
                json={
                    "evaluations": [
                        {"decision": True},
                        {"decision": False, "context": APPROVAL_CONTEXT},
                        {"decision": False},
                    ]
                },
            )
        )
        items = [CheckItem("p", ResourceRef("doc", d)) for d in ("a", "b", "c")]
        answers = client(authz).check_batch(principal(), items)
        assert [bool(a) for a in answers] == [True, False, False]
        assert answers[0].approval is None and answers[2].approval is None
        gated = answers[1].approval
        assert gated is not None and gated.request_id == "apr_1" and gated.resource == ResourceRef("doc", "b")

    @pytest.mark.parametrize(("on_approval", "kept"), [("exclude", ["a"]), ("include", ["a", "b"])])
    def test_filter_by_batch(self, on_approval: Any, kept: list[str]) -> None:
        authz = Authz(
            lambda p, b: httpx.Response(
                200, json={"evaluations": [{"decision": True}, {"decision": False, "context": APPROVAL_CONTEXT}]}
            )
        )
        got = client(authz).filter_accessible(
            principal(), ["a", "b"], lambda i: i, resource_type="doc", permission="p", on_approval=on_approval
        )
        assert got == kept
        # Gated items are left out by default.
        assert client(authz).filter_accessible(
            principal(), ["a", "b"], lambda i: i, resource_type="doc", permission="p"
        ) == ["a"]
        with pytest.raises(ApprovalRequiredError) as err:
            client(authz).filter_accessible(
                principal(), ["a", "b"], lambda i: i, resource_type="doc", permission="p", on_approval="raise"
            )
        assert err.value.resource == ResourceRef("doc", "b")

    async def test_listing_rows_and_filter_by_listing(self) -> None:
        def answer(path: str, body: Any) -> httpx.Response:
            return httpx.Response(
                200,
                json={
                    "results": [
                        {"type": "doc", "id": "a", "properties": {"name": "A"}},
                        {"type": "doc", "id": "b", "properties": {"name": "B", "approval_required": True}},
                    ],
                    "page": {},
                },
            )

        authz = Authz(answer)
        page = client(authz).list_accessible(principal(), resource_type="doc", permission="p")
        assert [r["approval_required"] for r in page.data] == [False, True]
        kept = await client(authz).afilter_accessible(
            principal(),
            ["a", "b"],
            lambda i: i,
            resource_type="doc",
            permission="p",
            threshold=0,
        )
        assert kept == ["a"]
        with pytest.raises(ApprovalRequiredError) as err:
            await client(authz).afilter_accessible(
                principal(),
                ["a", "b"],
                lambda i: i,
                resource_type="doc",
                permission="p",
                threshold=0,
                on_approval="raise",
            )
        assert err.value.request is None and err.value.resource == ResourceRef("doc", "b")


class TestActionChecksFailClosed:
    @pytest.mark.parametrize(
        "answer",
        [
            lambda p, b: httpx.Response(401, json={"error": {"code": "unauthorized"}}),
            lambda p, b: httpx.Response(403, json={"error": {"code": "forbidden"}}),
            lambda p, b: httpx.Response(502, text="bad gateway"),
            lambda p, b: httpx.Response(200, text="not json"),
        ],
        ids=["401", "403", "502", "not-json"],
    )
    async def test_unanswered_action_checks(self, answer: Any) -> None:
        authz = Authz(answer)
        res = ResourceRef("invoice", "res_1")
        with pytest.raises(ApprovalUnavailableError):
            client(authz).check(principal(), "invoice_pay", res, approval=ApprovalContext())
        with pytest.raises(ApprovalUnavailableError):
            await client(authz).acheck(principal(), "invoice_pay", res, approval=ApprovalContext())
        with pytest.raises(ApprovalUnavailableError):
            client(authz).check_api_scope(DELEGATED, "files:write", api_id="api_1")
        with pytest.raises(ApprovalUnavailableError):
            await client(authz).acheck_api_scope(DELEGATED, "files:write", api_id="api_1")

    async def test_unreachable(self) -> None:
        def down(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("refused", request=request)

        transport = httpx.MockTransport(down)
        c = AuthorizationClient(
            management_url="https://api.us.pontive.test",
            credential="sk",
            http_client=httpx.Client(transport=transport),
            async_http_client=httpx.AsyncClient(transport=transport),
        )
        with pytest.raises(ApprovalUnavailableError):
            c.check(principal(), "p", ResourceRef("doc", "d"), approval=ApprovalContext())
        with pytest.raises(ApprovalUnavailableError):
            await c.acheck_api_scope(DELEGATED, "s", api_id="api_1")
        # A check that is not an action check keeps its own errors.
        with pytest.raises(httpx.ConnectError):
            c.check(principal(), "p", ResourceRef("doc", "d"))

    def test_a_bad_request_and_plain_checks_keep_their_errors(self) -> None:
        bad = Authz(lambda p, b: httpx.Response(400, json={"error": {"code": "invalid_token"}}))
        with pytest.raises(AuthorizationError) as err:
            client(bad).check(principal(), "p", ResourceRef("doc", "d"), approval=ApprovalContext())
        assert type(err.value) is AuthorizationError and err.value.code == "invalid_token"
        refused = Authz(lambda p, b: httpx.Response(401, json={"error": {"code": "unauthorized"}}))
        with pytest.raises(AuthorizationError):
            client(refused).check(principal(), "p", ResourceRef("doc", "d"))
        with pytest.raises(AuthorizationError):
            client(refused).check_batch(principal(), [CheckItem("p", ResourceRef("doc", "d"))])
        with pytest.raises(AuthorizationError):
            client(refused).filter_accessible(principal(), ["d"], lambda i: i, resource_type="doc", permission="p")
