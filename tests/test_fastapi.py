from __future__ import annotations

import json
import time
from typing import Any

import httpx
import pytest
from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient

from pontive import ACCESS_COOKIE, SESSION_HINT_COOKIE, Principal, ResourceServer, ServerAuth, Session, call_digest
from pontive.fastapi import PontiveMiddleware, add_resource_server, get_session, require_bearer, require_session
from tests.conftest import Clock
from tests.flows import location_of, login_params
from tests.issuer import CLIENT_ID, CLIENT_SECRET, FLOW_COOKIE, ISSUER, RESOURCE, SESSION_SECRET, MockIssuer, form_of
from tests.test_server_auth import Tokens

APP = "https://app.acme.test"


def rs_app(issuer: MockIssuer) -> TestClient:
    rs = ResourceServer(
        issuer=ISSUER, resource=RESOURCE, scopes=["files:read"], secret_key="pontive_sk_us_test", **issuer.clients()
    )
    app = FastAPI()
    add_resource_server(app, rs)

    @app.get("/files")
    async def files(principal: Principal = Depends(require_bearer(rs, scopes=["files:read"]))) -> dict[str, Any]:
        return {"sub": principal.sub}

    @app.get("/admin")
    async def admin(principal: Principal = Depends(require_bearer(rs, roles=["admin"]))) -> dict[str, Any]:
        return {"sub": principal.sub}

    @app.post("/invoices/pay")
    async def pay(principal: Principal = Depends(require_bearer(rs, permissions=["invoice:pay"]))) -> dict[str, Any]:
        return {"sub": principal.sub}

    return TestClient(app, base_url=RESOURCE)


class TestResourceServer:
    def test_principal(self, issuer: MockIssuer) -> None:
        client = rs_app(issuer)
        res = client.get("/files", headers={"authorization": f"Bearer {issuer.access_token()}"})
        assert res.status_code == 200 and res.json() == {"sub": "user_1"}

    def test_challenges(self, issuer: MockIssuer) -> None:
        client = rs_app(issuer)
        res = client.get("/files")
        assert res.status_code == 401
        assert res.json() == {"error": "unauthorized", "error_description": "a bearer token is required"}
        assert res.headers["www-authenticate"].startswith('Bearer resource_metadata="https://api.acme.test/')
        res = client.get("/files", headers={"authorization": f"Bearer {issuer.access_token(scope='other')}"})
        assert res.status_code == 403 and res.json()["error"] == "insufficient_scope"
        res = client.get("/admin", headers={"authorization": f"Bearer {issuer.access_token()}"})
        assert res.status_code == 403 and res.json()["error"] == "insufficient_permission"

    def test_approval_required(self, issuer: MockIssuer) -> None:
        answers = [
            {
                "decision": False,
                "context": {
                    "reason": "approval_required",
                    "approval_request": {
                        "id": "apr_1",
                        "status": "pending",
                        "url": "https://a.test/approve",
                        "retry_after": 5,
                    },
                },
            },
            {"decision": True},
        ]
        issuer.extra["https://authz.us.pontive.com"] = lambda r: httpx.Response(200, json=answers.pop(0))
        client = rs_app(issuer)
        token = issuer.access_token(instance="inst_1", approval_permissions=["invoice:pay"])
        res = client.post("/invoices/pay", headers={"authorization": f"Bearer {token}"})
        assert res.status_code == 403 and res.headers["retry-after"] == "5"
        assert res.json() == {
            "error": {
                "code": "approval_required",
                "approval_request_id": "apr_1",
                "approval_url": "https://a.test/approve",
                "retry_after": 5,
            }
        }
        res = client.post("/invoices/pay", headers={"authorization": f"Bearer {token}"})
        assert res.status_code == 200

    @pytest.mark.parametrize("status", [401, 403, 503, 0])
    def test_approval_unavailable_is_a_403_never_a_500(self, issuer: MockIssuer, status: int) -> None:
        def authz(request: httpx.Request) -> httpx.Response:
            if not status:
                raise httpx.ConnectError("refused", request=request)
            return httpx.Response(status, json={"error": {"code": "refused"}})

        issuer.extra["https://authz.us.pontive.com"] = authz
        client = rs_app(issuer)
        token = issuer.access_token(org_id="org_1", approval_permissions=["invoice:pay"])
        res = client.post("/invoices/pay", headers={"authorization": f"Bearer {token}"})
        assert res.status_code == 403
        assert res.json() == {"error": {"code": "approval_unavailable"}}

    def test_metadata_routes(self, issuer: MockIssuer) -> None:
        client = rs_app(issuer)
        res = client.get("/.well-known/oauth-protected-resource")
        assert res.status_code == 200 and res.json()["scopes_supported"] == ["files:read"]
        assert res.headers["access-control-allow-origin"] == "*"
        pre = client.options("/.well-known/oauth-protected-resource")
        assert pre.status_code == 204


def session_app(issuer: MockIssuer, **kwargs: Any) -> tuple[TestClient, ServerAuth]:
    options: dict[str, Any] = {
        "issuer": ISSUER,
        "client_id": CLIENT_ID,
        "client_secret": CLIENT_SECRET,
        "session_secret": SESSION_SECRET,
        "env": {},
    }
    options.update(kwargs)
    auth = ServerAuth(**options, **issuer.clients())
    app = FastAPI()
    app.add_middleware(PontiveMiddleware, auth=auth)

    @app.get("/me")
    async def me(session: Session | None = Depends(get_session)) -> dict[str, Any]:
        return {"user": session.user.id if session else None, "gen": session.claims.get("gen") if session else None}

    @app.get("/private")
    async def private(session: Session = Depends(require_session)) -> dict[str, Any]:
        return {"email": session.user.email}

    @app.post("/echo")
    async def echo(request: Request) -> Response:
        return Response(await request.body())

    return TestClient(app, base_url=APP, follow_redirects=False), auth


def sign_in(client: TestClient, tokens: Tokens) -> None:
    login = client.get("/api/auth/login?returnTo=/me")
    assert login.status_code == 302
    params = login_params(location_of(login))
    tokens.nonce = params["nonce"]
    cb = client.get(f"/api/auth/callback?code=c&state={params['state']}")
    assert cb.status_code == 302 and location_of(cb) == f"{APP}/me"


class TestSessions:
    def test_sign_in_session_and_logout(self, issuer: MockIssuer) -> None:
        client, _ = session_app(issuer)
        assert client.get("/me").json() == {"user": None, "gen": None}
        assert client.get("/private").status_code == 401
        page = client.get("/private?tab=1", headers={"sec-fetch-mode": "navigate"})
        assert page.status_code == 302 and location_of(page) == "/api/auth/login?returnTo=%2Fprivate%3Ftab%3D1"
        assert client.get("/private", headers={"accept": "text/html"}).status_code == 302
        sign_in(client, Tokens(issuer))
        assert client.get("/me").json() == {"user": "user_1", "gen": 1}
        assert client.get("/private").json() == {"email": "ada@example.com"}
        out = client.get("/api/auth/logout")
        assert out.status_code == 302 and "/oauth2/logout" in location_of(out)
        assert client.get("/me").json()["user"] is None

    def test_refresh_reaches_the_handler_and_the_browser(self, issuer: MockIssuer, clock: Clock) -> None:
        client, _ = session_app(issuer)
        tokens = Tokens(issuer, expires_in=120)
        sign_in(client, tokens)
        clock.advance(70)
        res = client.get("/me")
        assert res.json()["gen"] == 2
        assert any(c.startswith("pontive_session=") for c in res.headers.get_list("set-cookie"))
        assert client.get("/me").json()["gen"] == 2
        assert tokens.refreshes() == 1

    def test_browser_mode_handshake_for_navigations_only(self, issuer: MockIssuer) -> None:
        client, _ = session_app(issuer, client_secret=None, session_secret=None)
        expired = issuer.access_token(aud=CLIENT_ID, exp=int(time.time()) - 600)
        client.cookies.set(ACCESS_COOKIE, expired)
        client.cookies.set(SESSION_HINT_COOKIE, "1")
        nav = client.get("/me", headers={"sec-fetch-mode": "navigate"})
        assert nav.status_code == 302 and location_of(nav).startswith("/__pontive/oauth2/session?")
        fetch = client.get("/me", headers={"sec-fetch-mode": "cors"})
        assert fetch.status_code == 200 and fetch.json()["user"] is None

    def test_embedded_sign_in_carries_the_start_body(self, issuer: MockIssuer) -> None:
        client, _ = session_app(issuer)
        tokens = Tokens(issuer)
        res = client.post(
            "/api/auth/v1/frontend/authflows/signin/start",
            json={"app_id": CLIENT_ID, "authorization_request": {"return_to": "/me"}},
            headers={"sec-fetch-site": "same-origin"},
        )
        assert res.status_code == 201 and res.json() == {"state": "signin-view"}
        assert res.headers.get_list("set-cookie")[0] == FLOW_COOKIE
        assert json.loads(issuer.start_calls[0].content) == {
            "app_id": CLIENT_ID,
            "request_uri": "urn:ietf:params:oauth:request_uri:r1",
        }
        pushed = form_of(issuer.par_calls[0])
        tokens.nonce = pushed["nonce"]
        cb = client.get(f"/api/auth/callback?code=c&state={pushed['state']}")
        assert location_of(cb) == f"{APP}/me"
        assert client.get("/me").json() == {"user": "user_1", "gen": 1}

    def test_forwards_the_frontend_api_with_each_cookie_as_it_was_set(self, issuer: MockIssuer) -> None:
        client, _ = session_app(issuer)
        res = client.post(
            "/api/auth/v1/frontend/authflows/signin/events?locale=de",
            content=b'{"event":"submit"}',
            headers={"content-type": "application/json", "x-forwarded-for": "203.0.113.9"},
        )
        assert res.status_code == 201 and res.json() == {"ok": True}
        assert res.headers.get_list("set-cookie") == [
            "__Host-pontive_flow=f2; Path=/; Secure; HttpOnly; Expires=Wed, 21 Oct 2026 07:28:00 GMT",
            "__Host-pontive_flow_hint=1; Path=/; Secure",
        ]
        sent = issuer.frontend_calls[0]
        assert str(sent.url).endswith("/v1/frontend/authflows/signin/events?locale=de")
        assert sent.content == b'{"event":"submit"}' and sent.headers["x-pontive-client-ip"] == "203.0.113.9"

    def test_leaves_every_other_body_to_the_app(self, issuer: MockIssuer) -> None:
        client, _ = session_app(issuer)
        assert client.post("/echo", content=b"mine").content == b"mine"
        assert issuer.frontend_calls == []

    def test_get_session_without_the_middleware(self) -> None:
        app = FastAPI()

        @app.get("/")
        async def root(session: Session | None = Depends(get_session)) -> None:
            return None

        with pytest.raises(RuntimeError, match="PontiveMiddleware"):
            TestClient(app).get("/")


# --- paid routes (pontive-spec 56 §6.1) --------------------------------------------------


def paid_app(issuer: MockIssuer) -> tuple[TestClient, Any, Any]:
    from pontive import ResourceRef
    from pontive.fastapi import require_and_consume, require_and_hold, route_call
    from tests.test_transactions import FakeAuthz

    api = FakeAuthz()
    transactions = api.async_client().transactions
    rs = ResourceServer(issuer=ISSUER, resource=RESOURCE, **issuer.clients())
    app = FastAPI()
    add_resource_server(app, rs)
    pay = require_and_consume(
        rs,
        transactions,
        permission="invoice_pay",
        resource=lambda request: ResourceRef("invoice", request.path_params["id"]),
        feature="ai_credits",
        quantity=12,
        scopes=["files:read"],
        summary=lambda request: f"Pay invoice {request.path_params['id']}",
        details=lambda request: request.json(),
    )
    summarize = require_and_hold(
        rs,
        transactions,
        permission="doc_read",
        resource={"type": "doc", "id": "doc_1"},
        lines=[{"feature": "llm_output_tokens", "quantity": 4000}],
    )

    @app.post("/invoices/{id}/pay")
    async def pay_invoice(id: str, decision: Any = Depends(pay)) -> dict[str, Any]:
        return {"allowed": decision["allowed"]}

    @app.post("/summaries")
    async def summaries(request: Request, hold: Any = Depends(summarize)) -> dict[str, Any]:
        if request.query_params.get("fail"):
            raise RuntimeError("the model failed")
        request.state.usage = [{"feature": "llm_output_tokens", "quantity": 412}]
        return {"hold": hold.hold_id}

    @app.post("/direct")
    async def direct(request: Request, principal: Principal = Depends(require_bearer(rs))) -> dict[str, Any]:
        await transactions.require_and_consume(
            principal,
            permission="p",
            resource=ResourceRef("doc", "d"),
            feature="f",
            transaction_id="t",
            call=route_call(request),
        )
        return {}

    return TestClient(app, base_url=RESOURCE, raise_server_exceptions=False), api, transactions


def closed(api: Any, *paths: str) -> None:
    """Waits for each hold's settle or release, sent in the background once the response is sent."""
    deadline = time.monotonic() + 5
    while not all(api.to(f"/v1/entitlements/holds/{path}") for path in paths):
        assert time.monotonic() < deadline, "timed out"
        time.sleep(0.005)


def held_app(issuer: MockIssuer, *, recorded: bool = True) -> tuple[TestClient, Any]:
    """Held routes that answer as asked: ``status`` to answer, ``usage`` to report."""
    from pontive.fastapi import require_and_hold
    from tests.test_transactions import FakeAuthz

    api = FakeAuthz()
    transactions = api.async_client().transactions
    rs = ResourceServer(issuer=ISSUER, resource=RESOURCE, **issuer.clients())
    app = FastAPI()
    if recorded:
        add_resource_server(app, rs)
    summarize = require_and_hold(
        rs,
        transactions,
        permission="doc_read",
        resource={"type": "doc", "id": "doc_1"},
        lines=[{"feature": "llm_output_tokens", "quantity": 4000}],
    )

    def report(request: Request) -> int:
        if "usage" in request.query_params:
            request.state.usage = [{"feature": "llm_output_tokens", "quantity": int(request.query_params["usage"])}]
        return int(request.query_params.get("status", "200"))

    @app.get("/returned")
    async def returned(request: Request, hold: Any = Depends(summarize)) -> Response:
        return JSONResponse({}, status_code=report(request))

    @app.get("/raised")
    async def raised(request: Request, hold: Any = Depends(summarize)) -> Response:
        status = report(request)
        if "status" in request.query_params:
            raise HTTPException(status)
        raise RuntimeError("the model failed")

    @app.get("/set")
    async def set_status(request: Request, response: Response, hold: Any = Depends(summarize)) -> dict[str, Any]:
        response.status_code = report(request)
        return {}

    @app.get("/sync")
    def sync_route(request: Request, hold: Any = Depends(summarize)) -> Response:
        return JSONResponse({}, status_code=report(request))

    return TestClient(app, raise_server_exceptions=False), api


class TestPaidRoutes:
    def headers(self, issuer: MockIssuer, **claims: Any) -> dict[str, str]:
        token = issuer.access_token(org_id="org_acme", **claims)
        return {"authorization": f"Bearer {token}", "idempotency-key": "req_1"}

    def test_a_route_held_to_a_consume(self, issuer: MockIssuer) -> None:
        from pontive import details_digest

        client, api, _transactions = paid_app(issuer)
        res = client.post("/invoices/inv_42/pay", json={"amount": 2500}, headers=self.headers(issuer))
        assert res.status_code == 200 and res.json() == {"allowed": True}
        (body,) = api.bodies("/v1/transactions/authorize")
        assert (body["transaction_id"], body["resource"]) == ("req_1", {"type": "invoice", "id": "inv_42"})
        assert body["approval"] == {"summary": "Pay invoice inv_42", "details_digest": details_digest({"amount": 2500})}
        # The call is the route's, by its template, with its path parameters and query; and the API is the
        # resource server's.
        want = call_digest("POST /invoices/{id}/pay", {"path": {"id": "inv_42"}, "query": {}})
        assert (body["call_digest"], body["audience"]) == (want, RESOURCE)

    def test_refusals_answer_as_the_spec_says(self, issuer: MockIssuer) -> None:
        from tests.test_transactions import LIMIT, error, refused, reply

        client, api, _transactions = paid_app(issuer)
        headers = self.headers(issuer)
        api.decision = lambda body, n: reply(200, refused("entitlement", "actor_limit_reached"))
        res = client.post("/invoices/inv_42/pay", json={}, headers=headers)
        assert res.status_code == 402
        assert res.json() == {"error": {"code": "actor_limit_reached", "limit": LIMIT}}
        api.decision = lambda body, n: reply(200, refused("authorization", "not_permitted"))
        res = client.post("/invoices/inv_42/pay", json={}, headers=headers)
        assert res.status_code == 403 and res.json()["error"] == "insufficient_permission"
        api.decision = lambda body, n: reply(200, refused("approval", "approval_required"))
        res = client.post("/invoices/inv_42/pay", json={}, headers=headers)
        assert res.status_code == 403 and res.json()["error"]["approval_request_id"] == "apr_1"
        api.decision = lambda body, n: error(429, "consume_busy", retry_after="1")
        res = client.post("/invoices/inv_42/pay", json={}, headers=headers)
        assert res.status_code == 429 and res.headers["retry-after"] == "1"
        assert res.json() == {"error": {"code": "consume_busy"}}
        api.decision = lambda body, n: error(503, "authorization_unavailable")
        res = client.post("/invoices/inv_42/pay", json={}, headers=headers)
        assert res.status_code == 503
        api.decision = lambda body, n: error(422, "idempotency_key_reused")
        res = client.post("/invoices/inv_42/pay", json={}, headers=headers)
        assert res.status_code == 422 and res.json()["error"]["code"] == "idempotency_key_reused"
        api.decision = lambda body, n: error(422, "idempotency_key_exhausted")
        res = client.post("/summaries", headers=headers)
        assert res.status_code == 422 and res.json() == {
            "error": {
                "code": "idempotency_key_exhausted",
                "message": "This idempotency key can no longer be replayed. Send the call again with a new key.",
            }
        }
        # A route's own call is answered the same way.
        api.decision = lambda body, n: reply(200, refused("entitlement", "balance_exhausted"))
        assert client.post("/direct", headers=headers).status_code == 402
        api.decision = lambda body, n: error(422, "idempotency_key_reused")
        assert client.post("/direct", headers=headers).status_code == 422
        assert api.bodies("/v1/transactions/authorize")[-1]["call_digest"] == call_digest(
            "POST /direct", {"path": {}, "query": {}}
        )

    def test_a_route_call_by_its_template_under_a_mount(self, issuer: MockIssuer) -> None:
        from pontive.fastapi import require_and_consume, route_call
        from tests.test_transactions import FakeAuthz

        api = FakeAuthz()
        transactions = api.async_client().transactions
        rs = ResourceServer(issuer=ISSUER, resource=RESOURCE, **issuer.clients())

        async def body(request: Request) -> Any:
            return {"body": await request.json()}

        pay = require_and_consume(
            rs, transactions, permission="p", resource={"type": "doc", "id": "d"}, feature="f", call_arguments=body
        )
        inner = FastAPI()
        calls: list[Any] = []

        @inner.post("/files/{path:path}")
        async def put_file(request: Request, path: str, decision: Any = Depends(pay)) -> dict[str, Any]:
            calls.append(route_call(request))
            return {}

        app = FastAPI()
        add_resource_server(app, rs)
        app.mount("/v1", inner)
        client = TestClient(app, root_path="/svc")
        res = client.post("/svc/v1/files/a%2Fb/c.txt?x=1&x=&y=a+b", json={"n": 1}, headers=self.headers(issuer))
        assert res.status_code == 200, res.text
        # The mount's prefix is in the template, the server's root path is not; {path:path} is {path}.
        (call,) = calls
        assert call.name == "POST /v1/files/{path}"
        assert call.arguments == {"path": {"path": "a/b/c.txt"}, "query": {"x": ["1", ""], "y": ["a b"]}}
        # call_arguments takes the route details' place.
        (sent,) = api.bodies("/v1/transactions/authorize")
        assert sent["call_digest"] == call_digest("POST /v1/files/{path}", {"body": {"n": 1}})

    def test_scopes_first_and_a_transaction_id_required(self, issuer: MockIssuer) -> None:
        client, api, _transactions = paid_app(issuer)
        res = client.post("/invoices/inv_42/pay", json={}, headers=self.headers(issuer, scope="other"))
        assert res.status_code == 403 and res.json()["error"] == "insufficient_scope"
        headers = self.headers(issuer)
        del headers["idempotency-key"]
        res = client.post("/invoices/inv_42/pay", json={}, headers=headers)
        assert res.status_code == 400 and res.json()["error"]["code"] == "transaction_id_required"
        assert client.post("/invoices/inv_42/pay", json={}).status_code == 401
        assert api.calls == []

    def test_the_call_s_own_faults_are_invalid_request_and_never_an_error_s_text(
        self, issuer: MockIssuer, caplog: pytest.LogCaptureFixture
    ) -> None:
        from pontive import CallerError, ResourceRef
        from pontive.fastapi import require_and_consume, require_and_hold
        from tests.test_transactions import FakeAuthz

        api = FakeAuthz()
        transactions = api.async_client().transactions
        rs = ResourceServer(issuer=ISSUER, resource=RESOURCE, **issuer.clients())
        app = FastAPI()
        add_resource_server(app, rs)

        def invoice(request: Request) -> ResourceRef:
            invoice_id = request.query_params.get("invoice_id")
            if invoice_id is None:
                raise CallerError("call again with an invoice_id query parameter")
            if invoice_id == "boom":
                raise RuntimeError(f"db://admin:hunter2@db.internal: no invoice {invoice_id}")
            return ResourceRef("invoice", invoice_id)

        def quantity(request: Request) -> int:
            return int(request.query_params.get("n", "1"))  # "x" raises ValueError, quoting it

        pay = require_and_consume(
            rs, transactions, permission="invoice_pay", resource=invoice, feature="f", quantity=quantity
        )
        hold = require_and_hold(
            rs,
            transactions,
            permission="doc_read",
            resource={"type": "doc", "id": "d"},
            lines=lambda request: [{"feature": "f", "quantity": int(request.query_params["n"])}],
        )

        @app.post("/pay")
        async def pay_route(decision: Any = Depends(pay)) -> dict[str, Any]:
            return {}

        @app.post("/hold")
        async def hold_route(held: Any = Depends(hold)) -> dict[str, Any]:
            return {}

        client = TestClient(app, base_url=RESOURCE, raise_server_exceptions=False)
        headers = self.headers(issuer)
        generic = {"error": {"code": "invalid_request", "message": "The call could not be decided as sent."}}
        res = client.post("/pay", headers=headers)
        assert res.status_code == 400 and res.headers["cache-control"] == "no-store"
        assert res.json() == {
            "error": {"code": "invalid_request", "message": "call again with an invoice_id query parameter"}
        }
        for path in ("/pay?invoice_id=boom", "/pay?invoice_id=i&n=x", "/hold", "/hold?n=x"):
            res = client.post(path, headers=headers)
            assert (res.status_code, res.json()) == (400, generic), path
            assert "hunter2" not in res.text and "x" not in res.json()["error"]["message"]
        # Logged with its cause, for the server; nothing was asked.
        assert "hunter2" in caplog.text
        assert api.calls == []

        # A transaction id the decision route would refuse is the caller's to fix, before anything is asked.
        for key in ("k" * 129, "r\u00e9sum\u00e9"):
            # Sent as latin-1 bytes, as a client may: the server reads each byte as a character.
            sent = [(k.encode(), v.encode("latin-1")) for k, v in {**headers, "idempotency-key": key}.items()]
            res = client.post("/pay?invoice_id=i", headers=sent)
            assert res.status_code == 400
            assert res.json() == {
                "error": {
                    "code": "invalid_request",
                    "message": "the call's transaction id is not 1 to 128 printable ASCII characters",
                }
            }
        assert api.calls == []

    def test_a_transaction_id_required_and_a_refused_token_say_fixed_words(self, issuer: MockIssuer) -> None:
        from tests.test_transactions import error

        client, api, _transactions = paid_app(issuer)
        headers = self.headers(issuer)
        del headers["idempotency-key"]
        res = client.post("/invoices/inv_42/pay", json={}, headers=headers)
        assert res.json() == {
            "error": {
                "code": "transaction_id_required",
                "message": "The call needs a transaction id, the same on every retry of it.",
            }
        }
        api.decision = lambda body, n: error(401, "invalid_token")
        res = client.post("/invoices/inv_42/pay", json={}, headers=self.headers(issuer))
        assert res.status_code == 401
        assert res.json() == {"error": "invalid_token", "error_description": "Pontive did not accept the token"}

    def test_a_held_route_settles_its_usage_or_releases(self, issuer: MockIssuer) -> None:
        from tests.test_transactions import held, reply

        client, api, _transactions = paid_app(issuer)
        api.decision = lambda body, n: reply(200, held(f"hold_{n}"))
        with client:
            res = client.post("/summaries", headers=self.headers(issuer))
            assert res.status_code == 200 and res.json() == {"hold": "hold_1"}
            assert client.post("/summaries?fail=1", headers=self.headers(issuer)).status_code == 500
            # The dependency ends once the response is sent, so the settle may follow the answer.
            closed(api, "hold_1/settle", "hold_2/release")
        assert api.bodies("/v1/entitlements/holds/hold_1/settle") == [
            {"lines": [{"feature": "llm_output_tokens", "quantity": "412"}]}
        ]
        assert len(api.to("/v1/entitlements/holds/hold_2/release")) == 1

    def test_a_held_route_that_reports_no_usage_is_closed_by_what_it_answered(self, issuer: MockIssuer) -> None:
        from tests.test_transactions import held, reply

        client, api = held_app(issuer)
        api.decision = lambda body, n: reply(200, held(f"hold_{n}"))
        headers = self.headers(issuer)
        answers = [
            ("/returned?status=200", 200),  # 1: settled at its held lines
            ("/returned?status=307", 307),  # 2: a 3xx too
            ("/returned?status=404", 404),  # 3: released, a returned Response's status recorded
            ("/raised?status=422", 422),  # 4: released, an HTTPException
            ("/raised?status=304", 304),  # 5: settled, an HTTPException below 400
            ("/raised", 500),  # 6: released, any other exception
            ("/set?status=503", 503),  # 7: released, the status set on the injected Response
            ("/sync?status=200", 200),  # 8: a sync route, settled
            ("/sync?status=409", 409),  # 9: a sync route, released
        ]
        with client:
            for path, status in answers:
                assert client.get(path, headers=headers, follow_redirects=False).status_code == status
            closed(api, *(f"hold_{n}/settle" for n in (1, 2, 5, 8)), *(f"hold_{n}/release" for n in (3, 4, 6, 7, 9)))
        held_lines = [{"lines": [{"feature": "llm_output_tokens", "quantity": "4000"}]}]
        for n in (1, 2, 5, 8):
            assert api.bodies(f"/v1/entitlements/holds/hold_{n}/settle") == held_lines, n
            assert api.to(f"/v1/entitlements/holds/hold_{n}/release") == [], n
        for n in (3, 4, 6, 7, 9):
            assert len(api.to(f"/v1/entitlements/holds/hold_{n}/release")) == 1, n
            assert api.to(f"/v1/entitlements/holds/hold_{n}/settle") == [], n

    def test_a_held_route_that_reports_usage_settles_it_whatever_it_answered(self, issuer: MockIssuer) -> None:
        from tests.test_transactions import held, reply

        client, api = held_app(issuer)
        api.decision = lambda body, n: reply(200, held(f"hold_{n}"))
        headers = self.headers(issuer)
        with client:
            assert client.get("/returned?status=500&usage=7", headers=headers).status_code == 500
            assert client.get("/raised?status=422&usage=7", headers=headers).status_code == 422
            assert client.get("/raised?usage=7", headers=headers).status_code == 500
            assert client.get("/sync?status=200&usage=7", headers=headers).status_code == 200
            closed(api, *(f"hold_{n}/settle" for n in (1, 2, 3, 4)))
        for n in (1, 2, 3, 4):
            assert api.bodies(f"/v1/entitlements/holds/hold_{n}/settle") == [
                {"lines": [{"feature": "llm_output_tokens", "quantity": "7"}]}
            ], n
            assert api.to(f"/v1/entitlements/holds/hold_{n}/release") == [], n

    def test_without_add_resource_server_a_returned_answer_counts_as_success(self, issuer: MockIssuer) -> None:
        from tests.test_transactions import held, reply

        client, api = held_app(issuer, recorded=False)
        api.decision = lambda body, n: reply(200, held(f"hold_{n}"))
        headers = self.headers(issuer)
        with client:
            # Nothing records a returned Response's status; an exception still releases.
            assert client.get("/returned?status=404", headers=headers).status_code == 404
            assert client.get("/raised?status=422", headers=headers).status_code == 422
            closed(api, "hold_1/settle", "hold_2/release")
        assert len(api.to("/v1/entitlements/holds/hold_1/settle")) == 1
        assert len(api.to("/v1/entitlements/holds/hold_2/release")) == 1
