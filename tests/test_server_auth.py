from __future__ import annotations

import asyncio
import re
import threading
import time
from typing import Any
from urllib.parse import parse_qs, quote, urlsplit

import httpx
import pytest

from pontive import ACCESS_COOKIE, SESSION_HINT_COOKIE, Api, AuthRequest, ConfigurationError, ServerAuth
from pontive.cookies import parse_cookies
from tests.conftest import Clock
from tests.issuer import CLIENT_ID, CLIENT_SECRET, ISSUER, SESSION_SECRET, MockIssuer

APP = "https://app.acme.test"


def make_auth(issuer: MockIssuer, **kwargs: Any) -> ServerAuth:
    options: dict[str, Any] = {
        "issuer": ISSUER,
        "client_id": CLIENT_ID,
        "client_secret": CLIENT_SECRET,
        "session_secret": SESSION_SECRET,
        "env": {},
    }
    options.update(kwargs)
    return ServerAuth(**options, **issuer.clients())


def req(path: str, cookie: str | None = None, method: str = "GET", origin: str = APP, **headers: str) -> AuthRequest:
    h = {k.replace("_", "-"): v for k, v in headers.items()}
    if cookie:
        h["cookie"] = cookie
    return AuthRequest(method, origin + path, h)


class Jar:
    """A browser's cookie jar, enough for these tests."""

    def __init__(self) -> None:
        self.cookies: dict[str, str] = {}

    def apply(self, set_cookies: list[str]) -> None:
        for c in set_cookies:
            name, _, rest = c.partition("=")
            value = rest.split(";", 1)[0]
            if "Max-Age=0" in c:
                self.cookies.pop(name, None)
            else:
                self.cookies[name] = value

    @property
    def header(self) -> str:
        return "; ".join(f"{k}={v}" for k, v in self.cookies.items())


class Tokens:
    """A token endpoint that rotates refresh tokens and counts its calls."""

    def __init__(self, issuer: MockIssuer, expires_in: int = 900) -> None:
        self.issuer = issuer
        self.expires_in = expires_in
        self.calls: list[dict[str, str]] = []
        self.generation = 0
        self.nonce = ""
        self.refresh_error: tuple[int, str] | None = None
        self.delay = 0.0
        self.auth_headers: list[str] = []
        issuer.token_handler = self

    def __call__(self, form: dict[str, str], request: httpx.Request) -> httpx.Response:
        self.calls.append(form)
        self.auth_headers.append(request.headers.get("authorization", ""))
        if self.delay:
            time.sleep(self.delay)
        if form["grant_type"] == "authorization_code":
            self.generation += 1
            return httpx.Response(
                200,
                json={
                    "access_token": self.issuer.access_token(aud=CLIENT_ID, gen=self.generation),
                    "token_type": "Bearer",
                    "expires_in": self.expires_in,
                    "refresh_token": f"refresh-token-{self.generation}",
                    "id_token": self.issuer.id_token(self.nonce),
                },
            )
        if form["grant_type"] == "refresh_token":
            if self.refresh_error:
                status, code = self.refresh_error
                return httpx.Response(status, json={"error": code})
            if form.get("organization_id") == "org_nope":
                return httpx.Response(400, json={"error": "invalid_request"})
            self.generation += 1
            extra = {"org_id": form["organization_id"], "roles": ["admin"]} if "organization_id" in form else {}
            return httpx.Response(
                200,
                json={
                    "access_token": self.issuer.access_token(aud=CLIENT_ID, gen=self.generation, **extra),
                    "expires_in": self.expires_in,
                    "refresh_token": f"refresh-token-{self.generation}",
                },
            )
        return httpx.Response(400, json={"error": "unsupported_grant_type"})

    def refreshes(self) -> int:
        return sum(1 for c in self.calls if c["grant_type"] == "refresh_token")


def sign_in(auth: ServerAuth, tokens: Tokens, jar: Jar | None = None, query: str = "") -> tuple[Jar, str]:
    jar = jar or Jar()
    login = auth.handle(req(f"/api/auth/login{query}"))
    assert login is not None and login.status == 302
    jar.apply(login.set_cookies)
    params = parse_qs(urlsplit(login.header("location") or "").query)
    tokens.nonce = params["nonce"][0]
    callback = auth.handle(req(f"/api/auth/callback?code=c1&state={params['state'][0]}", jar.header))
    assert callback is not None
    jar.apply(callback.set_cookies)
    return jar, callback.header("location") or ""


class TestConfig:
    def test_env_fallback_and_explicit_wins(self, issuer: MockIssuer) -> None:
        env = {
            "PONTIVE_ISSUER": " https://env.test/ ",
            "PONTIVE_CLIENT_ID": "app_env",
            "PONTIVE_CLIENT_SECRET": "sec",
            "PONTIVE_SESSION_SECRET": "y" * 32,
        }
        auth = ServerAuth(env=env)
        assert (auth.issuer, auth.client_id, auth.mode) == ("https://env.test", "app_env", "server")
        assert ServerAuth(env=env, client_id="app_mine").client_id == "app_mine"
        assert ServerAuth(env={**env, "PONTIVE_CLIENT_SECRET": "  "}).mode == "browser"

    def test_requirements(self) -> None:
        with pytest.raises(ConfigurationError, match="PONTIVE_ISSUER"):
            ServerAuth(env={})
        with pytest.raises(ConfigurationError, match="PONTIVE_SESSION_SECRET"):
            ServerAuth(issuer=ISSUER, client_id="a", client_secret="s", env={})
        with pytest.raises(ConfigurationError, match="32"):
            ServerAuth(issuer=ISSUER, client_id="a", client_secret="s", session_secret="short", env={})
        with pytest.raises(ConfigurationError, match="absolute"):
            ServerAuth(issuer=ISSUER, client_id="a", base_url="/x", env={})
        assert ServerAuth(issuer=ISSUER, client_id="a", env={}).mode == "browser"

    def test_provider_props(self, issuer: MockIssuer) -> None:
        assert make_auth(issuer).provider_props().domain == ISSUER
        browser = make_auth(issuer, client_secret=None, auth_path="/auth/")
        assert (browser.provider_props().app_id, browser.provider_props().domain) == (CLIENT_ID, "/auth")


class TestSignIn:
    def test_code_pkce_secret_and_sealed_session(self, issuer: MockIssuer) -> None:
        auth = make_auth(issuer, base_url="https://app.acme.test/ignored/path")
        tokens = Tokens(issuer)
        login = auth.handle(req("/api/auth/login?returnTo=/dash&organization_id=org_1&login_hint=a@b.c"))
        assert login is not None
        loc = urlsplit(login.header("location") or "")
        assert f"{loc.scheme}://{loc.netloc}{loc.path}" == f"{ISSUER}/oauth2/authorize"
        q = {k: v[0] for k, v in parse_qs(loc.query).items()}
        assert q["response_type"] == "code"
        assert q["code_challenge_method"] == "S256"
        assert q["redirect_uri"] == "https://app.acme.test/api/auth/callback"
        assert q["scope"] == "openid email profile pontive:me:read pontive:me:manage"
        assert (q["organization_id"], q["login_hint"]) == ("org_1", "a@b.c")
        tx = login.set_cookies[0]
        assert tx.startswith("pontive_session_tx=") and "HttpOnly" in tx and "SameSite=Lax" in tx and "Secure" in tx

        jar, landed = sign_in(auth, tokens, query="?returnTo=/dash")
        assert landed == "https://app.acme.test/dash"
        code_call = tokens.calls[0]
        assert code_call["code_verifier"] and code_call["redirect_uri"] == q["redirect_uri"]
        assert code_call["client_id"] == CLIENT_ID
        assert tokens.auth_headers[0] == "Basic YXBwXzEyMzpzM2NyZXQlM0F3aXRoJTJGb2RkJTIwY2hhcnM="
        assert "pontive_session_tx" not in jar.cookies

        session = auth.get_session(jar.header)
        assert session is not None
        assert session.user.id == "user_1"
        assert session.user.name == "Ada Lovelace"
        assert session.user.email_verified
        assert session.session_id == "sid_1"
        assert session.organization is None
        assert session.claims["gen"] == 1
        assert session.expires_at == pytest.approx(time.time() + 900, abs=5)
        assert not hasattr(session, "refresh_token")
        assert "refresh-token-1" not in jar.header  # sealed

    # Where an invitation's link lands when the app's initiate_login_uri is its login route:
    # the issuer carries the token to the sign-in page, whose flow accepts it (pontive-spec 06 D4).
    def test_passes_invite_token_on_to_the_issuer(self, issuer: MockIssuer) -> None:
        login = make_auth(issuer).handle(req("/api/auth/login?invite_token=abc"))
        assert login is not None
        q = parse_qs(urlsplit(login.header("location") or "").query)
        assert q["invite_token"] == ["abc"]

    @pytest.mark.parametrize("path", ["/api/auth/login", "/api/auth/login?invite_token="])
    def test_sends_no_invite_token_without_one(self, issuer: MockIssuer, path: str) -> None:
        login = make_auth(issuer).handle(req(path))
        assert login is not None
        assert "invite_token" not in parse_qs(urlsplit(login.header("location") or "").query, keep_blank_values=True)

    def test_login_path_carries_what_the_route_passes_on(self, issuer: MockIssuer) -> None:
        auth = make_auth(issuer)
        assert auth.login_path() == "/api/auth/login"
        assert auth.login_path("/dash", organization_id="org_1", login_hint="a@b.c", invite_token="abc") == (
            "/api/auth/login?returnTo=%2Fdash&organization_id=org_1&login_hint=a%40b.c&invite_token=abc"
        )

    def test_refuses_a_mismatched_state(self, issuer: MockIssuer) -> None:
        auth = make_auth(issuer)
        jar = Jar()
        jar.apply(auth.handle(req("/api/auth/login")).set_cookies)  # type: ignore[union-attr]
        res = auth.handle(req("/api/auth/callback?code=c&state=wrong", jar.header))
        assert res is not None
        assert res.header("location") == "https://app.acme.test/api/auth/error?error=invalid_state&returnTo=%2F"
        assert any(c.startswith("pontive_session_tx=;") for c in res.set_cookies)

    def test_issuer_error_and_failed_exchange(self, issuer: MockIssuer, warnings_log: pytest.LogCaptureFixture) -> None:
        auth = make_auth(issuer)
        res = auth.handle(req("/api/auth/callback?error=access_denied"))
        assert res is not None and res.header("location") == "https://app.acme.test/api/auth/error?error=access_denied"
        tokens = Tokens(issuer)
        jar = Jar()
        login = auth.handle(req("/api/auth/login"))
        assert login is not None
        jar.apply(login.set_cookies)
        state = parse_qs(urlsplit(login.header("location") or "").query)["state"][0]
        tokens.nonce = "not-the-nonce"
        res = auth.handle(req(f"/api/auth/callback?code=c&state={state}", jar.header))
        assert (
            res is not None
            and res.header("location") == "https://app.acme.test/api/auth/error?error=exchange_failed&returnTo=%2F"
        )
        assert "nonce" in warnings_log.text

    def test_failed_hosted_sign_in_lands_on_the_error_page(
        self, issuer: MockIssuer, warnings_log: pytest.LogCaptureFixture
    ) -> None:
        auth = make_auth(issuer)
        jar = Jar()
        login = auth.handle(req("/api/auth/login?returnTo=/projects"))
        assert login is not None
        jar.apply(login.set_cookies)
        state = parse_qs(urlsplit(login.header("location") or "").query)["state"][0]
        description = "scope not allowed: offline_access <b>x</b>"
        res = auth.handle(
            req(
                f"/api/auth/callback?error=invalid_scope&error_description={quote(description)}&state={state}",
                jar.header,
            )
        )
        assert res is not None
        assert res.header("location") == "https://app.acme.test/api/auth/error?error=invalid_scope&returnTo=%2Fprojects"
        assert '"invalid_scope": "scope not allowed: offline_access <b>x</b>"' in warnings_log.text

        page = auth.handle(req("/api/auth/error?error=invalid_scope&returnTo=%2Fprojects"))
        assert page is not None and page.status == 400
        assert page.header("content-type") == "text/html; charset=utf-8"
        assert "default-src 'none'" in (page.header("content-security-policy") or "")
        assert "This app can't sign you in right now. Contact support." in page.text
        assert "Error code: invalid_scope" in page.text
        assert 'href="https://app.acme.test/api/auth/login?returnTo=%2Fprojects"' in page.text
        assert "offline_access" not in page.text

    def test_error_page_words_by_code_and_shows_no_unknown_shape(self, issuer: MockIssuer) -> None:
        auth = make_auth(issuer)

        def text(query: str) -> str:
            page = auth.handle(req(f"/api/auth/error?{query}"))
            assert page is not None
            return page.text

        assert "Access wasn't granted." in text("error=access_denied")
        assert "The sign-in expired or was started in another tab. Try again." in text("error=invalid_state")
        assert "Try again in a few minutes." in text("error=temporarily_unavailable")
        forged = text(f"error={quote('<script>alert(1)</script>')}&returnTo={quote('//evil.example')}")
        assert "Error code: unknown" in forged
        assert "<script>" not in forged and "evil.example" not in forged

    def test_failed_sign_in_lands_on_the_apps_own_page_when_it_names_one(self, issuer: MockIssuer) -> None:
        auth = make_auth(issuer, sign_in_path="/sign-in")
        res = auth.handle(req("/api/auth/callback?error=access_denied"))
        assert res is not None and res.header("location") == "https://app.acme.test/sign-in?error=access_denied"

    @pytest.mark.parametrize("target", ["https://evil.test/x", "//evil.test", "/\\evil.test"])
    def test_never_returns_to_another_origin(self, issuer: MockIssuer, target: str) -> None:
        _, landed = sign_in(make_auth(issuer), Tokens(issuer), query=f"?returnTo={target}")
        assert landed == "https://app.acme.test/"

    def test_forwarded_headers_give_the_public_origin(self, issuer: MockIssuer) -> None:
        auth = make_auth(issuer, secure_cookies=None)
        login = auth.handle(
            req(
                "/api/auth/login",
                origin="http://0.0.0.0:8000",
                x_forwarded_host="app.acme.test",
                x_forwarded_proto="https",
            )
        )
        assert login is not None
        q = parse_qs(urlsplit(login.header("location") or "").query)
        assert q["redirect_uri"] == ["https://app.acme.test/api/auth/callback"]
        local = auth.handle(req("/api/auth/login", origin="http://localhost:8000"))
        assert local is not None and "Secure" not in local.set_cookies[0]

    def test_other_paths_are_not_handled(self, issuer: MockIssuer) -> None:
        auth = make_auth(issuer)
        assert auth.handle(req("/api/auth/nope")) is None
        assert auth.handle(req("/somewhere")) is None
        assert auth.handle(req("/api/auth/login", method="POST")) is None

    async def test_async_sign_in(self, issuer: MockIssuer) -> None:
        auth = make_auth(issuer)
        tokens = Tokens(issuer)
        jar = Jar()
        login = await auth.ahandle(req("/api/auth/login"))
        assert login is not None
        jar.apply(login.set_cookies)
        q = parse_qs(urlsplit(login.header("location") or "").query)
        tokens.nonce = q["nonce"][0]
        cb = await auth.ahandle(req(f"/api/auth/callback?code=c&state={q['state'][0]}", jar.header))
        assert cb is not None
        jar.apply(cb.set_cookies)
        assert (await auth.aget_session(jar.header)) is not None


class TestApi:
    def test_names_the_api_and_asks_for_its_scopes(self, issuer: MockIssuer) -> None:
        auth = make_auth(issuer, api=Api(resource="api://acme", scopes=["read", "write"]))
        login = auth.handle(req("/api/auth/login"))
        assert login is not None
        q = parse_qs(urlsplit(login.header("location") or "").query)
        assert q["resource"] == ["api://acme"]
        assert q["scope"][0].split()[-2:] == ["read", "write"]

    def test_each_scope_once(self, issuer: MockIssuer) -> None:
        auth = make_auth(issuer, scopes="openid read", api=Api(resource="api://acme", scopes=["read"]))
        assert auth.scopes == "openid read"

    def test_refuses_an_api_with_no_identifier_or_a_bad_scope(self, issuer: MockIssuer) -> None:
        for api in (Api(resource=None), Api(resource=" "), Api(resource="api://acme", scopes=["read write"])):
            with pytest.raises(ConfigurationError):
                make_auth(issuer, api=api)

    def test_a_sign_in_naming_no_api_is_unchanged(self, issuer: MockIssuer) -> None:
        login = make_auth(issuer).handle(req("/api/auth/login"))
        assert login is not None
        assert "resource" not in parse_qs(urlsplit(login.header("location") or "").query)

    def test_browser_mode_accepts_a_token_for_its_api_and_no_other(self, issuer: MockIssuer) -> None:
        auth = make_auth(
            issuer, client_secret=None, session_secret=None, api=Api(resource="api://acme", scopes=["read"])
        )
        assert auth.get_session(f"{ACCESS_COOKIE}={issuer.access_token(aud='api://acme')}") is not None
        assert auth.get_session(f"{ACCESS_COOKIE}={issuer.access_token(aud='api://other')}") is None


class TestRefresh:
    def test_leaves_a_fresh_session_alone(self, issuer: MockIssuer) -> None:
        auth = make_auth(issuer)
        tokens = Tokens(issuer)
        jar, _ = sign_in(auth, tokens)
        out = auth.refresh(req("/page", jar.header))
        assert out.session is not None and out.set_cookies == [] and out.cookie_header == jar.header
        assert tokens.refreshes() == 0

    def test_refreshes_near_expiry_and_stores_the_rotated_token(self, issuer: MockIssuer, clock: Clock) -> None:
        auth = make_auth(issuer)
        tokens = Tokens(issuer, expires_in=120)
        jar, _ = sign_in(auth, tokens)
        clock.advance(70)
        out = auth.refresh(req("/page", jar.header))
        assert tokens.calls[-1]["refresh_token"] == "refresh-token-1"
        assert out.session is not None and out.session.claims["gen"] == 2
        assert out.set_cookies and parse_cookies(out.cookie_header) != parse_cookies(jar.header)
        jar.apply(out.set_cookies)
        clock.advance(31 + 70)
        auth.refresh(req("/page", jar.header))
        assert tokens.calls[-1]["refresh_token"] == "refresh-token-2"

    def test_one_refresh_for_concurrent_threads(self, issuer: MockIssuer, clock: Clock) -> None:
        auth = make_auth(issuer)
        tokens = Tokens(issuer, expires_in=30)
        jar, _ = sign_in(auth, tokens)
        tokens.delay = 0.2
        results: list[Any] = []
        threads = [
            threading.Thread(target=lambda: results.append(auth.refresh(req("/p", jar.header)))) for _ in range(8)
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert tokens.refreshes() == 1
        assert all(r.session is not None and r.session.claims["gen"] == 2 for r in results)

    async def test_one_refresh_for_concurrent_coroutines(self, issuer: MockIssuer) -> None:
        auth = make_auth(issuer)
        tokens = Tokens(issuer, expires_in=30)
        jar, _ = sign_in(auth, tokens)
        outs = await asyncio.gather(*(auth.arefresh(req("/p", jar.header)) for _ in range(8)))
        assert tokens.refreshes() == 1
        assert len({o.session.access_token for o in outs if o.session}) == 1

    def test_a_late_request_with_the_old_cookie_gets_the_same_result(self, issuer: MockIssuer, clock: Clock) -> None:
        auth = make_auth(issuer)
        tokens = Tokens(issuer, expires_in=30)
        jar, _ = sign_in(auth, tokens)
        first = auth.refresh(req("/p", jar.header))
        clock.advance(10)
        late = auth.refresh(req("/p", jar.header))
        assert tokens.refreshes() == 1
        assert late.session is not None and first.session is not None
        assert late.session.access_token == first.session.access_token
        clock.advance(25)
        auth.refresh(req("/p", jar.header))
        assert tokens.refreshes() == 2

    def test_signs_out_when_the_issuer_refuses(self, issuer: MockIssuer) -> None:
        auth = make_auth(issuer)
        tokens = Tokens(issuer, expires_in=30)
        jar, _ = sign_in(auth, tokens)
        tokens.refresh_error = (400, "invalid_grant")
        out = auth.refresh(req("/p", jar.header))
        assert out.session is None
        assert any(c.startswith("pontive_session=;") and "Max-Age=0" in c for c in out.set_cookies)
        assert "pontive_session" not in parse_cookies(out.cookie_header)

    def test_keeps_the_session_through_a_transient_failure(self, issuer: MockIssuer) -> None:
        auth = make_auth(issuer)
        tokens = Tokens(issuer, expires_in=30)
        jar, _ = sign_in(auth, tokens)
        tokens.refresh_error = (503, "temporarily_unavailable")
        out = auth.refresh(req("/p", jar.header))
        assert out.session is not None and out.set_cookies == []
        tokens.refresh_error = None
        assert auth.refresh(req("/p", jar.header)).session is not None
        assert tokens.refreshes() == 2

    def test_network_errors_are_transient(self, issuer: MockIssuer) -> None:
        auth = make_auth(issuer)
        tokens = Tokens(issuer, expires_in=30)
        jar, _ = sign_in(auth, tokens)

        def boom(form: dict[str, str], request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("down")

        issuer.token_handler = boom
        out = auth.refresh(req("/p", jar.header))
        assert out.session is not None and out.set_cookies == []

    def test_leaves_its_own_routes_alone(self, issuer: MockIssuer) -> None:
        auth = make_auth(issuer)
        tokens = Tokens(issuer, expires_in=30)
        jar, _ = sign_in(auth, tokens)
        auth.refresh(req("/api/auth/logout", jar.header))
        assert tokens.refreshes() == 0

    def test_get_session_never_refreshes(
        self, issuer: MockIssuer, clock: Clock, warnings_log: pytest.LogCaptureFixture
    ) -> None:
        auth = make_auth(issuer)
        tokens = Tokens(issuer, expires_in=30)
        jar, _ = sign_in(auth, tokens)
        clock.advance(31)
        assert auth.get_session(jar.header) is None
        assert "middleware" in warnings_log.text
        assert tokens.refreshes() == 0


class TestCookies:
    def test_reads_a_session_sealed_across_several_cookies(self, issuer: MockIssuer) -> None:
        auth = make_auth(issuer)
        tokens = Tokens(issuer)
        orig = issuer.access_token

        def big(**kw: Any) -> str:
            return orig(padding="p" * 6000, **kw)

        issuer.access_token = big  # type: ignore[method-assign]
        jar, _ = sign_in(auth, tokens)
        assert "pontive_session.1" in jar.cookies and "pontive_session.2" in jar.cookies
        session = auth.get_session(jar.header)
        assert session is not None and len(session.claims["padding"]) == 6000
        issuer.access_token = orig  # type: ignore[method-assign]
        # A smaller session deletes the chunks it no longer needs.
        res = auth.refresh(req("/p", jar.header))
        assert res.set_cookies == []

    def test_tampered_or_foreign_cookies_read_as_no_session(
        self, issuer: MockIssuer, warnings_log: pytest.LogCaptureFixture
    ) -> None:
        auth = make_auth(issuer)
        jar, _ = sign_in(auth, Tokens(issuer))
        value = jar.cookies["pontive_session"]
        parts = value.split(".")
        flipped = parts[3][:-2] + ("A" if parts[3][-2] != "A" else "B") + parts[3][-1]
        tampered = ".".join([*parts[:3], flipped, parts[4]])
        assert auth.get_session(f"pontive_session={tampered}") is None
        other = make_auth(issuer, session_secret="z" * 40)
        assert other.get_session(jar.header) is None
        assert auth.get_session("pontive_session=garbage") is None
        assert "could not be read" in warnings_log.text


class TestLogout:
    def test_clears_and_ends_the_issuers_session(self, issuer: MockIssuer) -> None:
        auth = make_auth(issuer)
        jar, _ = sign_in(auth, Tokens(issuer))
        res = auth.handle(req("/api/auth/logout", jar.header, method="POST"))
        assert res is not None
        loc = urlsplit(res.header("location") or "")
        q = {k: v[0] for k, v in parse_qs(loc.query).items()}
        assert loc.path == "/oauth2/logout"
        assert q == {
            "client_id": CLIENT_ID,
            # The home page by default: an app needs no page of its own for it.
            "post_logout_redirect_uri": "https://app.acme.test/",
            "logout_hint": "sid_1",
        }
        jar.apply(res.set_cookies)
        assert "pontive_session" not in jar.cookies

    def test_lands_where_after_sign_out_path_says(self, issuer: MockIssuer) -> None:
        auth = make_auth(issuer, after_sign_out_path="/goodbye")
        jar, _ = sign_in(auth, Tokens(issuer))
        res = auth.handle(req("/api/auth/logout", jar.header, method="POST"))
        assert res is not None
        q = parse_qs(urlsplit(res.header("location") or "").query)
        assert q["post_logout_redirect_uri"] == ["https://app.acme.test/goodbye"]

    def test_without_an_end_session_endpoint(self, issuer: MockIssuer) -> None:
        issuer.end_session = False
        auth = make_auth(issuer)
        res = auth.handle(req("/api/auth/logout"))
        assert res is not None and res.header("location") == "https://app.acme.test/"


class TestOrganizations:
    def test_switches_with_a_refresh_naming_the_organization(self, issuer: MockIssuer) -> None:
        auth = make_auth(issuer)
        tokens = Tokens(issuer)
        jar, _ = sign_in(auth, tokens)
        res = auth.handle(req(auth.switch_organization_path("org_9", "/team"), jar.header))
        assert res is not None and res.header("location") == "https://app.acme.test/team"
        assert tokens.calls[-1]["organization_id"] == "org_9"
        jar.apply(res.set_cookies)
        session = auth.get_session(jar.header)
        assert session is not None and session.organization is not None
        assert (session.organization.id, session.organization.roles) == ("org_9", ("admin",))

    def test_a_refused_switch_keeps_the_session(self, issuer: MockIssuer) -> None:
        auth = make_auth(issuer)
        jar, _ = sign_in(auth, Tokens(issuer))
        res = auth.handle(req(auth.switch_organization_path("org_nope", "/team"), jar.header))
        assert res is not None
        assert res.header("location") == "https://app.acme.test/team?organization_error=not_a_member"
        assert res.set_cookies == []
        missing = auth.handle(req("/api/auth/switch-organization?returnTo=/x", jar.header))
        assert (
            missing is not None
            and missing.header("location") == "https://app.acme.test/x?organization_error=invalid_request"
        )
        evil = auth.handle(req(auth.switch_organization_path("org_1", "//evil.test"), jar.header))
        assert evil is not None and (evil.header("location") or "").startswith("https://app.acme.test/")

    def test_signed_out_switch_goes_to_sign_in(self, issuer: MockIssuer) -> None:
        res = make_auth(issuer).handle(req("/api/auth/switch-organization?organization_id=org_1&returnTo=/projects"))
        # No sign-in page of its own: the sign-in route, back where it was.
        assert res is not None and res.header("location") == "https://app.acme.test/api/auth/login?returnTo=%2Fprojects"
        res = make_auth(issuer, sign_in_path="/sign-in").handle(
            req("/api/auth/switch-organization?organization_id=org_1")
        )
        assert res is not None and res.header("location") == "https://app.acme.test/sign-in"


class TestBuilderPreviews:
    def test_cookies_are_samesite_none_on_a_preview_host(self, issuer: MockIssuer) -> None:
        auth = make_auth(issuer, preview_callback="never")
        res = auth.handle(req("/api/auth/login", origin="https://abc.lovable.app"))
        assert res is not None and "SameSite=None" in res.set_cookies[0] and "Secure" in res.set_cookies[0]
        lax = make_auth(issuer).handle(req("/api/auth/login"))
        assert lax is not None and "SameSite=Lax" in lax.set_cookies[0]
        forced = make_auth(issuer, iframe_safe=True).handle(req("/api/auth/login"))
        assert forced is not None and "SameSite=None" in forced.set_cookies[0]
        off = make_auth(issuer, iframe_safe=False, preview_callback="never")
        res = off.handle(req("/api/auth/login", origin="https://abc.lovable.app"))
        assert res is not None and "SameSite=Lax" in res.set_cookies[0]

    def test_popup_sign_in_hands_back_to_the_opener(self, issuer: MockIssuer) -> None:
        auth = make_auth(issuer, preview_callback="never")
        tokens = Tokens(issuer)
        jar = Jar()
        login = auth.handle(req("/api/auth/login?popup=1&returnTo=/x"))
        assert login is not None
        jar.apply(login.set_cookies)
        q = parse_qs(urlsplit(login.header("location") or "").query)
        tokens.nonce = q["nonce"][0]
        res = auth.handle(req(f"/api/auth/callback?code=c&state={q['state'][0]}", jar.header))
        assert res is not None and res.status == 200
        assert "pontive:popup-complete" in res.text and '"url":"https://app.acme.test/x"' in res.text
        assert res.header("content-security-policy") == "default-src 'none'; script-src 'unsafe-inline'"
        assert any(c.startswith("pontive_session=") for c in res.set_cookies)

    def test_popup_escapes_what_it_embeds(self, issuer: MockIssuer) -> None:
        auth = make_auth(issuer, preview_callback="never")
        jar = Jar()
        jar.apply(auth.handle(req("/api/auth/login?popup=1")).set_cookies)  # type: ignore[union-attr]
        res = auth.handle(req("/api/auth/callback?error=%3C/script%3E%3Cscript%3Ealert(1)", jar.header))
        # Handed back with the code the page may show: the forged one is not it.
        assert res is not None and res.text.count("<script") == 2 and "alert" not in res.text
        assert "error=unknown" in res.text
        tokens = Tokens(issuer)
        jar = Jar()
        login = auth.handle(req("/api/auth/login?popup=1&returnTo=/x%3C/script%3E%3Cscript%3Ealert(1)"))
        assert login is not None
        jar.apply(login.set_cookies)
        q = parse_qs(urlsplit(login.header("location") or "").query)
        tokens.nonce = q["nonce"][0]
        ok = auth.handle(req(f"/api/auth/callback?code=c&state={q['state'][0]}", jar.header))
        assert ok is not None and ok.text.count("<script") == 2 and "\\u003c/script>" in ok.text

    def test_hosted_preview_callback(self, issuer: MockIssuer) -> None:
        auth = make_auth(issuer, base_url=None)
        origin = "https://abc.lovableproject.com"
        page = auth.handle(req("/api/auth/login?returnTo=/x", origin=origin))
        assert page is not None and page.status == 200 and "Sign in" in page.text
        nonce = re.search(r"script-src 'nonce-([^']+)'", page.header("content-security-policy") or "")
        assert nonce and f'nonce="{nonce.group(1)}"' in page.text
        assert '"popupUrl":"https://abc.lovableproject.com/api/auth/login?returnTo=%2Fx&popup=1"' in page.text

        tokens = Tokens(issuer)
        jar = Jar()
        login = auth.handle(req("/api/auth/login?returnTo=/x&popup=1", origin=origin))
        assert login is not None
        jar.apply(login.set_cookies)
        q = {k: v[0] for k, v in parse_qs(urlsplit(login.header("location") or "").query).items()}
        assert q["redirect_uri"] == f"{ISSUER}/oauth2/preview-callback?origin=https%3A%2F%2Fabc.lovableproject.com"
        tokens.nonce = q["nonce"]
        wrong = auth.handle(
            req(f"/api/auth/callback?code=c&state={q['state']}&iss=https://evil", jar.header, origin=origin)
        )
        assert wrong is not None and "error=invalid_issuer" in (wrong.header("location") or "")
        ok = auth.handle(req(f"/api/auth/callback?code=c&state={q['state']}&iss={ISSUER}", jar.header, origin=origin))
        assert ok is not None and ok.status == 302 and ok.header("location") == f"{origin}/x"
        assert tokens.calls[-1]["redirect_uri"] == q["redirect_uri"]

    def test_keeps_the_apps_own_callback_when_told_never(self, issuer: MockIssuer) -> None:
        auth = make_auth(issuer, base_url=None, preview_callback="never")
        res = auth.handle(req("/api/auth/login", origin="https://abc.lovableproject.com"))
        assert res is not None and res.status == 302
        q = parse_qs(urlsplit(res.header("location") or "").query)
        assert q["redirect_uri"] == ["https://abc.lovableproject.com/api/auth/callback"]


class TestBrowserMode:
    def browser(self, issuer: MockIssuer, **kw: Any) -> ServerAuth:
        return make_auth(issuer, client_secret=None, session_secret=None, **kw)

    def test_reads_the_access_cookie(self, issuer: MockIssuer) -> None:
        auth = self.browser(issuer)
        token = issuer.access_token(aud=CLIENT_ID, org_id="org_1", permissions=["a"], sid="s1")
        session = auth.get_session(f"{ACCESS_COOKIE}={token}")
        assert session is not None
        assert (session.user.id, session.user.email, session.user.name) == ("user_1", "ada@example.com", "Ada Lovelace")
        assert session.organization is not None and session.organization.permissions == ("a",)
        assert session.session_id == "s1"
        assert auth.handle(req("/api/auth/login")) is None

    def test_profile_once_per_token_and_sub_from_the_token(self, issuer: MockIssuer) -> None:
        auth = self.browser(issuer)
        issuer.userinfo = {"sub": "user_evil", "email": "x@y.z"}
        token = issuer.access_token(aud=CLIENT_ID)
        for _ in range(3):
            session = auth.get_session(f"{ACCESS_COOKIE}={token}")
            assert session is not None and session.user.id == "user_1"
        assert issuer.count("/oauth2/userinfo") == 1

    def test_profile_failure_keeps_the_session(self, issuer: MockIssuer) -> None:
        auth = self.browser(issuer)
        issuer.userinfo = None
        token = issuer.access_token(aud=CLIENT_ID)
        session = auth.get_session(f"{ACCESS_COOKIE}={token}")
        assert session is not None and session.user.email is None
        auth.get_session(f"{ACCESS_COOKIE}={token}")
        assert issuer.count("/oauth2/userinfo") == 2

    def test_refuses_another_apps_token(self, issuer: MockIssuer, warnings_log: pytest.LogCaptureFixture) -> None:
        auth = self.browser(issuer)
        assert auth.get_session(f"{ACCESS_COOKIE}={issuer.access_token()}") is None
        assert "refused" in warnings_log.text

    async def test_handshake_for_a_lapsed_token(self, issuer: MockIssuer) -> None:
        auth = self.browser(issuer, auth_path="/__pontive")
        expired = issuer.access_token(aud=CLIENT_ID, exp=int(time.time()) - 600)
        out = await auth.arefresh(req("/dash?tab=1", f"{ACCESS_COOKIE}={expired}; {SESSION_HINT_COOKIE}=1"))
        assert out.session is None
        assert out.handshake == "/__pontive/oauth2/session?client_id=app_123&return_to=%2Fdash%3Ftab%3D1"
        gone = await auth.arefresh(req("/dash", f"{SESSION_HINT_COOKIE}=1"))
        assert gone.handshake is not None
        signed_out = await auth.arefresh(req("/dash"))
        assert signed_out.handshake is None and signed_out.session is None

    def test_switch_through_the_handshake(self, issuer: MockIssuer) -> None:
        auth = self.browser(issuer)
        res = auth.handle(req(auth.switch_organization_path("org_2", "/team"), origin="http://0.0.0.0:3000"))
        assert res is not None
        assert res.header("location") == (
            "/__pontive/oauth2/session?client_id=app_123&return_to=%2Fteam&organization_id=org_2"
        )
        evil = auth.handle(req(auth.switch_organization_path("org_2", "https://evil.test")))
        assert evil is not None and "return_to=%2F&" in (evil.header("location") or "")
