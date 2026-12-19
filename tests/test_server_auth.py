from __future__ import annotations

import asyncio
import json
import re
import threading
import time
from typing import Any
from urllib.parse import parse_qs, parse_qsl, quote, urlsplit

import httpx
import pytest

from pontive import (
    ACCESS_COOKIE,
    SESSION_HINT_COOKIE,
    Api,
    AuthRequest,
    AuthResponse,
    ConfigurationError,
    ProviderProps,
    ServerAuth,
)
from pontive.cookies import parse_cookies
from pontive.seal import unseal
from tests.conftest import Clock
from tests.issuer import CLIENT_ID, CLIENT_SECRET, FLOW_COOKIE, ISSUER, SESSION_SECRET, MockIssuer, form_of

APP = "https://app.acme.test"


def make_auth(issuer: MockIssuer, **kwargs: Any) -> ServerAuth:
    options: dict[str, Any] = {
        "issuer": ISSUER,
        "client_id": CLIENT_ID,
        "client_secret": CLIENT_SECRET,
        "session_secret": SESSION_SECRET,
        "env": {},
        **issuer.clients(),
    }
    options.update(kwargs)
    return ServerAuth(**options)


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
        # Server mode: the widgets reach the frontend API through the SDK's routes (pontive-spec 52).
        assert make_auth(issuer, sign_in_path="/sign-in").provider_props() == ProviderProps(
            app_id=CLIENT_ID,
            domain="/api/auth",
            mode="server",
            signin_url="/sign-in",
            signup_url="/signup",
            issuer=ISSUER,
            scope="openid email profile pontive:me:read pontive:me:manage",
        )
        props = make_auth(issuer, base_path="/auth/", sign_up_path="/join").provider_props()
        assert (props.domain, props.signin_url, props.signup_url) == ("/auth", "/login", "/join")
        browser = make_auth(issuer, client_secret=None, auth_path="/auth/")
        assert browser.provider_props() == ProviderProps(app_id=CLIENT_ID, domain="/auth")

    def test_provider_props_by_the_providers_names(self, issuer: MockIssuer) -> None:
        # What a template hands the page's <pont-provider>, as JSON.
        assert make_auth(issuer).provider_props().to_dict() == {
            "appId": CLIENT_ID,
            "domain": "/api/auth",
            "mode": "server",
            "signinUrl": "/login",
            "signupUrl": "/signup",
            "issuer": ISSUER,
            "scope": "openid email profile pontive:me:read pontive:me:manage",
        }
        browser = make_auth(issuer, client_secret=None, auth_path="/auth/")
        assert browser.provider_props().to_dict() == {"appId": CLIENT_ID, "domain": "/auth"}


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
        assert res.header("location") == "https://app.acme.test/api/auth/error?error=invalid_state"
        # The sign-in pending in this browser is left for its own callback.
        assert res.set_cookies == []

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


# --- embedded sign-in (pontive-spec 52) ----------------------------------------------------

#: The app's credentials at the issuer, form-encoded first as @pontive/server encodes them.
BASIC = "Basic YXBwXzEyMzpzM2NyZXQlM0F3aXRoJTJGb2RkJTIwY2hhcnM="
START = "/api/auth/v1/frontend/authflows/signin/start"
#: Where a callback no sign-in here started lands, in an app with no sign-in page of its own.
INVALID_STATE = f"{APP}/api/auth/error?error=invalid_state"


def start(
    auth: ServerAuth,
    asked: dict[str, Any] | None,
    jar: Jar | None = None,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    path: str = START,
) -> AuthResponse:
    """The page's same-origin start of a flow, through the SDK's route: one request (pontive-spec 52 §14.2)."""
    sent = {"app_id": CLIENT_ID, "flow_id": "f1", **({"authorization_request": asked} if asked is not None else {})}
    h = {"content-type": "application/json", **({"sec-fetch-site": "same-origin"} if headers is None else headers)}
    if jar is not None and jar.header:
        h["cookie"] = jar.header
    res = auth.handle(AuthRequest("POST", APP + path, h, json.dumps(sent).encode() if body is None else body))
    assert res is not None
    return res


def sign_in_embedded(
    auth: ServerAuth, issuer: MockIssuer, tokens: Tokens, jar: Jar, asked: dict[str, Any] | None = None
) -> AuthResponse:
    """A start, then the flow completing at the issuer, which sends the page to the callback with the code."""
    res = start(auth, {"return_to": "/projects"} if asked is None else asked, jar)
    jar.apply(res.set_cookies)
    pushed = form_of(issuer.par_calls[-1])
    tokens.nonce = pushed["nonce"]
    cb = auth.handle(req(f"/api/auth/callback?code=c1&state={pushed['state']}&iss={quote(ISSUER)}", jar.header))
    assert cb is not None
    jar.apply(cb.set_cookies)
    return cb


class TestEmbeddedSignIn:
    def test_pushes_the_apps_api_as_the_resource(self, issuer: MockIssuer) -> None:
        auth = make_auth(issuer, api=Api(resource="api://acme", scopes=["read"]))
        start(auth, {"return_to": "/projects"})
        pushed = form_of(issuer.par_calls[-1])
        assert pushed["resource"] == "api://acme"
        assert pushed["scope"] == "openid email profile pontive:me:read pontive:me:manage read"

    def test_pushes_with_the_secret_and_starts_the_flow_bound_to_it(self, issuer: MockIssuer) -> None:
        jar = Jar()
        jar.apply(["pontive_session=s0", "__Host-pontive_authflow_session_signin=f0"])
        asked = {"return_to": "/projects", "organization_id": "org_1", "login_hint": "a@b.c", "invite_token": "inv_1"}
        res = start(make_auth(issuer), asked, jar)

        # The auth server's answer, as it gave it.
        assert res.status == 201 and res.json() == {"state": "signin-view"}

        assert issuer.par_calls[0].headers["authorization"] == BASIC
        pushed = form_of(issuer.par_calls[0])
        assert {k: pushed[k] for k in pushed if k not in ("state", "nonce", "code_challenge")} == {
            "response_type": "code",
            "client_id": CLIENT_ID,
            "redirect_uri": f"{APP}/api/auth/callback",
            "scope": "openid email profile pontive:me:read pontive:me:manage",
            "code_challenge_method": "S256",
            "organization_id": "org_1",
            "login_hint": "a@b.c",
            "invite_token": "inv_1",
            # Where this route forwards the frontend API: the flow's emailed links land there.
            "auth_base_url": f"{APP}/api/auth",
        }
        assert all(pushed[k] for k in ("state", "nonce", "code_challenge"))
        # The verifier stays on the server, sealed in the transaction cookie.
        assert "code_verifier" not in pushed

        # The start, sent on bound to the request: the page's values out, request_uri in.
        assert len(issuer.start_calls) == 1
        sent = issuer.start_calls[0]
        assert str(sent.url) == f"{ISSUER}{START.removeprefix('/api/auth')}"
        assert json.loads(sent.content) == {
            "app_id": CLIENT_ID,
            "flow_id": "f1",
            "request_uri": "urn:ietf:params:oauth:request_uri:r1",
        }
        # By the forwarder's rules: the flow cookie goes, the app's own session does not.
        assert sent.headers["cookie"] == "__Host-pontive_authflow_session_signin=f0"

        # The flow cookie the auth server set, untouched, and the sign-in's transaction.
        assert len(res.set_cookies) == 2
        assert res.set_cookies[0] == FLOW_COOKIE
        assert res.set_cookies[1].startswith("pontive_session_tx=") and "HttpOnly" in res.set_cookies[1]

    def test_pushes_exactly_what_the_hosted_sign_in_sends_plus_auth_base_url(self, issuer: MockIssuer) -> None:
        auth = make_auth(issuer)
        hosted = auth.handle(req("/api/auth/login?organization_id=org_1&login_hint=a%40b.c&invite_token=inv_1"))
        assert hosted is not None
        sent = [k for k, _ in parse_qsl(urlsplit(hosted.header("location") or "").query)]
        start(auth, {"organization_id": "org_1", "login_hint": "a@b.c", "invite_token": "inv_1"})
        pushed = [k for k, _ in parse_qsl(issuer.par_calls[0].content.decode())]
        assert "invite_token" in sent
        assert pushed == [*sent, "auth_base_url"]

    def test_takes_only_the_four_strings_and_nothing_that_would_widen_the_request(self, issuer: MockIssuer) -> None:
        asked = {
            "organization_id": "org_1",
            "return_to": 5,
            "scope": "openid admin",
            "redirect_uri": "https://evil.test",
        }
        start(make_auth(issuer), asked)
        pushed = form_of(issuer.par_calls[0])
        assert pushed["organization_id"] == "org_1"
        assert pushed["scope"] == "openid email profile pontive:me:read pontive:me:manage"
        assert pushed["redirect_uri"] == f"{APP}/api/auth/callback"

    def test_signs_in_through_the_callback_as_a_hosted_sign_in_does(self, issuer: MockIssuer) -> None:
        auth = make_auth(issuer)
        tokens = Tokens(issuer)
        jar = Jar()
        cb = sign_in_embedded(auth, issuer, tokens, jar)
        assert cb.status == 302 and cb.header("location") == f"{APP}/projects"
        exchange = tokens.calls[0]
        assert exchange["grant_type"] == "authorization_code" and tokens.auth_headers[0] == BASIC
        assert exchange["redirect_uri"] == f"{APP}/api/auth/callback" and exchange["code_verifier"]
        assert "pontive_session_tx" not in jar.cookies

        session = auth.get_session(jar.header)
        assert session is not None and session.user.id == "user_1"
        assert not hasattr(session, "embedded") and not hasattr(session, "refresh_token")

    @pytest.mark.parametrize("asked", [{}, {"return_to": "//evil.test/steal"}, {"return_to": "https://evil.test"}])
    def test_falls_back_to_after_sign_in_path_and_never_another_origin(
        self, issuer: MockIssuer, asked: dict[str, Any]
    ) -> None:
        cb = sign_in_embedded(make_auth(issuer), issuer, Tokens(issuer), Jar(), asked)
        assert cb.header("location") == f"{APP}/"

    def test_pushes_once_more_when_the_start_refuses_its_request_uri(self, issuer: MockIssuer) -> None:
        issuer.refuse_request_uris = 1
        auth = make_auth(issuer)
        tokens = Tokens(issuer)
        jar = Jar()
        res = start(auth, {"return_to": "/projects"}, jar)
        assert res.status == 201
        assert len(issuer.par_calls) == 2
        assert [json.loads(c.content)["request_uri"] for c in issuer.start_calls] == [
            "urn:ietf:params:oauth:request_uri:r1",
            "urn:ietf:params:oauth:request_uri:r2",
        ]
        # The transaction is the second request's: its callback signs in.
        jar.apply(res.set_cookies)
        pushed = form_of(issuer.par_calls[1])
        tokens.nonce = pushed["nonce"]
        cb = auth.handle(req(f"/api/auth/callback?code=c1&state={pushed['state']}", jar.header))
        assert cb is not None and cb.header("location") == f"{APP}/projects"

    def test_passes_a_second_refusal_on_with_no_transaction(self, issuer: MockIssuer) -> None:
        issuer.refuse_request_uris = 2
        res = start(make_auth(issuer), {})
        assert res.status == 400
        assert res.json() == {
            "error": {"code": "invalid_request", "message": "invalid_request_uri: the request_uri was spent"}
        }
        assert (len(issuer.par_calls), len(issuer.start_calls)) == (2, 2)
        assert res.set_cookies == []

    def test_passes_any_other_refusal_on_as_it_came(self, issuer: MockIssuer) -> None:
        issuer.start_refusal = (403, "origin_not_allowed", "the origin is not allowed")
        res = start(make_auth(issuer), {})
        assert res.status == 403
        assert res.json() == {"error": {"code": "origin_not_allowed", "message": "the origin is not allowed"}}
        assert len(issuer.par_calls) == 1 and res.set_cookies == []

    @pytest.mark.parametrize(
        "body",
        [b"not json", b"[1]", b"null", b"", b"\xff", b"[" * 100_000],
        ids=["text", "array", "null", "empty", "not-utf8", "too-deep"],
    )
    def test_refuses_a_start_that_is_not_a_json_object(self, issuer: MockIssuer, body: bytes) -> None:
        res = start(make_auth(issuer), None, body=body)
        assert res.status == 400 and res.json()["error"] == "invalid_request"
        assert res.header("cache-control") == "no-store"
        assert issuer.par_calls == [] and issuer.start_calls == []

    def test_accepts_a_matching_origin_without_sec_fetch_site(self, issuer: MockIssuer) -> None:
        assert start(make_auth(issuer), {}, headers={"origin": APP}).status == 201

    @pytest.mark.parametrize(
        "headers",
        [
            {"sec-fetch-site": "cross-site"},
            {"sec-fetch-site": "same-site"},
            {"sec-fetch-site": "none"},
            {"origin": "https://evil.test"},
            {},
        ],
    )
    def test_refuses_another_site_or_a_request_that_says_nothing(
        self, issuer: MockIssuer, headers: dict[str, str]
    ) -> None:
        res = start(make_auth(issuer), {}, headers=headers)
        assert res.status == 403 and res.set_cookies == []
        assert issuer.par_calls == [] and issuer.start_calls == []

    def test_answers_501_when_the_issuer_offers_no_pushed_requests(self, issuer: MockIssuer) -> None:
        issuer.par = False
        res = start(make_auth(issuer), {})
        assert res.status == 501 and res.json()["error"] == "par_unsupported"
        assert res.set_cookies == [] and issuer.start_calls == []

    def test_passes_the_issuers_refusal_of_the_push_on_as_a_502(
        self, issuer: MockIssuer, warnings_log: pytest.LogCaptureFixture
    ) -> None:
        issuer.par_refusal = (400, {"error": "invalid_request", "error_description": "redirect_uri is not registered"})
        res = start(make_auth(issuer), {})
        assert res.status == 502
        assert res.json() == {"error": "invalid_request", "error_description": "redirect_uri is not registered"}
        assert res.set_cookies == [] and issuer.start_calls == []
        assert "invalid_request" in warnings_log.text

    def test_answers_502_when_the_issuer_cannot_be_reached_to_push(self, issuer: MockIssuer) -> None:
        def down(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("down", request=request)

        auth = make_auth(issuer, http_client=httpx.Client(transport=httpx.MockTransport(down)))
        res = start(auth, {})
        assert res.status == 502 and res.json()["error"] == "server_error"

    def test_is_not_offered_on_a_builder_preview(self, issuer: MockIssuer) -> None:
        auth = make_auth(issuer, base_url="https://abc.lovableproject.com")
        headers = {"sec-fetch-site": "same-origin", "content-type": "application/json"}
        res = auth.handle(AuthRequest("POST", f"https://abc.lovableproject.com{START}", headers, b"{}"))
        assert res is not None
        assert res.status == 501 and res.json()["error"] == "unsupported_on_preview"
        assert issuer.par_calls == []

    def test_a_failed_embedded_sign_in_lands_on_the_sign_in_page(self, issuer: MockIssuer) -> None:
        auth = make_auth(issuer)
        jar = Jar()
        jar.apply(start(auth, {"return_to": "/projects"}, jar).set_cookies)
        state = form_of(issuer.par_calls[0])["state"]
        cb = auth.handle(req(f"/api/auth/callback?error=access_denied&state={state}", jar.header))
        assert cb is not None and cb.header("location") == f"{APP}/login?error=access_denied"

    def test_logs_out_by_revoking_the_refresh_token_without_the_end_session_endpoint(self, issuer: MockIssuer) -> None:
        auth = make_auth(issuer)
        jar = Jar()
        sign_in_embedded(auth, issuer, Tokens(issuer), jar)
        res = auth.handle(req("/api/auth/logout", jar.header, method="POST"))
        assert res is not None
        jar.apply(res.set_cookies)
        assert res.header("location") == f"{APP}/"
        assert "pontive_session" not in jar.cookies
        assert len(issuer.revoke_calls) == 1
        assert issuer.revoke_calls[0].headers["authorization"] == BASIC
        assert form_of(issuer.revoke_calls[0]) == {
            "token": "refresh-token-1",
            "token_type_hint": "refresh_token",
            "client_id": CLIENT_ID,
        }

    def test_revokes_the_rotated_refresh_token_after_a_refresh(self, issuer: MockIssuer) -> None:
        auth = make_auth(issuer)
        jar = Jar()
        sign_in_embedded(auth, issuer, Tokens(issuer, expires_in=30), jar)
        jar.apply(auth.refresh(req("/projects", jar.header)).set_cookies)
        auth.handle(req("/api/auth/logout", jar.header, method="POST"))
        assert form_of(issuer.revoke_calls[0])["token"] == "refresh-token-2"

    def test_an_organization_switch_keeps_it_embedded(self, issuer: MockIssuer) -> None:
        auth = make_auth(issuer)
        jar = Jar()
        sign_in_embedded(auth, issuer, Tokens(issuer), jar)
        switched = auth.handle(req(auth.switch_organization_path("org_9", "/team"), jar.header))
        assert switched is not None
        jar.apply(switched.set_cookies)
        auth.handle(req("/api/auth/logout", jar.header, method="POST"))
        assert len(issuer.revoke_calls) == 1

    def test_still_signs_out_locally_when_the_issuer_cannot_be_reached_to_revoke(
        self, issuer: MockIssuer, warnings_log: pytest.LogCaptureFixture
    ) -> None:
        auth = make_auth(issuer)
        jar = Jar()
        sign_in_embedded(auth, issuer, Tokens(issuer), jar)
        issuer.fail_revoke = True
        res = auth.handle(req("/api/auth/logout", jar.header, method="POST"))
        assert res is not None
        jar.apply(res.set_cookies)
        assert res.header("location") == f"{APP}/"
        assert "pontive_session" not in jar.cookies
        assert "revoke" in warnings_log.text

    def test_leaves_a_hosted_sign_ins_logout_as_it_was(self, issuer: MockIssuer) -> None:
        auth = make_auth(issuer)
        jar, _ = sign_in(auth, Tokens(issuer))
        res = auth.handle(req("/api/auth/logout", jar.header, method="POST"))
        assert res is not None and urlsplit(res.header("location") or "").path == "/oauth2/logout"
        assert issuer.revoke_calls == []

    async def test_async_embedded_sign_in(self, issuer: MockIssuer) -> None:
        auth = make_auth(issuer)
        tokens = Tokens(issuer)
        jar = Jar()
        body = json.dumps({"app_id": CLIENT_ID, "authorization_request": {"return_to": "/x"}}).encode()
        headers = {"sec-fetch-site": "same-origin", "content-type": "application/json"}
        res = await auth.ahandle(AuthRequest("POST", APP + START, headers, body))
        assert res is not None and res.status == 201
        jar.apply(res.set_cookies)
        pushed = form_of(issuer.par_calls[0])
        tokens.nonce = pushed["nonce"]
        cb = await auth.ahandle(req(f"/api/auth/callback?code=c1&state={pushed['state']}", jar.header))
        assert cb is not None and cb.header("location") == f"{APP}/x"
        jar.apply(cb.set_cookies)
        out = await auth.ahandle(req("/api/auth/logout", jar.header, method="POST"))
        assert out is not None and len(issuer.revoke_calls) == 1


EVENTS = "/api/auth/v1/frontend/authflows/signin/events"


def forward(
    auth: ServerAuth, path: str = EVENTS, *, body: bytes = b"{}", headers: dict[str, str] | None = None, **more: str
) -> AuthResponse | None:
    """A POST from the page to the frontend API through the SDK's route. ``a_b`` names the header ``a-b``."""
    h = {k.replace("_", "-"): v for k, v in {**(headers or {}), **more}.items()}
    return auth.handle(AuthRequest("POST", APP + path, h, body))


class TestFrontendApi:
    """The frontend API through the SDK's route (pontive-spec 52 §6.1)."""

    def test_forwards_under_base_path_leaving_the_apps_own_cookies_behind(self, issuer: MockIssuer) -> None:
        res = forward(
            make_auth(issuer),
            f"{EVENTS}?locale=de",
            body=json.dumps({"app_id": CLIENT_ID}).encode(),
            cookie="pontive_session=s0; pontive_session.1=s1; pontive_session_tx=t; __Host-pontive_flow=f1; other=1; other=2",
            content_type="application/json",
            origin=APP,
            user_agent="Browser/1.0",
            x_forwarded_for="203.0.113.9",
        )
        assert res is not None and res.status == 201 and res.json() == {"ok": True}
        # Each cookie the auth server set comes back as it was set, Expires and all.
        assert res.set_cookies == [
            "__Host-pontive_flow=f2; Path=/; Secure; HttpOnly; Expires=Wed, 21 Oct 2026 07:28:00 GMT",
            "__Host-pontive_flow_hint=1; Path=/; Secure",
        ]
        # Describes the body as it was received, which is not the body handed on.
        assert res.header("content-length") is None

        assert len(issuer.frontend_calls) == 1
        sent = issuer.frontend_calls[0]
        assert str(sent.url) == f"{ISSUER}/v1/frontend/authflows/signin/events?locale=de"
        # Only a start is bound to an authorization request: this pushes nothing.
        assert issuer.par_calls == []
        assert sent.method == "POST" and sent.content == json.dumps({"app_id": CLIENT_ID}).encode()
        assert sent.headers["cookie"] == "__Host-pontive_flow=f1; other=1; other=2"
        assert sent.headers["origin"] == APP and sent.headers["user-agent"] == "Browser/1.0"
        assert sent.headers["host"] == "acme.auth.us.pontive.test"
        assert sent.headers["x-forwarded-for"] == "203.0.113.9"
        assert (sent.headers["x-forwarded-proto"], sent.headers["x-forwarded-host"]) == ("https", "app.acme.test")
        # The app vouches for its user's address with its credentials (pontive-spec 52 §14.4).
        assert sent.headers["x-pontive-client-ip"] == "203.0.113.9"
        assert sent.headers["x-pontive-forwarder-authorization"] == BASIC

    def test_drops_what_describes_the_hop_and_keeps_what_a_proxy_in_front_wrote(self, issuer: MockIssuer) -> None:
        forward(
            make_auth(issuer),
            connection="keep-alive",
            keep_alive="timeout=5",
            te="trailers",
            accept_encoding="gzip",
            content_length="2",
            host="app.acme.test",
            x_forwarded_proto="http",
            x_forwarded_host="public.acme.test",
        )
        sent = issuer.frontend_calls[0].headers
        for name in ("connection", "keep-alive", "te", "accept-encoding"):
            assert name not in sent, name
        assert sent["host"] == "acme.auth.us.pontive.test" and sent["content-length"] == "2"
        assert (sent["x-forwarded-proto"], sent["x-forwarded-host"]) == ("http", "public.acme.test")

    @pytest.mark.parametrize(
        ("hops", "chain", "address"),
        [
            # What the client sent, then what the CDN and the load balancer appended.
            (1, "198.51.100.66, 203.0.113.7, 130.176.1.2", "130.176.1.2"),
            (2, "198.51.100.66, 203.0.113.7, 130.176.1.2", "203.0.113.7"),
            # Fewer entries than proxies: the furthest any of them saw.
            (2, "203.0.113.7", "203.0.113.7"),
        ],
    )
    def test_the_address_is_the_entry_proxy_hops_places_from_the_end(
        self, issuer: MockIssuer, hops: int, chain: str, address: str
    ) -> None:
        forward(make_auth(issuer, proxy_hops=hops), x_forwarded_for=chain)
        assert issuer.frontend_calls[0].headers["x-pontive-client-ip"] == address

    @pytest.mark.parametrize(
        ("headers", "address"),
        [
            ({"x_real_ip": "203.0.113.8"}, "203.0.113.8"),
            ({"x_forwarded_for": "203.0.113.9:51234"}, "203.0.113.9"),
            ({"x_forwarded_for": "[2001:db8::1]:443"}, "2001:db8::1"),
            ({"x_forwarded_for": "2001:db8::2"}, "2001:db8::2"),
        ],
    )
    def test_the_address_is_x_real_ip_without_a_chain_and_never_has_a_port(
        self, issuer: MockIssuer, headers: dict[str, str], address: str
    ) -> None:
        forward(make_auth(issuer), headers=headers)
        assert issuer.frontend_calls[0].headers["x-pontive-client-ip"] == address

    def test_replaces_whatever_the_browser_sent_under_the_same_names(self, issuer: MockIssuer) -> None:
        forward(
            make_auth(issuer),
            x_forwarded_for="203.0.113.7",
            x_pontive_client_ip="192.0.2.1",
            x_pontive_client_user_agent="forged",
            x_pontive_forwarder_authorization="Basic Zm9yZ2VkOnNlY3JldA==",
        )
        sent = issuer.frontend_calls[0].headers
        assert sent["x-pontive-client-ip"] == "203.0.113.7"
        assert "x-pontive-client-user-agent" not in sent
        assert sent["x-pontive-forwarder-authorization"] == BASIC

    @pytest.mark.parametrize(
        "headers",
        [
            {},
            {"x_forwarded_for": "unknown"},
            {"x_real_ip": "999.1.1.1"},
            {"x_forwarded_for": "2001:db8::g"},
            {"x_forwarded_for": "fe80::1%eth0"},
            {"x_pontive_client_ip": "192.0.2.1"},
        ],
    )
    def test_vouches_for_nothing_without_an_address(self, issuer: MockIssuer, headers: dict[str, str]) -> None:
        forward(make_auth(issuer), headers=headers)
        sent = issuer.frontend_calls[0].headers
        assert "x-pontive-client-ip" not in sent and "x-pontive-forwarder-authorization" not in sent

    def test_proxy_hops_from_the_environment(self, issuer: MockIssuer) -> None:
        assert make_auth(issuer).proxy_hops == 1
        assert make_auth(issuer, env={"PONTIVE_PROXY_HOPS": " 2 "}).proxy_hops == 2
        assert make_auth(issuer, env={"PONTIVE_PROXY_HOPS": "2"}, proxy_hops=3).proxy_hops == 3

    @pytest.mark.parametrize("hops", [0, -1, 1.5, float("nan"), True, "2"])
    def test_refuses_a_proxy_hops_that_is_not_a_whole_number(self, issuer: MockIssuer, hops: Any) -> None:
        with pytest.raises(ConfigurationError, match="proxy_hops must be a whole number"):
            make_auth(issuer, proxy_hops=hops)

    @pytest.mark.parametrize("value", ["0", "-1", "1.5", "two", "nan", "inf"])
    def test_refuses_a_pontive_proxy_hops_that_is_not_one(self, issuer: MockIssuer, value: str) -> None:
        with pytest.raises(ConfigurationError, match="PONTIVE_PROXY_HOPS"):
            make_auth(issuer, env={"PONTIVE_PROXY_HOPS": value})

    def test_sends_no_cookie_header_when_only_the_apps_own_cookies_were_sent(self, issuer: MockIssuer) -> None:
        auth = make_auth(issuer)
        res = auth.handle(req("/api/auth/v1/frontend/instance", "pontive_session=s0; pontive_session_tx=t"))
        assert res is not None
        assert str(issuer.frontend_calls[0].url) == f"{ISSUER}/v1/frontend/instance"
        assert "cookie" not in issuer.frontend_calls[0].headers
        assert issuer.frontend_calls[0].content == b""

    @pytest.mark.parametrize(
        "path",
        [
            "/api/auth/v1/frontendx",
            "/api/auth/v1/me/sessions",
            "/api/auth/oauth2/token",
            "/api/auth/v1/frontend/../../oauth2/token",
            "/api/auth/v1/frontend/%2e%2e/%2E%2e/oauth2/token",
            "/api/auth/v1/frontend/..\\..\\oauth2/token",
            "/api/auth/v1/frontend/..%2f..%2foauth2/token",
            "/api/auth/v1/frontend/..%5C..%5Coauth2/token",
            "/api/auth/v1/frontend/authflows/signin%2F..%2F..%2Fx/start",
            "/v1/frontend/instance",
        ],
    )
    def test_carries_nothing_outside_the_frontend_api(self, issuer: MockIssuer, path: str) -> None:
        auth = make_auth(issuer)
        assert auth.handle(req(path)) is None
        assert auth.handle(req(path, method="POST")) is None
        assert issuer.frontend_calls == [] and issuer.start_calls == []

    def test_nothing_is_forwarded_in_browser_mode(self, issuer: MockIssuer) -> None:
        auth = make_auth(issuer, client_secret=None, session_secret=None)
        assert auth.handle(req("/api/auth/v1/frontend/instance")) is None
        assert not auth.forwards_body(AuthRequest("POST", APP + EVENTS))

    def test_names_the_requests_whose_body_it_needs(self, issuer: MockIssuer) -> None:
        auth = make_auth(issuer)
        assert auth.forwards_body(AuthRequest("POST", APP + START))
        assert auth.forwards_body(AuthRequest("POST", APP + "/api/auth/v1/frontend"))
        assert not auth.forwards_body(AuthRequest("GET", APP + EVENTS))
        assert not auth.forwards_body(AuthRequest("POST", APP + "/api/auth/logout"))
        assert not auth.forwards_body(AuthRequest("POST", APP + "/api/auth/v1/frontend/../logout"))

    def test_answers_502_when_the_issuer_cannot_be_reached(
        self, issuer: MockIssuer, warnings_log: pytest.LogCaptureFixture
    ) -> None:
        issuer.fail_frontend = True
        res = make_auth(issuer).handle(req("/api/auth/v1/frontend/instance"))
        assert res is not None and res.status == 502
        assert "could not reach the auth server" in warnings_log.text

    def test_never_follows_a_redirect_whatever_the_apps_client_does(self, issuer: MockIssuer) -> None:
        client = httpx.Client(transport=httpx.MockTransport(issuer.handler), follow_redirects=True)
        res = make_auth(issuer, http_client=client).handle(req("/api/auth/v1/frontend/redirect"))
        assert res is not None and res.status == 302
        assert res.header("location") == f"{ISSUER}/oauth2/jwks.json"
        assert issuer.count("/oauth2/jwks.json") == 0

    def test_the_apps_client_keeps_none_of_the_users_cookies(self, issuer: MockIssuer) -> None:
        client = issuer.client()
        auth = make_auth(issuer, http_client=client)
        client.cookies.set("mine", "1", domain="api.acme.test")
        forward(auth)
        jar = Jar()
        jar.apply(start(auth, {}, jar).set_cookies)
        assert [c.name for c in client.cookies.jar] == ["mine"]

    async def test_async_forward(self, issuer: MockIssuer) -> None:
        client = issuer.async_client()
        auth = make_auth(issuer, async_http_client=client)
        res = await auth.ahandle(AuthRequest("POST", APP + EVENTS, {"x-forwarded-for": "203.0.113.9"}, b'{"a":1}'))
        assert res is not None and res.status == 201 and len(res.set_cookies) == 2
        assert issuer.frontend_calls[0].content == b'{"a":1}'
        assert issuer.frontend_calls[0].headers["x-pontive-client-ip"] == "203.0.113.9"
        assert list(client.cookies.jar) == []


class TestPendingSignIns:
    """Sign-ins pending at once in one browser (pontive-spec 52 §14.3)."""

    @staticmethod
    def begin(auth: ServerAuth, jar: Jar, return_to: str) -> dict[str, str]:
        """A hosted sign-in begun: its state and nonce, its transaction now in the jar."""
        login = auth.handle(req(f"/api/auth/login?returnTo={quote(return_to)}", jar.header))
        assert login is not None
        jar.apply(login.set_cookies)
        q = parse_qs(urlsplit(login.header("location") or "").query)
        return {"state": q["state"][0], "nonce": q["nonce"][0]}

    @staticmethod
    def complete(auth: ServerAuth, tokens: Tokens, jar: Jar, begun: dict[str, str]) -> str | None:
        tokens.nonce = begun["nonce"]
        cb = auth.handle(req(f"/api/auth/callback?code=c1&state={begun['state']}", jar.header))
        assert cb is not None
        jar.apply(cb.set_cookies)
        return cb.header("location")

    def test_completes_an_earlier_sign_in_after_a_later_one_began(self, issuer: MockIssuer) -> None:
        auth, tokens, jar = make_auth(issuer), Tokens(issuer), Jar()
        first = self.begin(auth, jar, "/first")
        second = self.begin(auth, jar, "/second")
        assert self.complete(auth, tokens, jar, first) == f"{APP}/first"
        # Only the ended one is gone: the other is still pending.
        assert "pontive_session_tx" in jar.cookies
        assert self.complete(auth, tokens, jar, second) == f"{APP}/second"
        assert "pontive_session_tx" not in jar.cookies

    def test_uses_each_one_once(self, issuer: MockIssuer) -> None:
        auth, tokens, jar = make_auth(issuer), Tokens(issuer), Jar()
        begun = self.begin(auth, jar, "/once")
        assert self.complete(auth, tokens, jar, begun) == f"{APP}/once"
        assert self.complete(auth, tokens, jar, begun) == INVALID_STATE

    def test_leaves_the_pending_ones_alone_on_a_callback_whose_state_is_none_of_theirs(
        self, issuer: MockIssuer
    ) -> None:
        auth, tokens, jar = make_auth(issuer), Tokens(issuer), Jar()
        begun = self.begin(auth, jar, "/kept")
        forged = auth.handle(req("/api/auth/callback?code=c1&state=forged", jar.header))
        assert forged is not None and forged.header("location") == INVALID_STATE
        jar.apply(forged.set_cookies)
        assert self.complete(auth, tokens, jar, begun) == f"{APP}/kept"

    def test_never_completes_a_sign_in_from_a_callback_without_a_state(self, issuer: MockIssuer) -> None:
        auth, tokens, jar = make_auth(issuer), Tokens(issuer), Jar()
        tokens.nonce = self.begin(auth, jar, "/x")["nonce"]
        cb = auth.handle(req("/api/auth/callback?code=c1", jar.header))
        # Refused, and the page's Try again goes back to where it began.
        assert cb is not None and cb.header("location") == f"{INVALID_STATE}&returnTo=%2Fx"
        assert tokens.calls == []

    def test_keeps_the_four_newest_the_oldest_going_first(self, issuer: MockIssuer) -> None:
        auth, tokens, jar = make_auth(issuer), Tokens(issuer), Jar()
        begun = [self.begin(auth, jar, f"/p{i}") for i in range(5)]
        assert self.complete(auth, tokens, jar, begun[0]) == INVALID_STATE
        for i in range(4, 0, -1):
            assert self.complete(auth, tokens, jar, begun[i]) == f"{APP}/p{i}"

    def test_drops_one_older_than_the_transactions_ten_minutes(
        self, issuer: MockIssuer, clock: Clock, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # The issuer's tokens are minted on the same clock.
        monkeypatch.setattr(time, "time", clock.now)
        auth, tokens, jar = make_auth(issuer), Tokens(issuer), Jar()
        old = self.begin(auth, jar, "/old")
        clock.advance(9 * 60)
        recent = self.begin(auth, jar, "/recent")
        clock.advance(2 * 60)
        assert self.complete(auth, tokens, jar, old) == INVALID_STATE
        assert self.complete(auth, tokens, jar, recent) == f"{APP}/recent"

    def test_stays_under_a_cookies_size_dropping_the_oldest_to_keep_the_newest(self, issuer: MockIssuer) -> None:
        auth, tokens, jar = make_auth(issuer), Tokens(issuer), Jar()
        long = "/" + "a" * 900
        begun = [self.begin(auth, jar, f"{long}{i}") for i in range(4)]
        assert len(jar.cookies["pontive_session_tx"]) < 3800
        assert self.complete(auth, tokens, jar, begun[3]) == f"{APP}{long}3"
        assert self.complete(auth, tokens, jar, begun[0]) == INVALID_STATE

    def test_completes_the_sign_in_on_screen_after_a_start_for_another_page(self, issuer: MockIssuer) -> None:
        # The sign-in page's flow, then a start for the sign-up page a switch went
        # to, which the user never took: the sign-in still completes.
        auth, tokens, jar = make_auth(issuer), Tokens(issuer), Jar()
        jar.apply(start(auth, {"return_to": "/signed-in"}, jar).set_cookies)
        signin = form_of(issuer.par_calls[0])
        signup = "/api/auth/v1/frontend/authflows/signup/start"
        jar.apply(start(auth, {"return_to": "/signed-up"}, jar, path=signup).set_cookies)
        tokens.nonce = signin["nonce"]
        cb = auth.handle(req(f"/api/auth/callback?code=c1&state={signin['state']}", jar.header))
        assert cb is not None and cb.header("location") == f"{APP}/signed-in"

    def test_the_cookie_is_pontive_servers_shape(self, issuer: MockIssuer) -> None:
        auth, jar = make_auth(issuer), Jar()
        self.begin(auth, jar, "/hosted")
        jar.apply(start(auth, {"return_to": "/embedded"}, jar).set_cookies)
        sealed = unseal(jar.cookies["pontive_session_tx"], SESSION_SECRET)
        assert sealed is not None
        embedded, hosted = sealed["pending"]
        assert set(hosted) == {
            "state",
            "verifier",
            "nonce",
            "returnTo",
            "popup",
            "redirectUri",
            "previewCallback",
            "at",
        }
        assert set(embedded) == {*hosted, "embedded"} and embedded["embedded"] is True
        assert (embedded["returnTo"], hosted["returnTo"]) == ("/embedded", "/hosted")
