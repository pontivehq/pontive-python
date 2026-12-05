from __future__ import annotations

import asyncio
import json
import time
from typing import Any

import httpx
import pytest
from joserfc.jwk import RSAKey

from pontive import BearerError, ClientCredentials, MetadataFetch, ResourceServer
from pontive._jwt import KeySetCache
from tests.conftest import Clock
from tests.issuer import CLIENT_ID, ISSUER, RESOURCE, MockIssuer


def make_rs(issuer: MockIssuer, **kwargs) -> ResourceServer:
    kwargs.setdefault("issuer", ISSUER)
    kwargs.setdefault("resource", RESOURCE)
    return ResourceServer(**kwargs, **issuer.clients())


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


class TestVerify:
    def test_accepts_a_valid_token_and_builds_the_principal(self, issuer: MockIssuer) -> None:
        rs = make_rs(issuer)
        token = issuer.access_token(org_id="org_1", roles=["admin", 3], permissions=["doc:read"], legacy_user_id="u9")
        p = rs.verify(bearer(token))
        assert p.sub == "user_1"
        assert p.kind == "user"
        assert p.client_id == CLIENT_ID
        assert p.org_id == "org_1"
        assert p.roles == ("admin",)
        assert p.permissions == ("doc:read",)
        assert p.scopes == ("openid", "files:read")
        assert p.token == token
        assert p.claims["legacy_user_id"] == "u9"
        assert not p.is_delegated
        assert p.actor is None

    async def test_async_twin(self, issuer: MockIssuer) -> None:
        rs = make_rs(issuer)
        p = await rs.averify_token(issuer.access_token(), scopes=["files:read"])
        assert p.sub == "user_1"

    def test_kinds_and_agent_instance(self, issuer: MockIssuer) -> None:
        rs = make_rs(issuer)
        assert rs.verify_token(issuer.access_token(sub="sa_1")).kind == "service_account"
        agent = rs.verify_token(issuer.access_token(sub="agt_1", agent_instance="run-7"))
        assert (agent.kind, agent.agent_instance) == ("agent", "run-7")
        assert rs.verify_token(issuer.access_token(agent_instance="x")).agent_instance is None

    def test_delegated_agent_keeps_the_user_as_subject(self, issuer: MockIssuer) -> None:
        rs = make_rs(issuer)
        p = rs.verify_token(issuer.access_token(act={"sub": "agt_9", "agent_instance": "i1"}))
        assert p.is_delegated
        assert p.sub == "user_1"
        assert p.actor is not None
        assert (p.actor.sub, p.actor.kind, p.actor.agent_instance) == ("agt_9", "agent", "i1")

    def test_service_account_conduit_is_not_delegated(self, issuer: MockIssuer) -> None:
        p = make_rs(issuer).verify_token(issuer.access_token(act={"sub": "sa_api"}))
        assert not p.is_delegated
        assert p.actor is not None and p.actor.kind == "service_account"

    @pytest.mark.parametrize("act", [{"sub": "user_2"}, {"sub": 5}, "agt_1"])
    def test_refuses_an_unknown_actor(self, issuer: MockIssuer, act: object) -> None:
        with pytest.raises(BearerError) as err:
            make_rs(issuer).verify_token(issuer.access_token(act=act))
        assert err.value.status == 401 and err.value.code == "invalid_token"

    def test_refuses_an_unknown_subject_kind(self, issuer: MockIssuer) -> None:
        with pytest.raises(BearerError, match="subject"):
            make_rs(issuer).verify_token(issuer.access_token(sub="org_1"))

    def test_second_issuer(self) -> None:
        a, b = MockIssuer(), MockIssuer("https://auth.acme.test")
        transport = httpx.MockTransport(lambda r: (a if str(r.url).startswith(a.issuer) else b).handler(r))
        rs = ResourceServer(
            issuer=[a.issuer, b.issuer + "/"], resource=RESOURCE, http_client=httpx.Client(transport=transport)
        )
        assert rs.verify_token(b.access_token()).sub == "user_1"
        assert rs.verify_token(a.access_token()).sub == "user_1"

    def test_refuses_an_unconfigured_issuer_without_fetching(self, issuer: MockIssuer) -> None:
        rs = make_rs(issuer)
        with pytest.raises(BearerError, match="issuer"):
            rs.verify_token(issuer.access_token(iss="https://evil.test"))
        assert issuer.requests == []

    def test_refuses_a_token_signed_by_another_key(self, issuer: MockIssuer) -> None:
        other = RSAKey.generate_key(2048, parameters={"kid": "k1"}, private=True)
        token = issuer.sign({"iss": ISSUER, "sub": "user_1", "aud": RESOURCE, "exp": time.time() + 60}, key=other)
        with pytest.raises(BearerError) as err:
            make_rs(issuer).verify_token(token)
        assert err.value.code == "invalid_token"

    def test_audience(self, issuer: MockIssuer) -> None:
        rs = make_rs(issuer)
        with pytest.raises(BearerError, match="aud"):
            rs.verify_token(issuer.access_token(aud="https://other.test"))
        assert rs.verify_token(issuer.access_token(aud=["x", RESOURCE])).sub == "user_1"

    def test_leeway_on_exp(self, issuer: MockIssuer) -> None:
        token = issuer.access_token(exp=int(time.time()) - 30)
        assert make_rs(issuer).verify_token(token).sub == "user_1"
        with pytest.raises(BearerError, match="exp"):
            make_rs(issuer, leeway_seconds=0).verify_token(token)
        with pytest.raises(BearerError, match="exp"):
            make_rs(issuer).verify_token(issuer.access_token(exp=int(time.time()) - 120))

    def test_nbf_with_the_same_leeway(self, issuer: MockIssuer) -> None:
        assert make_rs(issuer).verify_token(issuer.access_token(nbf=int(time.time()) + 30)).sub == "user_1"
        with pytest.raises(BearerError, match="nbf"):
            make_rs(issuer).verify_token(issuer.access_token(nbf=int(time.time()) + 120))

    def test_never_accepts_an_id_token(self, issuer: MockIssuer) -> None:
        with pytest.raises(BearerError, match="typ"):
            make_rs(issuer).verify_token(issuer.access_token(_typ="JWT"))
        with pytest.raises(BearerError, match="typ"):
            make_rs(issuer).verify_token(issuer.access_token(_typ=None))
        assert make_rs(issuer).verify_token(issuer.access_token(_typ="application/at+jwt")).sub == "user_1"

    def test_requires_exp_and_sub(self, issuer: MockIssuer) -> None:
        with pytest.raises(BearerError, match="exp"):
            make_rs(issuer).verify_token(issuer.access_token(exp=None))
        with pytest.raises(BearerError, match="sub"):
            make_rs(issuer).verify_token(issuer.access_token(sub=None))

    @pytest.mark.parametrize("token", ["nope", "a.b", "a.b.c.d.e", "e30.e30.", "W10.e30.sig"])
    def test_refuses_what_is_not_a_jws(self, issuer: MockIssuer, token: str) -> None:
        with pytest.raises(BearerError) as err:
            make_rs(issuer).verify_token(token)
        assert err.value.code == "invalid_token"

    def test_refuses_alg_none(self, issuer: MockIssuer) -> None:
        import base64

        def b64(d: dict[str, Any]) -> str:
            return base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()

        token = f"{b64({'alg': 'none', 'typ': 'at+jwt'})}.{b64({'iss': ISSUER, 'sub': 'user_1', 'aud': RESOURCE, 'exp': time.time() + 60})}."
        with pytest.raises(BearerError, match="algorithm"):
            make_rs(issuer).verify_token(token)

    def test_refuses_hs256_keyed_with_the_public_key(self, issuer: MockIssuer) -> None:
        with pytest.raises(BearerError, match="algorithm"):
            make_rs(issuer).verify_token(issuer.hs256_token())

    def test_refuses_hmac_in_the_allow_list(self, issuer: MockIssuer) -> None:
        with pytest.raises(ValueError, match="HS256"):
            make_rs(issuer, algorithms=["RS256", "HS256"])
        with pytest.raises(ValueError, match="none"):
            make_rs(issuer, algorithms=["none"])

    def test_es256_and_ps256(self, issuer: MockIssuer) -> None:
        claims = {"iss": ISSUER, "sub": "user_1", "aud": RESOURCE, "exp": int(time.time()) + 60}
        es = issuer.sign(claims, key=issuer.ec_key, alg="ES256", kid="e1")
        assert make_rs(issuer).verify_token(es).sub == "user_1"
        rsa_any = RSAKey.import_key(issuer.key.as_dict(private=True) | {"alg": "PS256"})
        issuer.published = [rsa_any]
        ps = issuer.sign(claims, key=rsa_any, alg="PS256")
        assert make_rs(issuer).verify_token(ps).sub == "user_1"
        with pytest.raises(BearerError, match="algorithm"):
            make_rs(issuer, algorithms=["RS256"]).verify_token(ps)

    def test_caches_the_keys(self, issuer: MockIssuer) -> None:
        rs = make_rs(issuer)
        for _ in range(5):
            rs.verify_token(issuer.access_token())
        assert issuer.count("/oauth2/jwks.json") == 1
        assert issuer.count("/.well-known/openid-configuration") == 1

    def test_rotation_refetches_on_an_unknown_kid_with_a_cooldown(self, issuer: MockIssuer, clock: Clock) -> None:
        rs = make_rs(issuer)
        rs.verify_token(issuer.access_token())
        clock.advance(31)
        new = RSAKey.generate_key(2048, parameters={"kid": "k2"}, private=True)
        issuer.published = [new]
        claims = {"iss": ISSUER, "sub": "user_1", "aud": RESOURCE, "exp": int(clock.now()) + 60}
        assert rs.verify_token(issuer.sign(claims, key=new, kid="k2")).sub == "user_1"
        assert issuer.count("/oauth2/jwks.json") == 2
        # A junk kid right after does not refetch: the cooldown holds.
        with pytest.raises(BearerError):
            rs.verify_token(issuer.sign(claims, key=new, kid="junk"))
        assert issuer.count("/oauth2/jwks.json") == 2
        clock.advance(31)
        with pytest.raises(BearerError):
            rs.verify_token(issuer.sign(claims, key=new, kid="junk"))
        assert issuer.count("/oauth2/jwks.json") == 3

    def test_a_request_that_read_the_old_set_sees_a_fetch_that_finished_meanwhile(
        self, issuer: MockIssuer, clock: Clock, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Two requests after a rotation: the first reads the old set and misses
        # the new kid; before it checks the cooldown, the second fetches the
        # new set. The first is within the cooldown and must use that set.
        rs = make_rs(issuer)
        rs.verify_token(issuer.access_token())
        clock.advance(31)
        new = RSAKey.generate_key(2048, parameters={"kid": "k2"}, private=True)
        issuer.published = [new]
        claims = {"iss": ISSUER, "sub": "user_1", "aud": RESOURCE, "exp": int(clock.now()) + 60}
        token = issuer.sign(claims, key=new, kid="k2")

        original = KeySetCache.candidates
        raced = False

        def candidates(cache: KeySetCache, header: Any) -> list[Any]:
            nonlocal raced
            keys = original(cache, header)
            if not raced:
                raced = True
                assert keys == []
                assert rs.verify_token(token).sub == "user_1"  # the other request
            return keys

        monkeypatch.setattr(KeySetCache, "candidates", candidates)
        assert rs.verify_token(token).sub == "user_1"
        assert issuer.count("/oauth2/jwks.json") == 2

    def test_an_older_fetch_never_replaces_newer_keys(self, issuer: MockIssuer) -> None:
        old = {"keys": [issuer.key.as_dict(private=False)]}
        new_key = RSAKey.generate_key(2048, parameters={"kid": "k2"}, private=True)
        new = {"keys": [new_key.as_dict(private=False)]}
        cache = KeySetCache()
        before_rotation = cache.begin()
        after_rotation = cache.begin()
        cache.store(new, after_rotation)
        cache.store(old, before_rotation)  # a slow refresh that read the set first
        assert cache.candidates({"alg": "RS256", "kid": "k2"})
        assert not cache.candidates({"alg": "RS256", "kid": "k1"})

    def test_stale_keys_still_verify_while_the_issuer_is_down(self, issuer: MockIssuer, clock: Clock) -> None:
        rs = make_rs(issuer)
        rs.verify_token(issuer.access_token())
        clock.advance(700)
        issuer.fail_jwks = True
        claims = {"iss": ISSUER, "sub": "user_1", "aud": RESOURCE, "exp": int(clock.now()) + 60}
        assert rs.verify_token(issuer.sign(claims)).sub == "user_1"

    def test_no_keys_at_all_is_an_error_not_a_401(self, issuer: MockIssuer) -> None:
        issuer.fail_jwks = True
        with pytest.raises(Exception) as err:
            make_rs(issuer).verify_token(issuer.access_token())
        assert not isinstance(err.value, BearerError)

    async def test_concurrent_async_verifications(self, issuer: MockIssuer) -> None:
        rs = make_rs(issuer)
        results = await asyncio.gather(*(rs.averify_token(issuer.access_token()) for _ in range(10)))
        assert {p.sub for p in results} == {"user_1"}


class TestChallenges:
    def test_missing_token(self, issuer: MockIssuer) -> None:
        with pytest.raises(BearerError) as err:
            make_rs(issuer).verify({})
        e = err.value
        assert (e.status, e.code) == (401, None)
        assert e.www_authenticate == f'Bearer resource_metadata="{RESOURCE}/.well-known/oauth-protected-resource"'
        res = e.to_response()
        assert res.json() == {"error": "unauthorized", "error_description": "a bearer token is required"}
        assert res.header("cache-control") == "no-store"

    def test_names_the_routes_scopes_on_a_401(self, issuer: MockIssuer) -> None:
        with pytest.raises(BearerError) as err:
            make_rs(issuer).verify({}, scopes=["a", "b"])
        assert 'scope="a b"' in err.value.www_authenticate

    def test_invalid_token(self, issuer: MockIssuer) -> None:
        with pytest.raises(BearerError) as err:
            make_rs(issuer).verify(bearer("junk"))
        assert 'error="invalid_token"' in err.value.www_authenticate

    def test_non_bearer_header_is_no_token(self, issuer: MockIssuer) -> None:
        with pytest.raises(BearerError) as err:
            make_rs(issuer).verify({"authorization": "Basic abc"})
        assert err.value.code is None

    def test_insufficient_scope(self, issuer: MockIssuer) -> None:
        with pytest.raises(BearerError) as err:
            make_rs(issuer).verify(bearer(issuer.access_token()), scopes=["files:read", "files:write"])
        e = err.value
        assert (e.status, e.code) == (403, "insufficient_scope")
        assert e.www_authenticate.startswith('Bearer error="insufficient_scope", scope="files:read files:write"')

    def test_roles_and_permissions(self, issuer: MockIssuer) -> None:
        rs = make_rs(issuer)
        token = issuer.access_token(roles=["member"], permissions=["doc:read"])
        assert rs.verify(bearer(token), roles=["member"], permissions=["doc:read"]).sub == "user_1"
        with pytest.raises(BearerError) as err:
            rs.verify(bearer(token), roles=["admin"])
        assert (err.value.status, err.value.code) == (403, "insufficient_permission")
        assert "scope=" not in err.value.www_authenticate
        with pytest.raises(BearerError, match="doc:write"):
            rs.verify(bearer(token), permissions=["doc:write"])

    def test_authorization_header_value(self, issuer: MockIssuer) -> None:
        assert make_rs(issuer).verify(f"bearer {issuer.access_token()}").sub == "user_1"

    def test_no_resource_metadata_for_a_non_url_identifier(self, issuer: MockIssuer) -> None:
        rs = make_rs(issuer, resource="urn:acme:api")
        with pytest.raises(BearerError) as err:
            rs.verify({})
        assert err.value.www_authenticate == "Bearer"
        assert rs.metadata_url is None


class TestMetadata:
    def test_built_from_configuration(self, issuer: MockIssuer) -> None:
        rs = make_rs(issuer, scopes=["files:read"], resource_name="Files")
        assert rs.metadata() == {
            "resource": RESOURCE,
            "authorization_servers": [ISSUER],
            "scopes_supported": ["files:read"],
            "bearer_methods_supported": ["header"],
            "resource_name": "Files",
        }
        assert issuer.requests == []

    def test_served_at_both_paths_with_cors(self, issuer: MockIssuer) -> None:
        rs = make_rs(issuer, resource="https://mcp.acme.test/mcp")
        assert rs.metadata_paths == (
            "/.well-known/oauth-protected-resource/mcp",
            "/.well-known/oauth-protected-resource",
        )
        for path in rs.metadata_paths:
            res = rs.handle_well_known("GET", path)
            assert res is not None and res.status == 200
            assert res.json()["resource"] == "https://mcp.acme.test/mcp"
            assert res.header("access-control-allow-origin") == "*"
            assert res.header("cache-control") == "max-age=300"
        pre = rs.handle_well_known("OPTIONS", rs.metadata_paths[0], {"access-control-request-headers": "x-a"})
        assert pre is not None and pre.status == 204 and pre.header("access-control-allow-headers") == "x-a"
        assert rs.handle_well_known("GET", "/other") is None
        post = rs.handle_well_known("POST", rs.metadata_paths[1])
        assert post is not None and post.status == 405

    async def test_fetched_from_pontive_with_client_credentials(self, issuer: MockIssuer) -> None:
        calls: list[httpx.Request] = []

        def mgmt(request: httpx.Request) -> httpx.Response:
            calls.append(request)
            assert request.headers["authorization"] == "Bearer mgmt-token"
            assert request.url.path == "/v1/apis/api_1/resource-metadata"
            return httpx.Response(
                200, json={"resource": RESOURCE, "authorization_servers": ["https://x"], "scopes_supported": ["a"]}
            )

        issuer.extra["https://api.us.pontive.test"] = mgmt

        def token(form: dict[str, str], request: httpx.Request) -> httpx.Response:
            assert form["grant_type"] == "client_credentials"
            assert form["resource"] == "https://api.us.pontive.test"
            return httpx.Response(200, json={"access_token": "mgmt-token", "expires_in": 3600})

        issuer.token_handler = token
        rs = make_rs(
            issuer,
            metadata_fetch=MetadataFetch(
                api_id="api_1",
                credential=ClientCredentials("sa_1", "secret"),
                management_url="https://api.us.pontive.test/mgmt/v1",
            ),
        )
        doc = await rs.ametadata()
        assert doc["authorization_servers"] == ["https://x", ISSUER]
        assert rs.metadata() == doc
        assert len(calls) == 1
        assert issuer.count("/oauth2/token") == 1

    def test_refuses_fetched_metadata_for_another_resource(self, issuer: MockIssuer) -> None:
        issuer.extra["https://api.test"] = lambda r: httpx.Response(200, json={"resource": "https://other"})
        rs = make_rs(issuer, metadata_fetch=MetadataFetch("api_1", lambda: "t", "https://api.test"))
        res = rs.handle_well_known("GET", "/.well-known/oauth-protected-resource")
        assert res is not None and res.status == 503

    def test_as_metadata_proxy(self, issuer: MockIssuer) -> None:
        off = make_rs(issuer)
        assert off.handle_well_known("GET", "/.well-known/oauth-authorization-server") is None
        on = make_rs(issuer, authorization_server_metadata_proxy=True)
        res = on.handle_well_known("GET", "/.well-known/oauth-authorization-server")
        assert res is not None and res.status == 200 and res.json()["issuer"] == ISSUER
        on.handle_well_known("GET", "/.well-known/oauth-authorization-server")
        assert issuer.count("/.well-known/openid-configuration") == 1


class TestScopeDrift:
    def test_warns_once_per_unlisted_scope(self, issuer: MockIssuer, warnings_log: pytest.LogCaptureFixture) -> None:
        rs = make_rs(issuer, scopes=["files:read"])
        token = issuer.access_token(scope="openid files:read files:admin")
        rs.verify_token(token)
        rs.verify_token(token)
        drift = [r for r in warnings_log.records if "files:admin" in r.getMessage()]
        assert len(drift) == 1
        assert not any("openid" in r.getMessage() for r in warnings_log.records)

    def test_silent_without_declared_scopes(self, issuer: MockIssuer, warnings_log: pytest.LogCaptureFixture) -> None:
        make_rs(issuer).verify_token(issuer.access_token(scope="x"))
        assert warnings_log.records == []


class TestToolScopes:
    SCOPES = [
        {"key": "files:read", "tools": [{"name": "read_file"}, {"name": "list"}]},
        {"key": "files:write", "tools": [{"name": "write_file"}, {"name": "list"}]},
        "plain",
    ]

    def test_maps_tools_to_scopes(self, issuer: MockIssuer) -> None:
        rs = make_rs(issuer, scopes=self.SCOPES)
        assert rs.scopes_for_tool("list") == ["files:read", "files:write"]
        assert rs.scopes_for_tool("nope") == []
        assert rs.metadata()["scopes_supported"] == ["files:read", "files:write", "plain"]

    def test_authorize(self, issuer: MockIssuer, warnings_log: pytest.LogCaptureFixture) -> None:
        rs = make_rs(issuer, scopes=self.SCOPES)
        p = rs.verify_token(issuer.access_token(scope="files:read"))
        rs.authorize_tool(p, "read_file")
        with pytest.raises(BearerError) as err:
            rs.authorize_tool(p, "write_file")
        assert 'scope="files:write"' in err.value.www_authenticate
        with pytest.raises(BearerError) as unlisted:
            rs.authorize_tool(p, "secret")
        assert "scope=" not in unlisted.value.www_authenticate
        allow = make_rs(issuer, scopes=self.SCOPES, unlisted_tools="allow")
        allow.authorize_tool(allow.verify_token(p.token), "secret")
        assert sum("secret" in r.getMessage() for r in warnings_log.records) == 2

    async def test_authorize_tool_calls(self, issuer: MockIssuer) -> None:
        rs = make_rs(issuer, scopes=self.SCOPES)
        p = rs.verify_token(issuer.access_token(scope="files:read"))
        rs.authorize_tool_calls(p, {"method": "tools/list"})
        await rs.aauthorize_tool_calls(p, [{"method": "tools/call", "params": {"name": "read_file"}}, "junk"])
        with pytest.raises(BearerError):
            await rs.aauthorize_tool_calls(p, [{"method": "tools/call", "params": {"name": "write_file"}}])

    def test_fetched_tools_and_last_good(self, issuer: MockIssuer, clock: Clock) -> None:
        state = {"fail": False, "calls": 0}

        def api(request: httpx.Request) -> httpx.Response:
            state["calls"] += 1
            if state["fail"]:
                return httpx.Response(500)
            assert request.url.path == "/v1/apis/api_1"
            return httpx.Response(200, json={"identifier": RESOURCE, "scopes": self.SCOPES})

        issuer.extra["https://api.test"] = api
        rs = make_rs(issuer, metadata_fetch=MetadataFetch("api_1", "tok", "https://api.test/v1"))
        assert rs.scopes_for_tool("read_file") == ["files:read"]
        assert rs.scopes_for_tool("list") == ["files:read", "files:write"]
        assert state["calls"] == 1
        clock.advance(301)
        state["fail"] = True
        assert rs.scopes_for_tool("read_file") == ["files:read"]
