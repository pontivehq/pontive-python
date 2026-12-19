from __future__ import annotations

import asyncio
import json
import time
from typing import Any

import httpx
import pytest
from joserfc.jwk import RSAKey

from pontive import (
    ApprovalRequiredError,
    ApprovalUnavailableError,
    BearerError,
    ClientCredentials,
    JSONRPCBodyError,
    MetadataFetch,
    ResourceServer,
    ThirdPartyClient,
)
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
        # The API the token was verified for, which a check by token and a decision name.
        assert p.audience == RESOURCE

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

    def test_third_party_client(self, issuer: MockIssuer) -> None:
        rs = make_rs(issuer)
        claim = {"id": "app_mcp", "origin": "cimd"}
        cimd = rs.verify_token(
            issuer.access_token(client_id="https://client.example/meta.json", third_party_client=claim)
        )
        assert cimd.third_party_client == ThirdPartyClient("app_mcp", "cimd")
        assert cimd.client_id == "https://client.example/meta.json"
        # A call a service account relayed keeps the subject token's, which the exchange copied.
        relayed = rs.verify_token(issuer.access_token(act={"sub": "sa_api"}, third_party_client=claim))
        assert relayed.third_party_client == ThirdPartyClient("app_mcp", "cimd")
        assert rs.verify_token(issuer.access_token()).third_party_client is None
        for broken in ({"origin": "dcr"}, {"id": ""}, {"id": 5}, "app_mcp", ["app_mcp"]):
            assert rs.verify_token(issuer.access_token(third_party_client=broken)).third_party_client is None
        no_origin = rs.verify_token(issuer.access_token(third_party_client={"id": "app_dcr"}))
        assert no_origin.third_party_client == ThirdPartyClient("app_dcr", "")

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
        with pytest.raises(BearerError, match="the token is not valid yet") as err:
            make_rs(issuer).verify_token(issuer.access_token(nbf=int(time.time()) + 120))
        # The cause's own words are for the log: the answer names no claim.
        assert err.value.description == "the token is not valid yet"
        assert "nbf" in str(err.value.__cause__)

    def test_never_accepts_an_id_token(self, issuer: MockIssuer) -> None:
        with pytest.raises(BearerError, match="typ"):
            make_rs(issuer).verify_token(issuer.access_token(_typ="JWT"))
        with pytest.raises(BearerError, match="typ"):
            make_rs(issuer).verify_token(issuer.access_token(_typ=None))
        assert make_rs(issuer).verify_token(issuer.access_token(_typ="application/at+jwt")).sub == "user_1"

    def test_requires_exp_and_sub(self, issuer: MockIssuer) -> None:
        for claims in ({"exp": None}, {"sub": None}):
            with pytest.raises(BearerError) as err:
                make_rs(issuer).verify_token(issuer.access_token(**claims))
            assert err.value.description == "the token lacks a required claim"
            assert next(iter(claims)) in str(err.value.__cause__)

    def test_a_failed_token_is_described_in_stable_words_never_its_error_s_text(self, issuer: MockIssuer) -> None:
        now = int(time.time())
        claims = {"iss": ISSUER, "sub": "user_1", "aud": RESOURCE, "exp": now + 60}
        other = RSAKey.generate_key(2048, parameters={"kid": "k1"}, private=True)
        cases = {
            "nope": "the token is not a JWT",
            "W10.e30.sig": "the token is not a JWT",
            issuer.hs256_token(): "the token's signing algorithm is not accepted",
            issuer.access_token(_typ="JWT"): "the token's type is not accepted",
            issuer.access_token(iss="https://evil.test"): "the token's issuer is not accepted",
            issuer.access_token(aud="https://other.test"): "the token is not for this audience",
            issuer.access_token(exp=now - 120): "the token has expired",
            issuer.access_token(nbf=now + 120): "the token is not valid yet",
            issuer.access_token(exp=None): "the token lacks a required claim",
            issuer.access_token(exp="soon"): "the token is not valid",
            issuer.sign(claims, key=other): "the token's signature does not verify",
            issuer.sign(claims, kid="k_unknown"): "no key of the issuer matches the token",
        }
        for token, description in cases.items():
            with pytest.raises(BearerError) as err:
                make_rs(issuer).verify_token(token)
            assert (err.value.status, err.value.code) == (401, "invalid_token")
            assert err.value.body() == {"error": "invalid_token", "error_description": description}, token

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
        rs.authorize_tool_calls(p, b'{"method": "tools/list"}')
        await rs.aauthorize_tool_calls(p, '[{"method": "tools/call", "params": {"name": "read_file"}}, "junk"]')
        # A call whose name is not a string is the MCP server's to refuse.
        rs.authorize_tool_calls(p, b'{"method": "tools/call", "params": {"name": 7}}')
        with pytest.raises(BearerError):
            await rs.aauthorize_tool_calls(p, b'[{"method": "tools/call", "params": {"name": "write_file"}}]')
        with pytest.raises(BearerError):
            rs.authorize_tool_calls(p, bytearray(b' {"method": "tools/call", "params": {"name": "write_file"}}\n'))

    @pytest.mark.parametrize(
        "body",
        [
            # A member the gate reads, named twice: the MCP SDK reads the last, another reader the first.
            b'{"method": "tools/call", "params": {"name": "read_file", "name": "write_file"}}',
            b'{"method": "tools/list", "method": "tools/call", "params": {"name": "write_file"}}',
            b'{"method": "tools/call", "params": {"name": "read_file"}, "params": {"name": "write_file"}}',
            b'{"id": 1, "id": 2, "method": "tools/call", "params": {"name": "read_file"}}',
            b'{"method": "tools/call", "params": {"name": "read_file", "arguments": {}, "arguments": {"a": 1}}}',
            b'{"method": "tools/call", "params": {"name": "read_file", "requestState": "a", "requestState": "b"}}',
            # In another case, which a reader matching names in any case takes for the member.
            b'{"Method": "tools/call", "params": {"name": "write_file"}}',
            b'{"method": "tools/call", "params": {"name": "read_file", "NAME": "write_file"}}',
            b'{"method": "tools/list", "param\\u017f": {"name": "write_file"}}',
            b'{"method": "tools/call", "PARAMS": {"name": "write_file"}, "params": {"name": "read_file"}}',
            # A member named twice in the arguments, whose digest an approval is bound to.
            b'{"method": "tools/call", "params": {"name": "read_file", "arguments": {"p": [{"a": 1, "a": 2}]}}}',
            # Data after the message, which a reader decoding the first value ignores.
            b'{"method": "tools/call", "params": {"name": "read_file"}} {"method": "tools/call", "params": {"name": "write_file"}}',
            b'{"method": "tools/call", "params": {"name": "read_file"}}]',
            # Bytes that are not UTF-8.
            b'{"method": "tools/call", "params": {"name": "read_file\xff"}}',
            b"\xff\xfe{\x00}\x00",
            # The same in a batch.
            b'[{"method": "tools/list"}, {"method": "tools/call", "params": {"name": "read_file", "name": "write_file"}}]',
        ],
    )
    async def test_a_body_json_readers_read_differently_is_refused(self, issuer: MockIssuer, body: bytes) -> None:
        rs = make_rs(issuer, scopes=self.SCOPES)
        p = rs.verify_token(issuer.access_token(scope="files:read"))
        with pytest.raises(JSONRPCBodyError) as err:
            rs.authorize_tool_calls(p, body)
        assert (err.value.code, err.value.ambiguous) == (-32600, True)
        with pytest.raises(JSONRPCBodyError):
            await rs.aauthorize_tool_calls(p, body)
        answer = err.value.to_response()
        assert answer.status == 400
        assert answer.json() == {
            "jsonrpc": "2.0",
            "id": None,
            "error": {"code": -32600, "message": "Invalid Request: the body can be read more than one way"},
        }

    @pytest.mark.parametrize("body", [b"", b"  ", b"{", b"null", b'"tools/call"', b"7", b"{'method': 1}"])
    def test_a_body_that_is_no_json_rpc_message_is_refused(self, issuer: MockIssuer, body: bytes) -> None:
        rs = make_rs(issuer, scopes=self.SCOPES)
        p = rs.verify_token(issuer.access_token(scope="files:read"))
        with pytest.raises(JSONRPCBodyError) as err:
            rs.authorize_tool_calls(p, body)
        assert (err.value.code, err.value.ambiguous) == (-32700, False)
        assert err.value.to_response().json()["error"] == {
            "code": -32700,
            "message": "Parse error: the body is not a JSON-RPC message or batch",
        }

    def test_a_parse_error_never_carries_the_decoder_s_words(self, issuer: MockIssuer) -> None:
        rs = make_rs(issuer, scopes=self.SCOPES)
        p = rs.verify_token(issuer.access_token(scope="files:read"))
        with pytest.raises(JSONRPCBodyError) as err:
            rs.authorize_tool_calls(p, b'{"secret": "hunter2"')
        assert str(err.value) == "pontive: the MCP request body is not a JSON-RPC message or batch: it is not JSON"
        assert isinstance(err.value.__cause__, ValueError)

    def test_a_message_parsed_already_is_refused(self, issuer: MockIssuer) -> None:
        rs = make_rs(issuer, scopes=self.SCOPES)
        p = rs.verify_token(issuer.access_token(scope="files:read"))
        parsed: Any
        for parsed in ({"method": "tools/call", "params": {"name": "write_file"}}, [], None):
            with pytest.raises(TypeError, match="as received"):
                rs.authorize_tool_calls(p, parsed)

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


SECRET_KEY = "pontive_sk_us_test"
AUTHZ_HOST = "https://authz.us.pontive.com"


class Pdp:
    """The authz host: answers each evaluation with ``answer`` and records the bodies."""

    def __init__(self, issuer: MockIssuer, answer: dict[str, Any] | None = None) -> None:
        self.answers: list[dict[str, Any]] = [answer or {"decision": True}]
        self.bodies: list[Any] = []
        self.auth: list[str] = []
        issuer.extra[AUTHZ_HOST] = self.handle

    def handle(self, request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/access/v1/evaluation"
        self.bodies.append(json.loads(request.content))
        self.auth.append(request.headers["authorization"])
        answer = self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]
        return httpx.Response(200, json=answer)


REQUIRED = {
    "decision": False,
    "context": {
        "reason": "approval_required",
        "approval_request": {
            "id": "apr_1",
            "status": "pending",
            "url": "https://a.test/approve?approval_request=apr_1",
        },
    },
}


class TestApprovalPermissions:
    def test_claims_and_has_permissions(self, issuer: MockIssuer) -> None:
        rs = make_rs(issuer)
        p = rs.verify_token(
            issuer.access_token(
                permissions=["doc:read"], approval_permissions=["invoice:pay", 3], approval_scopes=["files:write"]
            )
        )
        assert p.approval_permissions == ("invoice:pay",) and p.approval_scopes == ("files:write",)
        assert p.has_permissions("doc:read")
        assert not p.has_permissions("doc:read", "nope")
        assert not p.has_permissions("invoice:pay", "nope")  # refused anyway: nothing to approve
        assert p.needs_approval("doc:read", "invoice:pay") == ["invoice:pay"]
        with pytest.raises(ApprovalRequiredError) as err:
            p.has_permissions("doc:read", "invoice:pay")
        assert err.value.permission == "invoice:pay" and err.value.request is None

    def test_route_makes_the_action_check_on_the_organization(self, issuer: MockIssuer) -> None:
        pdp = Pdp(issuer)
        rs = make_rs(issuer, secret_key=SECRET_KEY)
        token = issuer.access_token(org_id="org_1", approval_permissions=["invoice:pay"])
        assert rs.verify_token(token, permissions=["invoice:pay"]).org_id == "org_1"
        assert pdp.auth == [f"Bearer {SECRET_KEY}"]
        assert pdp.bodies[0] == {
            "subject": {"type": "token", "id": token, "properties": {"audience": RESOURCE}},
            "action": {"name": "invoice:pay"},
            "resource": {"type": "org", "id": "org_1"},
            "context": {"approval": {}},
        }
        # A root token's permissions are the root's, whose id is the instance's.
        root = issuer.access_token(instance="inst_1", approval_permissions=["invoice:pay"])
        rs.verify_token(root, permissions=["invoice:pay"])
        assert pdp.bodies[1]["resource"] == {"type": "root", "id": "inst_1"}
        # Neither an organization nor an instance: nothing to check on, so refused.
        with pytest.raises(ApprovalUnavailableError):
            rs.verify_token(issuer.access_token(approval_permissions=["invoice:pay"]), permissions=["invoice:pay"])
        # Nothing gated, nothing asked.
        rs.verify_token(issuer.access_token(permissions=["invoice:pay"]), permissions=["invoice:pay"])
        assert len(pdp.bodies) == 2

    async def test_route_answers_approval_required(self, issuer: MockIssuer) -> None:
        Pdp(issuer, REQUIRED)
        rs = make_rs(issuer, secret_key=SECRET_KEY)
        token = issuer.access_token(instance="inst_1", approval_permissions=["invoice:pay"])
        with pytest.raises(ApprovalRequiredError) as err:
            await rs.averify_token(token, permissions=["invoice:pay"])
        assert err.value.request_id == "apr_1"
        # A permission neither held nor gated is refused before any check.
        with pytest.raises(BearerError) as refused:
            await rs.averify_token(token, permissions=["invoice:pay", "other"])
        assert refused.value.code == "insufficient_permission" and "other" in refused.value.description

    def test_route_denied(self, issuer: MockIssuer) -> None:
        Pdp(issuer, {"decision": False})
        rs = make_rs(issuer, secret_key=SECRET_KEY)
        with pytest.raises(BearerError) as err:
            rs.verify_token(issuer.access_token(instance="inst_1", approval_permissions=["p"]), permissions=["p"])
        assert err.value.code == "insufficient_permission"

    def test_without_a_key_fails_closed(self, issuer: MockIssuer, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv("PONTIVE_SECRET_KEY", raising=False)
        rs = make_rs(issuer)
        with pytest.raises(ApprovalUnavailableError) as err:
            rs.verify_token(issuer.access_token(instance="inst_1", approval_permissions=["p"]), permissions=["p"])
        assert err.value.reason == "approval_unavailable"

    def test_key_from_the_environment(self, issuer: MockIssuer, monkeypatch: pytest.MonkeyPatch) -> None:
        pdp = Pdp(issuer)
        monkeypatch.setenv("PONTIVE_SECRET_KEY", SECRET_KEY)
        make_rs(issuer).verify_token(
            issuer.access_token(instance="inst_1", approval_permissions=["p"]), permissions=["p"]
        )
        assert pdp.auth == [f"Bearer {SECRET_KEY}"]
        monkeypatch.setenv("PONTIVE_SECRET_KEY", "no-region")
        # Answered per request: closed, never a 500.
        with pytest.raises(ApprovalUnavailableError, match="names no region"):
            make_rs(issuer).verify_token(
                issuer.access_token(instance="inst_1", approval_permissions=["p"]), permissions=["p"]
            )


class TestToolGates:
    SCOPES = [
        {"key": "files:read", "tools": [{"name": "read_file"}]},
        {"key": "files:write", "tools": [{"name": "write_file", "title": "Write a file"}, {"name": "rm"}]},
        {"key": "files:admin", "tools": [{"name": "rm"}]},
    ]

    def make(self, issuer: MockIssuer, **kwargs: Any) -> ResourceServer:
        kwargs.setdefault("secret_key", SECRET_KEY)
        kwargs.setdefault("api_id", "api_1")
        return make_rs(issuer, scopes=self.SCOPES, **kwargs)

    def test_ungated_tools_make_no_call(self, issuer: MockIssuer) -> None:
        pdp = Pdp(issuer)
        rs = self.make(issuer)
        p = rs.verify_token(issuer.access_token(scope="files:read files:write"))
        rs.authorize_tool(p, "write_file", {"path": "a"})
        assert pdp.bodies == []

    def test_gated_tool_checks_with_digest_and_default_summary(self, issuer: MockIssuer) -> None:
        pdp = Pdp(issuer)
        rs = self.make(issuer)
        token = issuer.access_token(scope="files:write", approval_scopes=["files:write"])
        p = rs.verify_token(token)
        rs.authorize_tool(p, "write_file", {"path": "src/app.ts", "content": "hi"})
        assert pdp.bodies[0] == {
            "subject": {"type": "token", "id": token, "properties": {"audience": RESOURCE}},
            "action": {"name": "files:write"},
            "resource": {"type": "sys_api", "id": "api_1"},
            "context": {
                "tool": "write_file",
                "approval": {
                    "summary": "Call Write a file",
                    "details_digest": "sha256:9ce8541564051a5ff6ff293af87d70b179ba97462110a2d338ebf08aa6610ef1",
                },
            },
        }

    async def test_summary_option_retry_pin_and_sibling_scopes(self, issuer: MockIssuer) -> None:
        pdp = Pdp(issuer, REQUIRED)
        rs = self.make(issuer, tool_summaries={"rm": lambda args: f"Delete {args.get('path', 'a file')}"})
        # rm is listed by files:write and files:admin; only the gated one is named.
        p = rs.verify_token(issuer.access_token(scope="files:write files:admin", approval_scopes=["files:admin"]))
        with pytest.raises(ApprovalRequiredError) as err:
            await rs.aauthorize_tool(p, "rm", {"path": "x"})
        assert err.value.request_id == "apr_1" and err.value.permission == "files:admin"
        assert pdp.bodies[0]["action"] == {"name": "files:admin"}
        assert pdp.bodies[0]["context"]["approval"]["summary"] == "Delete x"
        pdp.answers = [{"decision": True}]
        await rs.aauthorize_tool(p, "rm", {"path": "x"}, approval_request_id="apr_1")
        assert pdp.bodies[1]["context"]["approval_request_id"] == "apr_1"
        # No arguments digest as {}.
        rs.authorize_tool(p, "rm")
        assert pdp.bodies[2]["context"]["approval"] == {
            "summary": "Delete a file",
            "details_digest": "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a",
        }
        # Without a title, the summary names the tool.
        plain = self.make(issuer)
        plain.authorize_tool(plain.verify_token(p.token), "rm")
        assert pdp.bodies[3]["context"]["approval"]["summary"] == "Call rm"

    def test_fails_closed_without_a_key_or_an_api(self, issuer: MockIssuer, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv("PONTIVE_SECRET_KEY", raising=False)
        token = issuer.access_token(scope="files:write", approval_scopes=["files:write"])
        for rs in (self.make(issuer, secret_key=None), self.make(issuer, api_id=None)):
            with pytest.raises(ApprovalUnavailableError):
                rs.authorize_tool(rs.verify_token(token), "write_file")

    def test_pontive_refusal_is_a_403(self, issuer: MockIssuer) -> None:
        Pdp(issuer, {"decision": False})
        rs = self.make(issuer)
        p = rs.verify_token(issuer.access_token(scope="files:write", approval_scopes=["files:write"]))
        with pytest.raises(BearerError) as err:
            rs.authorize_tool(p, "write_file")
        assert err.value.status == 403

    def test_arguments_that_cannot_be_digested_take_no_approval(self, issuer: MockIssuer) -> None:
        pdp = Pdp(issuer)
        rs = self.make(issuer)
        p = rs.verify_token(issuer.access_token(scope="files:write", approval_scopes=["files:write"]))
        for arguments in ({"size": float("nan")}, {"size": 10**400}):
            with pytest.raises(BearerError) as err:
                rs.authorize_tool(p, "write_file", arguments)
            assert (err.value.status, err.value.code) == (403, "insufficient_permission")
            # Why is the cause's, for the log.
            assert err.value.description == 'the arguments of the call to the tool "write_file" cannot be digested'
            assert isinstance(err.value.__cause__, ValueError)
        assert pdp.bodies == []

    async def test_tool_calls_carry_their_arguments(self, issuer: MockIssuer) -> None:
        pdp = Pdp(issuer)
        rs = self.make(issuer)
        p = rs.verify_token(issuer.access_token(scope="files:write", approval_scopes=["files:write"]))
        message = {
            "method": "tools/call",
            "params": {"name": "write_file", "arguments": {"path": "src/app.ts", "content": "hi"}},
        }
        await rs.aauthorize_tool_calls(p, json.dumps([message]))
        assert pdp.bodies[0]["context"]["approval"]["details_digest"].startswith("sha256:9ce85415")

    def test_fetched_api_id_and_titles(self, issuer: MockIssuer) -> None:
        def api(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json={"identifier": RESOURCE, "scopes": self.SCOPES})

        issuer.extra["https://api.test"] = api
        pdp = Pdp(issuer)
        rs = make_rs(issuer, metadata_fetch=MetadataFetch("api_9", "tok", "https://api.test/v1"), secret_key=SECRET_KEY)
        p = rs.verify_token(issuer.access_token(scope="files:write", approval_scopes=["files:write"]))
        rs.authorize_tool(p, "write_file", {})
        assert pdp.bodies[0]["resource"] == {"type": "sys_api", "id": "api_9"}
        assert pdp.bodies[0]["context"]["approval"]["summary"] == "Call Write a file"


def _refused(status: int, body: Any = None) -> Any:
    def handle(request: httpx.Request) -> httpx.Response:
        return httpx.Response(status, json=body) if body is not None else httpx.Response(status, text="down")

    return handle


def _unreachable(request: httpx.Request) -> httpx.Response:
    raise httpx.ConnectError("connection refused", request=request)


# Pontive cannot answer the action check: every one fails closed as approval_unavailable.
UNANSWERED = [
    pytest.param(_refused(401, {"error": {"code": "unauthorized", "message": "bad key"}}), id="401"),
    pytest.param(_refused(403, {"error": {"code": "forbidden", "message": "no sys:authz:check"}}), id="403"),
    pytest.param(_refused(500), id="500"),
    pytest.param(_refused(503, {"error": "temporarily_unavailable"}), id="503"),
    pytest.param(_refused(404, {"error": {"code": "not_found"}}), id="404"),
    pytest.param(_refused(429, {"error": {"code": "rate_limited"}}), id="429"),
    pytest.param(lambda r: httpx.Response(200, text="<html>"), id="not-json"),
    pytest.param(_unreachable, id="unreachable"),
]


class TestGatesFailClosed:
    SCOPES = [{"key": "files:write", "tools": [{"name": "write_file"}]}]

    def make(self, issuer: MockIssuer, handler: Any, **kwargs: Any) -> ResourceServer:
        issuer.extra[AUTHZ_HOST] = handler
        kwargs.setdefault("secret_key", SECRET_KEY)
        return make_rs(issuer, scopes=self.SCOPES, api_id="api_1", **kwargs)

    @pytest.mark.parametrize("handler", UNANSWERED)
    async def test_permission_gate(self, issuer: MockIssuer, handler: Any) -> None:
        rs = self.make(issuer, handler)
        token = issuer.access_token(org_id="org_1", approval_permissions=["invoice:pay"])
        with pytest.raises(ApprovalUnavailableError) as err:
            rs.verify_token(token, permissions=["invoice:pay"])
        assert err.value.to_response().status == 403
        assert json.loads(err.value.to_response().body) == {"error": {"code": "approval_unavailable"}}
        # What went wrong is the cause's, for the log: the message, which a tool error may show, never says it.
        assert err.value.__cause__ is not None
        for detail in ("bad key", "sys:authz:check", "connection refused", "<html>"):
            assert detail not in str(err.value)
        with pytest.raises(ApprovalUnavailableError):
            await rs.averify_token(token, permissions=["invoice:pay"])

    @pytest.mark.parametrize("handler", UNANSWERED)
    async def test_tool_gate(self, issuer: MockIssuer, handler: Any) -> None:
        rs = self.make(issuer, handler)
        p = rs.verify_token(issuer.access_token(scope="files:write", approval_scopes=["files:write"]))
        call = {"method": "tools/call", "params": {"name": "write_file", "arguments": {"path": "a"}}}
        with pytest.raises(ApprovalUnavailableError):
            rs.authorize_tool(p, "write_file", {"path": "a"})
        with pytest.raises(ApprovalUnavailableError):
            await rs.aauthorize_tool(p, "write_file", {"path": "a"})
        with pytest.raises(ApprovalUnavailableError):
            rs.authorize_tool_calls(p, json.dumps(call).encode())
        with pytest.raises(ApprovalUnavailableError):
            await rs.aauthorize_tool_calls(p, json.dumps([call]))

    def test_a_token_pontive_refuses_is_a_401(self, issuer: MockIssuer) -> None:
        rs = self.make(issuer, _refused(400, {"error": {"code": "invalid_token", "message": "revoked"}}))
        with pytest.raises(BearerError) as err:
            rs.verify_token(issuer.access_token(org_id="org_1", approval_permissions=["p"]), permissions=["p"])
        assert (err.value.status, err.value.code) == (401, "invalid_token")
        assert err.value.description == "Pontive did not accept the token"

    async def test_a_refused_credential_exchange(self, issuer: MockIssuer) -> None:
        from pontive import AuthorizationClient

        issuer.token_handler = lambda form, request: httpx.Response(401, json={"error": "invalid_client"})
        authz = AuthorizationClient(
            management_url="https://api.us.pontive.com",
            issuer=ISSUER,
            credential=ClientCredentials("sa_1", "wrong"),
            **issuer.clients(),
        )
        rs = self.make(issuer, _refused(500), secret_key=None, authorization=authz)
        p = rs.verify_token(issuer.access_token(scope="files:write", approval_scopes=["files:write"]))
        with pytest.raises(ApprovalUnavailableError, match="invalid_client"):
            await rs.aauthorize_tool(p, "write_file")
        with pytest.raises(ApprovalUnavailableError):
            rs.verify_token(issuer.access_token(org_id="org_1", approval_permissions=["p"]), permissions=["p"])
