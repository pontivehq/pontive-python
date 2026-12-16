"""
Agents priced and capped by how many are installed (pontive-spec 57 §6.1 to §6.7), and the catalog
templates (57 §7.2): the installed-agent limit's refusal, the filter both count by, and the
generated routes, sync and async.
"""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest

from pontive.management import (
    AsyncPontive,
    ConflictError,
    InstalledAgentLimitReachedError,
    Pontive,
    UnprocessableEntityError,
    agent_filter_counts,
    agent_limits_reached,
)
from pontive.management import types as t

KEY = "pontive_sk_sandbox_eu_abcdefghijklmnopqrstuvwxyz012345"
API = "https://api.test.example"

#: identity-svc's refusal as management-api renders it: one detail per key of its Struct, in key
#: order, the filter as JSON and the limit as its digits.
REFUSED = {
    "error": {
        "type": "conflict_error",
        "code": "installed_agent_limit_reached",
        "message": "the organization's installed-agent limit is reached: at most 3 instance agents",
        "details": [
            {"field": "agents", "message": '{"definer":"instance","keys":["research"]}'},
            {"field": "limit", "message": "3"},
        ],
    }
}


def sync(handle: Any) -> tuple[Pontive, list[httpx.Request]]:
    calls: list[httpx.Request] = []

    def record(request: httpx.Request) -> httpx.Response:
        request.read()
        calls.append(request)
        return handle(request)  # type: ignore[no-any-return]

    client = Pontive(
        secret_key=KEY, management_url=API, env={}, http_client=httpx.Client(transport=httpx.MockTransport(record))
    )
    client._core.config.sleep = lambda _: None
    return client, calls


def test_an_install_past_a_limit_names_the_limit() -> None:
    client, _ = sync(lambda r: httpx.Response(409, json=REFUSED))
    with pytest.raises(InstalledAgentLimitReachedError) as caught:
        client.organizations.create_agent_installation("org_acme", {"agent_id": "agt_research"})
    err = caught.value
    assert isinstance(err, ConflictError)
    assert (err.status, err.code) == (409, "installed_agent_limit_reached")
    assert err.agents == {"definer": "instance", "keys": ["research"]}
    assert err.limit == 3


def test_a_refusal_without_its_details_names_nothing() -> None:
    bare = {"error": {"code": "installed_agent_limit_reached", "details": [{"field": "limit", "message": "x"}]}}
    client, _ = sync(lambda r: httpx.Response(409, json=bare))
    with pytest.raises(InstalledAgentLimitReachedError) as caught:
        client.organizations.resume_agent_installation("org_acme", "inst_1")
    assert (caught.value.agents, caught.value.limit) == (None, None)
    # The code takes its class only at its documented status.
    other, _ = sync(lambda r: httpx.Response(422, json=REFUSED))
    with pytest.raises(UnprocessableEntityError) as refused:
        other.organizations.create_agent_installation("org_acme", {"agent_id": "agt_research"})
    assert not isinstance(refused.value, InstalledAgentLimitReachedError)


@pytest.mark.parametrize(
    ("agents", "definer", "key", "counts"),
    [
        ({"definer": "any"}, "instance", "research", True),
        ({"definer": "any"}, "organization", None, True),
        ({"definer": "instance"}, "organization", None, False),
        ({"definer": "organization"}, "organization", None, True),
        ({"definer": "instance", "keys": ["research"]}, "instance", "research", True),
        ({"definer": "instance", "keys": ["research"]}, "instance", "support", False),
        ({"definer": "instance", "keys": ["research"]}, "instance", None, False),
        ({"definer": "instance", "except_keys": ["research"]}, "instance", "research", False),
        ({"definer": "instance", "except_keys": ["research"]}, "instance", "support", True),
        ({"definer": "any", "except_keys": ["research"]}, "organization", None, True),
    ],
)
def test_a_filter_counts_an_agent_as_identity_matches_it(
    agents: dict[str, Any], definer: str, key: str | None, counts: bool
) -> None:
    assert agent_filter_counts(agents, definer=definer, key=key) is counts


def test_the_limits_an_install_would_pass() -> None:
    at_limit: t.EffectiveAgentLimit = {"agents": {"definer": "instance", "keys": ["research"]}, "limit": 3, "count": 3}
    below: t.EffectiveAgentLimit = {"agents": {"definer": "any"}, "limit": 10, "count": 4}
    organization: t.Organization = {"id": "org_acme", "agent_limit_effective": [at_limit, below]}
    assert agent_limits_reached(organization, definer="instance", key="research") == [at_limit]
    assert agent_limits_reached(organization, definer="instance", key="support") == []
    assert agent_limits_reached([at_limit, below], definer="organization") == []
    full: t.EffectiveAgentLimit = {**below, "count": 10}
    assert agent_limits_reached([at_limit, full], definer="organization") == [full]
    assert agent_limits_reached({"id": "org_acme"}, definer="instance") == []


def test_agent_limits_by_source() -> None:
    limits = {
        "object": "organization_agent_limits",
        "organization_id": "org_acme",
        "agent_limits": {"manual": [{"agents": {"definer": "any"}, "limit": 10}]},
        "agent_limit_effective": [{"agents": {"definer": "any"}, "limit": 10, "count": 10}],
    }
    client, calls = sync(lambda r: httpx.Response(200, json=limits if r.method == "GET" else {"id": "org_acme"}))
    read = client.organizations.get_agent_limits("org_acme")
    assert agent_limits_reached(read, definer="organization") == read["agent_limit_effective"]
    client.organizations.replace_agent_limits(
        "org_acme", "manual", {"limits": [{"agents": {"definer": "instance", "keys": ["research"]}, "limit": 0}]}
    )
    client.organizations.delete_agent_limits("org_acme", "manual")
    assert [(r.method, r.url.path) for r in calls] == [
        ("GET", "/v1/organizations/org_acme/agent-limits"),
        ("PUT", "/v1/organizations/org_acme/agent-limits/manual"),
        ("DELETE", "/v1/organizations/org_acme/agent-limits/manual"),
    ]
    # A limit of 0 is sent: it blocks every further install the filter counts.
    assert json.loads(calls[1].content) == {
        "limits": [{"agents": {"definer": "instance", "keys": ["research"]}, "limit": 0}]
    }


TEMPLATE = {
    "object": "catalog_template",
    "key": "ai_credits_starter",
    "version": "2026-12",
    "name": "AI credits starter",
    "description": "Credits for LLM tokens, an agent seat and its add-on.",
    "parameters": [
        {"key": "key_prefix", "type": "key_prefix", "description": "", "required": False, "default_value": ""},
        {"key": "agent_price", "type": "decimal", "description": "", "required": False, "default_value": "20"},
    ],
    "versions": ["2026-12"],
}


def templates(request: httpx.Request) -> httpx.Response:
    if request.method == "POST":
        return httpx.Response(
            200,
            json={
                "document": {
                    "pontive_document": "billing-catalog/v1",
                    "template": {"key": "ai_credits_starter", "version": "2026-12"},
                }
            },
        )
    if request.url.params.get("page") == "2":
        return httpx.Response(
            200,
            json={
                "object": "list",
                "data": [{**TEMPLATE, "key": "seats"}],
                "pagination": {"page": 2, "total_pages": 2},
            },
        )
    return httpx.Response(200, json={"object": "list", "data": [TEMPLATE], "pagination": {"page": 1, "total_pages": 2}})


def test_catalog_templates_are_listed_and_rendered() -> None:
    client, calls = sync(templates)
    assert [template["key"] for template in client.billing.catalog.templates.list(limit=1)] == [
        "ai_credits_starter",
        "seats",
    ]
    rendered = client.billing.catalog.templates.render(
        "ai_credits_starter", {"version": "2026-12", "parameters": {"key_prefix": "acme", "agent_price": "25"}}
    )
    assert rendered["document"]["template"] == {"key": "ai_credits_starter", "version": "2026-12"}
    client.billing.catalog.templates.render("ai_credits_starter")  # the latest version at its defaults
    assert [(r.method, r.url.path, dict(r.url.params)) for r in calls] == [
        ("GET", "/v1/billing/catalog/templates", {"limit": "1"}),
        ("GET", "/v1/billing/catalog/templates", {"limit": "1", "page": "2"}),
        ("POST", "/v1/billing/catalog/templates/ai_credits_starter/render", {}),
        ("POST", "/v1/billing/catalog/templates/ai_credits_starter/render", {}),
    ]
    assert json.loads(calls[2].content) == {
        "version": "2026-12",
        "parameters": {"key_prefix": "acme", "agent_price": "25"},
    }
    assert calls[3].content == b""


async def test_async_templates_and_agent_limits() -> None:
    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/agent-installations"):
            return httpx.Response(409, json=REFUSED)
        return templates(request)

    client = AsyncPontive(
        secret_key=KEY, management_url=API, env={}, http_client=httpx.AsyncClient(transport=httpx.MockTransport(handle))
    )
    keys = [template["key"] async for template in client.billing.catalog.templates.list()]
    assert keys == ["ai_credits_starter", "seats"]
    rendered = await client.billing.catalog.templates.render(
        "ai_credits_starter", {"parameters": {"key_prefix": "acme"}}
    )
    assert rendered["document"]["pontive_document"] == "billing-catalog/v1"
    with pytest.raises(InstalledAgentLimitReachedError) as caught:
        await client.organizations.create_agent_installation("org_acme", {"agent_id": "agt_research"})
    assert caught.value.limit == 3
    await client.close()
