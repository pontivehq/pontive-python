"""
Agents priced and capped by how many are installed (pontive-spec 57 §6.1 to §6.7), and the catalog
templates (57 §7.2, pontive-spec 34 Catalog templates): the installed-agent limit's refusal, the
filter both count by, the generated routes, sync and async, and an import by template reference
with its version read, its imports and effective_at_before_rates.
"""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest

from pontive.management import (
    AsyncPontive,
    ConflictError,
    EffectiveAtBeforeRatesError,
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


def test_catalog_templates_are_listed_and_previewed() -> None:
    client, calls = sync(templates)
    assert [template["key"] for template in client.billing.catalog.templates.list(limit=1)] == [
        "ai_credits_starter",
        "seats",
    ]
    rendered = client.billing.catalog.templates.preview(
        "ai_credits_starter", {"version": "2026-12", "parameters": {"key_prefix": "acme", "agent_price": "25"}}
    )
    assert rendered["document"]["template"] == {"key": "ai_credits_starter", "version": "2026-12"}
    client.billing.catalog.templates.preview("ai_credits_starter")  # the latest version at its defaults
    assert [(r.method, r.url.path, dict(r.url.params)) for r in calls] == [
        ("GET", "/v1/billing/catalog/templates", {"limit": "1"}),
        ("GET", "/v1/billing/catalog/templates", {"limit": "1", "page": "2"}),
        ("POST", "/v1/billing/catalog/templates/ai_credits_starter/preview", {}),
        ("POST", "/v1/billing/catalog/templates/ai_credits_starter/preview", {}),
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
    rendered = await client.billing.catalog.templates.preview(
        "ai_credits_starter", {"parameters": {"key_prefix": "acme"}}
    )
    assert rendered["document"]["pontive_document"] == "billing-catalog/v1"
    with pytest.raises(InstalledAgentLimitReachedError) as caught:
        await client.organizations.create_agent_installation("org_acme", {"agent_id": "agt_research"})
    assert caught.value.limit == 3
    await client.close()


PARAMETERS = {"key_prefix": "acme", "currency": "EUR", "markup": "0.3", "credit_price": "0.01"}


def plan(dry_run: bool) -> dict[str, Any]:
    """A catalog_import_plan by reference: the template echoed with its version and every parameter."""
    return {
        "object": "catalog_import_plan",
        "dry_run": dry_run,
        "effective_at": "2026-12-17T00:00:00Z",
        "created": [{"kind": "product", "key": "acme_llm_tokens", "fields": []}],
        "changed": [],
        "unchanged": [],
        "absent": [],
        "conflicts": [],
        "template": {"key": "ai_credits_starter", "version": "2026-12", "parameters": PARAMETERS},
    }


def record(version: str, key_prefix: str | None, markup: str) -> dict[str, Any]:
    """One of billing's records of an applied template import."""
    return {
        "object": "catalog_template_import",
        "key": "ai_credits_starter",
        "version": version,
        "parameters": {**PARAMETERS, "key_prefix": key_prefix or "", "markup": markup},
        "key_prefix": key_prefix,
        "mode": "apply",
        "source": "template",
        "effective_at": f"{version}-01T00:00:00Z",
        "created_at": f"{version}-01T00:00:00Z",
        "actor": {"type": "user", "id": "user_1"},
    }


#: Two pages of records, newest first.
RECORDS = [
    [record("2026-11", "beta", "0.5"), record("2026-11", "acme", "0.45")],
    [record("2026-10", "acme", "0.2")],
]


def by_reference(request: httpx.Request) -> httpx.Response:
    if "/versions/" in request.url.path:
        return httpx.Response(
            200,
            json={
                "object": "catalog_template_version",
                "key": "ai_credits_starter",
                "version": "2026-11",
                "name": "AI credits starter",
                "description": "",
                "parameters": TEMPLATE["parameters"],
            },
        )
    if request.url.path.endswith("/imports"):
        page = int(request.url.params.get("page", "1"))
        return httpx.Response(
            200,
            json={"object": "list", "data": RECORDS[page - 1], "pagination": {"page": page, "total_pages": 2}},
        )
    body = json.loads(request.content)
    return httpx.Response(200, json=plan(body.get("dry_run") is not False))


def test_an_import_by_reference_dry_runs_then_applies_the_echoed_version() -> None:
    client, calls = sync(by_reference)
    template: t.CatalogTemplateReferenceInput = {
        "key": "ai_credits_starter",
        "parameters": {"key_prefix": "acme", "currency": "EUR"},
    }
    dry = client.billing.catalog.import_({"template": template, "mode": "create_only"})  # the latest version
    assert dry["template"] == {"key": "ai_credits_starter", "version": "2026-12", "parameters": PARAMETERS}
    assert dry["template"] is not None
    applied = client.billing.catalog.import_(
        {"template": {**template, "version": dry["template"]["version"]}, "mode": "create_only", "dry_run": False}
    )
    assert applied["dry_run"] is False
    assert [(r.method, r.url.path) for r in calls] == [("POST", "/v1/billing/catalog/import")] * 2
    assert json.loads(calls[0].content) == {
        "template": {"key": "ai_credits_starter", "parameters": {"key_prefix": "acme", "currency": "EUR"}},
        "mode": "create_only",
    }
    assert json.loads(calls[1].content) == {
        "template": {
            "key": "ai_credits_starter",
            "parameters": {"key_prefix": "acme", "currency": "EUR"},
            "version": "2026-12",
        },
        "mode": "create_only",
        "dry_run": False,
    }


def test_an_update_reuses_the_newest_import_for_its_key_prefix() -> None:
    client, calls = sync(by_reference)
    version = client.billing.catalog.templates.get_version("ai_credits_starter", "2026-11")
    assert version["object"] == "catalog_template_version"
    assert [p["key"] for p in version["parameters"]] == ["key_prefix", "agent_price"]

    # Newest first: the first record under the key prefix holds the vendor's own parameters.
    previous = next(
        r
        for r in client.billing.catalog.templates.list_imports("ai_credits_starter", limit=2)
        if r["key_prefix"] == "acme"
    )
    assert (previous["version"], previous["parameters"]["markup"]) == ("2026-11", "0.45")

    update: t.CatalogTemplateReferenceInput = {"key": "ai_credits_starter", "parameters": previous["parameters"]}
    dry = client.billing.catalog.import_({"template": update})  # mode apply, a dry run of the latest version
    assert dry["template"] is not None
    client.billing.catalog.import_({"template": {**update, "version": dry["template"]["version"]}, "dry_run": False})

    assert [(r.method, r.url.path, dict(r.url.params)) for r in calls] == [
        ("GET", "/v1/billing/catalog/templates/ai_credits_starter/versions/2026-11", {}),
        ("GET", "/v1/billing/catalog/templates/ai_credits_starter/imports", {"limit": "2"}),
        ("POST", "/v1/billing/catalog/import", {}),
        ("POST", "/v1/billing/catalog/import", {}),
    ]
    assert json.loads(calls[3].content) == {
        "template": {"key": "ai_credits_starter", "parameters": previous["parameters"], "version": "2026-12"},
        "dry_run": False,
    }


GAP = (
    "2026-11-20T00:00:00Z is earlier than the document's rates the import would append: rate card acme_ai_usd, "
    "product acme_llm_tokens, from 2026-12-01T00:00:00Z. The rates in force would end at effective_at and nothing "
    "would price those series until the document's start; use an effective_at at or after 2026-12-01T00:00:00Z"
)

#: billing-svc's refusal as management-api renders it.
TOO_EARLY = {
    "error": {
        "type": "validation_error",
        "code": "effective_at_before_rates",
        "param": "effective_at",
        "message": f"effective_at: {GAP}",
        "details": [{"field": "effective_at", "message": GAP}],
    }
}


def test_an_effective_at_that_leaves_rates_unpriced_is_its_own_error() -> None:
    client, _ = sync(lambda r: httpx.Response(422, json=TOO_EARLY))
    with pytest.raises(EffectiveAtBeforeRatesError) as caught:
        client.billing.catalog.import_(
            {
                "template": {"key": "ai_credits_starter", "version": "2026-12", "parameters": {}},
                "effective_at": "2026-11-20T00:00:00Z",
            }
        )
    err = caught.value
    assert isinstance(err, UnprocessableEntityError)
    assert (err.status, err.code, err.param) == (422, "effective_at_before_rates", "effective_at")
    assert "at or after 2026-12-01T00:00:00Z" in str(err)

    # The code takes its class only at the status it is documented at.
    client, _ = sync(lambda r: httpx.Response(409, json=TOO_EARLY))
    with pytest.raises(ConflictError) as other:
        client.billing.catalog.import_({"document": {}})
    assert not isinstance(other.value, EffectiveAtBeforeRatesError)


async def test_async_import_by_reference_and_its_imports() -> None:
    client = AsyncPontive(
        secret_key=KEY,
        management_url=API,
        env={},
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(by_reference)),
    )
    version = await client.billing.catalog.templates.get_version("ai_credits_starter", "2026-11")
    assert version["version"] == "2026-11"
    prefixes = [r["key_prefix"] async for r in client.billing.catalog.templates.list_imports("ai_credits_starter")]
    assert prefixes == ["beta", "acme", "acme"]
    dry = await client.billing.catalog.import_({"template": {"key": "ai_credits_starter", "parameters": PARAMETERS}})
    assert dry["template"] is not None and dry["template"]["version"] == "2026-12"
    await client.close()
