"""``client.authz.filter`` (pontive-spec 60, D13) and what the corpus does not cover: Python's paramstyles."""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

import httpx
import pytest

from pontive.management import (
    APIError,
    AsyncPontive,
    BadRequestError,
    FilterRequest,
    Pontive,
    ResourceFilter,
    ResourceFilterError,
    SqlFragments,
)

KEY = "pontive_sk_sandbox_us_abcdefghijklmnopqrstuvwxyz012345"

ALICE: dict[str, Any] = {
    "kind": "conditional",
    "conditions": {
        "subtrees": [{"type": "folder", "external_id": "fin", "include_self": False, "roles": ["editor"]}],
        "resources": [{"type": "doc", "external_id": "doc-4", "roles": ["viewer"]}],
    },
    "more_actions": {
        "doc:update": {
            "kind": "conditional",
            "conditions": {"subtrees": [{"type": "folder", "external_id": "fin", "include_self": False}]},
        }
    },
}

REQUEST: FilterRequest = {
    "subject": {"type": "user", "id": "user_alice"},
    "action": "doc:read",
    "resource": {"type": "doc"},
}

COLUMNS: Any = {"id": "d.id", "organization": "d.org_id", "ancestors": "d.ancestor_ids"}


def reply(status: int, body: Any = None, headers: dict[str, str] | None = None) -> httpx.Response:
    if status == 304 or body is None:
        return httpx.Response(status, headers=headers)
    return httpx.Response(status, json=body, headers=headers)


Answer = Callable[[int], httpx.Response]


class Seen:
    """The authz host: each request kept, answered by its number."""

    def __init__(self, answer: Answer) -> None:
        self.answer = answer
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        request.read()
        self.requests.append(request)
        return self.answer(len(self.requests))

    def body(self, n: int) -> Any:
        return json.loads(self.requests[n].content)


def sync_client(answer: Answer) -> tuple[Pontive, Seen]:
    seen = Seen(answer)
    return Pontive(secret_key=KEY, env={}, http_client=httpx.Client(transport=httpx.MockTransport(seen))), seen


def async_client(answer: Answer) -> tuple[AsyncPontive, Seen]:
    seen = Seen(answer)
    client = AsyncPontive(secret_key=KEY, env={}, http_client=httpx.AsyncClient(transport=httpx.MockTransport(seen)))
    return client, seen


def first_then(first: httpx.Response, then: httpx.Response) -> Answer:
    return lambda n: first if n == 1 else then


# client.authz.filter


def test_asks_the_authz_host_and_gives_a_filter_with_its_etag() -> None:
    client, seen = sync_client(lambda n: reply(200, ALICE, {"etag": '"rf-1"', "cache-control": "private, max-age=30"}))
    f = client.authz.filter(REQUEST)
    assert isinstance(f, ResourceFilter)
    assert f.etag == '"rf-1"'
    assert f.kind == "conditional"
    sent = seen.requests[0]
    assert str(sent.url) == "https://authz.us.pontive.com/v1/resource-filters"
    assert sent.method == "POST"
    assert seen.body(0)["action"] == {"name": "doc:read"}
    assert seen.body(0)["subject"] == {"type": "user", "id": "user_alice"}
    assert "if-none-match" not in sent.headers
    assert f.explain(
        {"id": "doc-1", "organization": "acct-7", "ancestors": ["org:acct-7", "folder:fin"]}, "doc:update"
    ) == {
        "matched": "subtree",
        "entry": {"type": "folder", "external_id": "fin", "include_self": False},
    }


def test_sends_the_previous_etag_and_keeps_the_previous_filter_on_304() -> None:
    client, seen = sync_client(first_then(reply(200, ALICE, {"etag": '"rf-1"'}), reply(304, None, {"etag": '"rf-1"'})))
    first = client.authz.filter(REQUEST)
    again = client.authz.filter({**REQUEST, "action": {"name": "doc:read"}}, previous=first)
    assert again is first
    assert seen.requests[1].headers["if-none-match"] == '"rf-1"'
    assert seen.body(1)["action"] == {"name": "doc:read"}


def test_raises_a_304_it_has_no_previous_filter_for() -> None:
    client, _ = sync_client(lambda n: reply(304))
    with pytest.raises(APIError) as info:
        client.authz.filter(REQUEST)
    assert info.value.status == 304


def test_gives_a_changed_answer_as_a_new_filter_with_the_new_etag() -> None:
    client, _ = sync_client(
        first_then(
            reply(200, ALICE, {"etag": '"rf-1"'}),
            reply(200, {"kind": "none", "reason": "principal_inactive"}, {"etag": '"rf-2"'}),
        )
    )
    first = client.authz.filter(REQUEST)
    after = client.authz.filter(REQUEST, previous=first)
    assert after is not first
    assert (after.kind, after.reason, after.etag) == ("none", "principal_inactive", '"rf-2"')


def test_refuses_an_answer_it_cannot_read() -> None:
    client, _ = sync_client(lambda n: reply(200, {"kind": "partial"}))
    with pytest.raises(ResourceFilterError) as info:
        client.authz.filter(REQUEST)
    assert (info.value.code, info.value.field) == ("unknown_kind", "kind")


def test_passes_api_refusals_through() -> None:
    client, _ = sync_client(
        lambda n: reply(400, {"error": {"code": "unknown_resource_type", "message": "no such type"}})
    )
    with pytest.raises(BadRequestError) as info:
        client.authz.filter(REQUEST)
    assert (info.value.status, info.value.code) == (400, "unknown_resource_type")


def test_keeps_the_generated_authz_calls_and_the_callers_on_response() -> None:
    client, _ = sync_client(lambda n: reply(200, {"kind": "all"}, {"etag": '"rf-3"'}))
    assert callable(client.authz.create_resource_filter)
    assert callable(client.authz.evaluate_access)
    assert client.authz.roles is not None
    statuses: list[int] = []
    f = client.authz.filter(REQUEST, request_options={"on_response": lambda r: statuses.append(r.status_code)})
    assert statuses == [200]
    assert f.etag == '"rf-3"'


async def test_the_async_client() -> None:
    answers = [
        reply(200, ALICE, {"etag": '"rf-1"'}),
        reply(304, None, {"etag": '"rf-1"'}),
        reply(200, {"kind": "none", "reason": "delegation_inactive"}, {"etag": '"rf-2"'}),
        reply(304),
        reply(200, {"kind": "all", "page_token": "x"}),
    ]
    client, seen = async_client(lambda n: answers[n - 1])
    first = await client.authz.filter(REQUEST)
    assert first.etag == '"rf-1"'
    assert seen.body(0)["action"] == {"name": "doc:read"}
    assert "if-none-match" not in seen.requests[0].headers

    assert await client.authz.filter(REQUEST, previous=first) is first
    assert seen.requests[1].headers["if-none-match"] == '"rf-1"'

    after = await client.authz.filter(REQUEST, previous=first)
    assert after is not first
    assert (after.kind, after.reason, after.etag) == ("none", "delegation_inactive", '"rf-2"')

    with pytest.raises(APIError) as refused:
        await client.authz.filter(REQUEST)
    assert refused.value.status == 304

    with pytest.raises(ResourceFilterError) as unread:
        await client.authz.filter(REQUEST)
    assert (unread.value.code, unread.value.field) == ("unknown_field", "page_token")


# ResourceFilter.from_answer


def test_from_answer_reads_an_answer_kept_elsewhere() -> None:
    f = ResourceFilter.from_answer(ALICE, etag='"rf-1"')
    assert f.etag == '"rf-1"'
    assert f.action("doc:update").kind == "conditional"
    assert list(f.more_actions) == ["doc:update"]
    assert f.conditions.resources == ({"type": "doc", "external_id": "doc-4", "roles": ["viewer"]},)
    assert f.missing_external_id == 0
    assert f.via_descendant == ()
    assert ResourceFilter.from_answer({"kind": "all"}).etag is None
    with pytest.raises(ResourceFilterError) as info:
        f.action("doc:share")
    assert (info.value.code, info.value.field) == ("unknown_action", "doc:share")
    assert str(info.value) == 'pontive: resource filter: "doc:share" is not among the answer\'s more_actions'


def test_a_filter_is_read_only() -> None:
    f = ResourceFilter.from_answer(ALICE)
    with pytest.raises(AttributeError):
        f.kind = "all"  # type: ignore[misc]
    with pytest.raises(TypeError):
        f.more_actions["doc:delete"] = f  # type: ignore[index]
    # An explanation is a copy: changing it changes nothing in the filter.
    explained = f.explain({"id": "doc-4", "organization": "acct-7", "ancestors": []})
    assert explained is not None
    explained["entry"]["roles"].append("owner")
    assert f.conditions.resources[0]["roles"] == ["viewer"]


def test_answer_shapes_are_refused_where_they_are() -> None:
    def code(answer: Any) -> tuple[str, str]:
        with pytest.raises(ResourceFilterError) as info:
            ResourceFilter.from_answer(answer)
        return info.value.code, info.value.field

    assert code(None) == ("invalid_answer", "answer")
    assert code({"kind": "all", "missing_external_id": -1}) == ("invalid_answer", "missing_external_id")
    assert code({"kind": "all", "missing_external_id": True}) == ("invalid_answer", "missing_external_id")
    assert code({"kind": "conditional", "conditions": {"any_organization": "yes"}}) == (
        "invalid_answer",
        "conditions.any_organization",
    )
    assert code({"kind": "conditional", "conditions": {"subtrees": [{"type": "f", "id": "x", "roles": [1]}]}}) == (
        "invalid_answer",
        "conditions.subtrees[0].roles",
    )
    assert code({"kind": "all", "more_actions": {"doc:update": {"kind": "most"}}}) == (
        "unknown_kind",
        "more_actions.doc:update.kind",
    )
    assert ResourceFilter.from_answer({"kind": "all", "missing_external_id": 3.0}).missing_external_id == 3


# explain


def test_explain_needs_the_values_its_conditions_read() -> None:
    f = ResourceFilter.from_answer(
        {"kind": "conditional", "conditions": {"organizations": [{"type": "org", "external_id": "acct-7"}]}}
    )
    with pytest.raises(ResourceFilterError) as info:
        f.explain({"id": "doc-1"})
    assert (info.value.code, info.value.field) == ("missing_column", "organization")
    # None is a row of the instance's own, which no organization admits.
    assert f.explain({"organization": None}) is None
    assert f.explain({"organization": "acct-7"}) == {
        "matched": "organization",
        "entry": {"type": "org", "external_id": "acct-7"},
    }


def test_explain_refuses_ancestors_given_as_text() -> None:
    f = ResourceFilter.from_answer({"kind": "conditional", "conditions": {"subtrees": [{"type": "folder", "id": "o"}]}})
    with pytest.raises(ResourceFilterError) as info:
        f.explain({"id": "doc-1", "ancestors": '["folder"]'})
    assert (info.value.code, info.value.field) == ("invalid_option", "ancestors")
    assert f.explain({"id": "doc-1", "ancestors": ["o"]}) == {
        "matched": "subtree",
        "entry": {"type": "folder", "id": "o"},
    }


# to_sql: paramstyle


ORGS = ResourceFilter.from_answer(
    {
        "kind": "conditional",
        "conditions": {
            "organizations": [{"type": "org", "external_id": "acct-3"}],
            "subtrees": [{"type": "folder", "external_id": "fin"}],
        },
    }
)


def refused(**options: Any) -> tuple[str, str]:
    with pytest.raises(ResourceFilterError) as info:
        ORGS.to_sql(**options)
    return info.value.code, info.value.field


def test_paramstyle_defaults_and_refusals() -> None:
    assert ORGS.to_sql(dialect="sqlite", columns=COLUMNS).where == (
        "(d.org_id IN (?) OR EXISTS (SELECT 1 FROM json_each(d.ancestor_ids) WHERE value IN (?)))"
    )
    assert ORGS.to_sql(dialect="mysql", columns=COLUMNS).where == (
        "(d.org_id IN (%s) OR JSON_OVERLAPS(d.ancestor_ids, CAST(%s AS JSON)))"
    )
    assert ORGS.to_sql(dialect="mysql", columns=COLUMNS, paramstyle="qmark").where == (
        "(d.org_id IN (?) OR JSON_OVERLAPS(d.ancestor_ids, CAST(? AS JSON)))"
    )
    assert ORGS.to_sql(dialect="postgres", columns=COLUMNS, paramstyle="format") == SqlFragments(
        "", "(d.org_id = ANY(%s) OR d.ancestor_ids && %s::text[])", [["acct-3"], ["folder:fin"]]
    )
    assert ORGS.to_sql(dialect="postgres", columns=COLUMNS, paramstyle="format", expand_lists=True).where == (
        "(d.org_id IN (%s) OR d.ancestor_ids && ARRAY[%s]::text[])"
    )
    assert ORGS.to_sql(dialect="postgres", columns=COLUMNS, paramstyle="numeric", param_start=4).where == (
        "(d.org_id = ANY($4) OR d.ancestor_ids && $5::text[])"
    )

    # Postgres has no default: asyncpg's $1 and psycopg's %s are both Postgres.
    assert refused(dialect="postgres", columns=COLUMNS) == ("invalid_option", "paramstyle")
    assert refused(dialect="postgres", columns=COLUMNS, paramstyle="qmark") == ("invalid_option", "paramstyle")
    assert refused(dialect="mysql", columns=COLUMNS, paramstyle="numeric") == ("invalid_option", "paramstyle")
    assert refused(dialect="sqlite", columns=COLUMNS, paramstyle="numeric") == ("invalid_option", "paramstyle")
    assert refused(dialect="sqlite", columns=COLUMNS, paramstyle="pyformat") == ("invalid_option", "paramstyle")
    assert refused(dialect="postgres", columns=COLUMNS, paramstyle="format", param_start=2) == (
        "invalid_option",
        "param_start",
    )
    assert refused(dialect="mysql", columns=COLUMNS, expand_lists=False) == ("invalid_option", "expand_lists")
    assert refused(dialect="postgres", columns=COLUMNS, paramstyle="numeric", param_start=0) == (
        "invalid_option",
        "param_start",
    )
    # The options the other SDKs share are refused first, in their order.
    assert refused(dialect="postgres", columns={"title": "d.title"}) == ("invalid_option", "columns.title")
    assert refused(dialect="postgres", columns={"id": "d.id"}, paramstyle="numeric") == (
        "missing_column",
        "columns.organization",
    )


def test_format_doubles_a_percent_in_the_callers_names() -> None:
    f = ResourceFilter.from_answer(
        {
            "kind": "conditional",
            "conditions": {"subtrees": [{"type": "folder", "id": "fin", "include_self": True}]},
            "more_actions": {"doc:update": {"kind": "all", "suspended_organizations": [{"type": "org", "id": "o9"}]}},
        }
    )
    columns: Any = {"id": 'd."id%"', "organization": "d.org%", "parent": "d.par%"}
    hierarchy: Any = {"table": "fold%", "id": "id%", "parent": "up%", "type": "folder"}
    actions = {"doc:update": "can%"}
    plain = f.to_sql(dialect="mysql", paramstyle="qmark", columns=columns, hierarchy=hierarchy, actions=actions)
    escaped = f.to_sql(dialect="mysql", paramstyle="format", columns=columns, hierarchy=hierarchy, actions=actions)
    assert plain.select == "(d.org% IS NULL OR d.org% NOT IN (?)) AS can%"
    assert escaped.select == "(d.org%% IS NULL OR d.org%% NOT IN (%s)) AS can%%"
    assert escaped.where == (
        "(d.par%% IN (WITH RECURSIVE pontive_tree(id) AS (SELECT t.id%% FROM fold%% t WHERE t.id%% IN (%s) "
        "UNION SELECT t.id%% FROM fold%% t JOIN pontive_tree p ON t.up%% = p.id) SELECT id FROM pontive_tree) "
        'OR d."id%%" IN (%s))'
    )
    assert escaped.params == plain.params == ["o9", "fin", "fin"]
    # What a format driver sends: its %s each a value, its %% a %, which is the qmark text.
    marks = tuple("?" for _ in escaped.params)
    assert f"{escaped.select}\n{escaped.where}" % marks == f"{plain.select}\n{plain.where}"
    # numeric leaves the names as they are.
    numeric = f.to_sql(dialect="postgres", paramstyle="numeric", columns=columns, hierarchy=hierarchy, actions=actions)
    assert numeric.select == "(d.org% IS NULL OR NOT (d.org% = ANY($1))) AS can%"
