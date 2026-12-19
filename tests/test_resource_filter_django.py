"""
``pontive.django.to_django`` (pontive-spec 60 D13): the corpus's cases on
SQLite (``JSONField``) and with ``RESOURCE_FILTERS=1`` on Postgres 16
(psycopg; ``JSONField`` as jsonb and ``ArrayField(TextField())``) and MySQL
8.4 (PyMySQL; ``JSONField``, ids in ``utf8mb4_bin``); the refusals it shares
with ``to_sql``; and the gotchas: JSON lists, which Django's own lookups do
not overlap, NULL-keeping exclusions, empty lists, flags that are never NULL,
values only as parameters.
"""

from __future__ import annotations

import os
from collections.abc import Iterator, Mapping
from types import SimpleNamespace
from typing import Any

import django
import pytest

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "tests.django_settings")
django.setup()

from django.db import NotSupportedError, connections  # noqa: E402
from django.db.models import F, Model, Q  # noqa: E402

from pontive._django_filter import _InTree, _JsonOverlap, _Tree  # noqa: E402
from pontive.django import DjangoFilter, to_django  # noqa: E402
from pontive.management import ResourceFilter, ResourceFilterError  # noqa: E402
from tests.resource_filter_corpus import (  # noqa: E402
    ADAPTER_REFUSALS,
    CASES,
    MYSQL_URL,
    POSTGRES_URL,
    actions,
    assert_outcome,
    case_id,
    field,
)
from tests.rf_django.models import Account, ArrayDoc, Doc, Folder, Note  # noqa: E402

#: (database alias, model) pairs the corpus runs on.
COPIES: list[tuple[str, type[Model]]] = [("default", Doc)]
if POSTGRES_URL:
    COPIES += [("postgres", Doc), ("postgres", ArrayDoc)]
if MYSQL_URL:
    COPIES += [("mysql", Doc)]


def tables(*models: type[Model]) -> list[str]:
    """The models' tables, their many-to-many tables first."""
    out: list[str] = []
    for model in models:
        for m2m in model._meta.local_many_to_many:
            through = m2m.remote_field.through
            assert isinstance(through, type)
            out.append(through._meta.db_table)
        out.append(model._meta.db_table)
    return out


def drop(alias: str, *models: type[Model]) -> None:
    connection = connections[alias]
    with connection.cursor() as cursor:
        for table in tables(*models):
            cursor.execute(f"DROP TABLE IF EXISTS {connection.ops.quote_name(table)}")


def create(alias: str, *models: type[Model]) -> None:
    connection = connections[alias]
    drop(alias, *models)
    with connection.schema_editor() as editor:
        for model in models:
            editor.create_model(model)
    if connection.vendor == "mysql":
        # Ids are compared as stored: MySQL's default collation ignores case and accents (pontive-spec 60 §5.4).
        with connection.cursor() as cursor:
            for model in models:
                table = connection.ops.quote_name(model._meta.db_table)
                cursor.execute(f"ALTER TABLE {table} CONVERT TO CHARACTER SET utf8mb4 COLLATE utf8mb4_bin")


@pytest.fixture(scope="module", params=COPIES, ids=[f"{a} {m.__name__}" for a, m in COPIES])
def copy(request: pytest.FixtureRequest) -> Iterator[tuple[str, type[Model]]]:
    alias, model = request.param
    create(alias, model, Folder)
    try:
        yield alias, model
    finally:
        drop(alias, model, Folder)


def options(options: Mapping[str, Any], model: type[Model] = Doc) -> dict[str, Any]:
    """The corpus's options in Django's terms: field names, and the hierarchy's model."""
    out: dict[str, Any] = {"model": model, "columns": {k: field(v) for k, v in options["columns"].items()}}
    if "hierarchy" in options:
        h = options["hierarchy"]
        assert (h["table"], h["id"], h["parent"]) == ("folders", "id", "parent_id")
        out["hierarchy"] = {"model": Folder, "id": "id", "parent": "parent", "type": h["type"]}
    if "actions" in options:
        out["actions"] = actions(options)
    return out


def load(alias: str, model: Any, case: Mapping[str, Any]) -> None:
    model.objects.using(alias).all().delete()
    Folder.objects.using(alias).all().delete()
    model.objects.using(alias).bulk_create(
        [
            model(id=r["id"], org_id=r["organization"], ancestor_ids=r["ancestors"], parent_id=r["parent"])
            for r in case["rows"]
        ]
    )
    Folder.objects.using(alias).bulk_create(
        [Folder(id=x["id"], parent_id=x["parent"]) for x in case.get("folders", [])]
    )
    # A NULL ancestors column is SQL NULL, not JSON null.
    nulls = sum(r["ancestors"] is None for r in case["rows"])
    assert model.objects.using(alias).filter(ancestor_ids__isnull=True).count() == nulls


@pytest.mark.parametrize("case", CASES, ids=case_id)
def test_corpus(copy: tuple[str, Any], case: dict[str, Any]) -> None:
    alias, model = copy
    load(alias, model, case)
    access = to_django(ResourceFilter.from_answer(case["answer"]), **options(case["options"], model))
    aliases = list(actions(case["options"]).values())
    rows = list(model.objects.using(alias).filter(access.where).annotate(**access.select).values("id", *aliases))
    assert_outcome(case, aliases, rows)
    # Beside the app's own criteria, and as the whole models.
    docs = model.objects.using(alias).filter(Q(id__isnull=False), access.where)
    assert sorted(d.id for d in docs) == sorted(case["expect"]["admitted"])


@pytest.mark.parametrize("refusal", ADAPTER_REFUSALS, ids=[f"{r['name']} ({r['error']})" for r in ADAPTER_REFUSALS])
def test_corpus_refusal(refusal: dict[str, Any]) -> None:
    f = ResourceFilter.from_answer(refusal["answer"])
    o = refusal["options"]
    # The SQL helper's refusal, which the adapter gives as well, with the same field.
    with pytest.raises(ResourceFilterError) as helper:
        f.to_sql(
            dialect=refusal["dialect"],
            paramstyle="numeric" if refusal["dialect"] == "postgres" else None,
            columns=o["columns"],
            hierarchy=o.get("hierarchy"),
            actions=actions(o) if "actions" in o else None,
        )
    with pytest.raises(ResourceFilterError) as info:
        to_django(f, **options(o))
    assert info.value.code == refusal["error"]
    assert (info.value.code, info.value.field) == (helper.value.code, helper.value.field)
    assert str(info.value).startswith("pontive: resource filter: ")


def answer(conditions: dict[str, Any] | None = None, **rest: Any) -> ResourceFilter:
    body: dict[str, Any] = {"kind": "conditional", "conditions": conditions or {}, **rest}
    if body["kind"] != "conditional":
        del body["conditions"]
    return ResourceFilter.from_answer(body)


def folder(name: str, **rest: Any) -> dict[str, Any]:
    return {"type": "folder", "external_id": name, **rest}


def org(name: str) -> dict[str, Any]:
    return {"type": "org", "external_id": name}


COLUMNS = {"id": "id", "organization": "org_id", "ancestors": "ancestor_ids"}


@pytest.fixture
def docs() -> Iterator[None]:
    create("default", Doc, Folder)
    Doc.objects.bulk_create(
        [
            Doc(id="d-own", org_id=None, ancestor_ids=None),
            Doc(id="d-fin", org_id="o1", ancestor_ids=["folder:fin"], parent_id="fin"),
            Doc(id="d-mkt", org_id="o2", ancestor_ids=["folder:mkt"], parent_id="mkt"),
            Doc(id="d-ops", org_id="o3", ancestor_ids=["folder:ops"], parent_id="ops"),
        ]
    )
    Folder.objects.bulk_create([Folder(id="fin"), Folder(id="mkt"), Folder(id="ops")])
    try:
        yield
    finally:
        drop("default", Doc, Folder)


def ids(where: Q) -> list[str]:
    return sorted(Doc.objects.filter(where).values_list("id", flat=True))


@pytest.mark.usefixtures("docs")
def test_a_json_list_is_overlapped_where_djangos_own_lookups_match_nothing() -> None:
    # has_any_keys matches an object's keys: on SQLite and MySQL a list has none, and it returns nothing.
    assert ids(Q(ancestor_ids__has_any_keys=["folder:fin"])) == []
    access = to_django(answer({"subtrees": [folder("fin"), folder("ops")]}), model=Doc, columns=COLUMNS)
    assert ids(access.where) == ["d-fin", "d-ops"]


@pytest.mark.usefixtures("docs")
def test_suspended_organizations_keep_the_instances_own_rows() -> None:
    # NOT IN alone is NULL for a NULL organization, which would drop the instance's own rows.
    suspended = [org("o2")]
    every = to_django(answer(kind="all", suspended_organizations=suspended), model=Doc, columns=COLUMNS)
    any_org = to_django(
        answer({"any_organization": True}, suspended_organizations=suspended), model=Doc, columns=COLUMNS
    )
    assert ids(every.where) == ["d-fin", "d-ops", "d-own"]
    assert ids(any_org.where) == ["d-fin", "d-ops"]


@pytest.mark.usefixtures("docs")
def test_flags_are_true_or_false_never_null() -> None:
    update = {"organizations": [org("o1")], "subtrees": [folder("fin")]}
    f = answer(
        kind="all",
        more_actions={
            "doc:update": {"kind": "conditional", "conditions": update},
            "doc:delete": {"kind": "none"},
            "doc:read": {"kind": "all"},
            "doc:share": {"kind": "all", "suspended_organizations": [org("o2")]},
            "doc:move": {"kind": "conditional"},
        },
    )
    names = {
        "doc:update": "can_update",
        "doc:delete": "can_delete",
        "doc:read": "can_read",
        "doc:share": "can_share",
        "doc:move": "can_move",
    }
    access = to_django(f, model=Doc, columns=COLUMNS, actions=names)
    rows = {r["id"]: r for r in Doc.objects.filter(access.where).annotate(**access.select).values("id", *access.select)}
    assert rows["d-own"] == {
        "id": "d-own",
        "can_update": False,
        "can_delete": False,
        "can_read": True,
        "can_share": True,
        "can_move": False,
    }
    assert rows["d-fin"]["can_update"] is True
    assert rows["d-mkt"]["can_share"] is False
    assert all(type(v) is bool for r in rows.values() for k, v in r.items() if k != "id")


def test_empty_lists_and_constants() -> None:
    empty = answer({"organizations": [], "subtrees": [], "resources": []})
    assert to_django(empty, model=Doc, columns=COLUMNS).where == Q(pk__in=[])
    assert to_django(answer(kind="none"), model=Doc, columns={}).where == Q(pk__in=[])
    assert to_django(answer(kind="all"), model=Doc, columns={}).where == Q()
    assert to_django(answer(kind="all", suspended_organizations=[]), model=Doc, columns={}).where == Q()


@pytest.mark.usefixtures("docs")
def test_empty_lists_admit_nothing() -> None:
    assert ids(to_django(answer({"subtrees": []}), model=Doc, columns=COLUMNS).where) == []
    assert ids(to_django(answer(kind="none"), model=Doc, columns={}).where & Q(id__isnull=False)) == []


@pytest.mark.usefixtures("docs")
def test_values_are_bound_parameters_never_sql_text() -> None:
    case = next(c for c in CASES if c["name"] == "values are parameters")
    access = to_django(ResourceFilter.from_answer(case["answer"]), **options(case["options"]))
    sql, params = Doc.objects.filter(access.where).query.sql_with_params()
    values = [e["external_id"] for e in case["answer"]["conditions"]["subtrees"]]
    values += [e["external_id"] for e in case["answer"]["conditions"]["resources"]]
    assert not [v for v in values if v in sql], sql
    assert params


@pytest.mark.usefixtures("docs")
def test_the_hierarchy_walks_the_models_table_and_columns() -> None:
    Folder.objects.create(id="q1", parent_id="fin")
    Doc.objects.create(id="d-q1", org_id="o1", parent_id="q1")
    access = to_django(
        answer({"subtrees": [folder("fin")]}),
        model=Doc,
        columns={"organization": "org_id", "parent": "parent_id"},
        hierarchy={"model": Folder, "id": "id", "parent": "parent", "type": "folder"},
    )
    sql, _ = Doc.objects.filter(access.where).query.sql_with_params()
    assert '"dj_folders" t' in sql
    assert 't."parent_id" = p.id' in sql
    assert ids(access.where) == ["d-fin", "d-q1"]


def test_relation_paths() -> None:
    create("default", Account, Note)
    try:
        Account.objects.bulk_create(
            [Account(id="a1", org="o1", ancestors=["folder:x"]), Account(id="a2", org="o2", ancestors=["folder:fin"])]
        )
        Note.objects.bulk_create([Note(id="n1", account_id="a1"), Note(id="n2", account_id="a2"), Note(id="n3")])
        f = answer({"organizations": [org("o1")], "subtrees": [folder("fin")]})
        columns = {"id": "pk", "organization": "account__org", "ancestors": "account__ancestors"}
        access = to_django(f, model=Note, columns=columns)
        assert sorted(Note.objects.filter(access.where).values_list("id", flat=True)) == ["n1", "n2"]
        every = to_django(answer(kind="all", suspended_organizations=[org("o1")]), model=Note, columns=columns)
        assert sorted(Note.objects.filter(every.where).values_list("id", flat=True)) == ["n2", "n3"]
    finally:
        drop("default", Note, Account)


def test_an_unsupported_database_is_refused() -> None:
    oracle: Any = SimpleNamespace(vendor="oracle")
    compiler: Any = None
    with pytest.raises(NotSupportedError, match="no rendering for the oracle database"):
        _JsonOverlap(F("ancestor_ids"), ["folder:fin"]).as_sql(compiler, oracle)
    tree = _Tree(Folder, Folder._meta.get_field("id"), Folder._meta.get_field("parent"), "folder")  # type: ignore[arg-type]
    with pytest.raises(NotSupportedError, match="no rendering for the oracle database"):
        _InTree(F("parent_id"), ["fin"], tree).as_sql(compiler, oracle)


def refused(f: ResourceFilter, **options: Any) -> tuple[str, str]:
    with pytest.raises(ResourceFilterError) as info:
        to_django(f, **options)
    return info.value.code, info.value.field


def test_refusals() -> None:
    f = answer(
        {"organizations": [org("o1")], "subtrees": [folder("fin", include_self=True)]},
        more_actions={"doc:update": {"kind": "all"}},
    )
    tree_cols = {"id": "id", "organization": "org_id", "parent": "parent_id"}
    tree = {"model": Folder, "id": "id", "parent": "parent", "type": "folder"}

    assert refused(f, model="Doc", columns=COLUMNS) == ("invalid_option", "model")
    assert refused(f, model=Doc, columns=[("id", "id")]) == ("invalid_option", "columns")
    assert refused(f, model=Doc, columns={**COLUMNS, "title": "title"}) == ("invalid_option", "columns.title")
    assert refused(f, model=Doc, columns={**COLUMNS, "id": ""}) == ("invalid_option", "columns.id")
    assert refused(f, model=Doc, columns={**COLUMNS, "id": Doc._meta.pk}) == ("invalid_option", "columns.id")
    assert refused(f, model=Doc, columns={**COLUMNS, "organization": "org"}) == (
        "invalid_option",
        "columns.organization",
    )
    assert refused(f, model=Doc, columns={**COLUMNS, "organization": "org_id__x"}) == (
        "invalid_option",
        "columns.organization",
    )
    # A many-valued relation would match a row by any one of its related rows.
    note_columns = {"id": "id", "organization": "tags__org", "ancestors": "account__ancestors"}
    assert refused(f, model=Note, columns=note_columns) == ("invalid_option", "columns.organization")
    account_columns = {"id": "id", "organization": "note__id", "ancestors": "ancestors"}
    assert refused(f, model=Account, columns=account_columns) == ("invalid_option", "columns.organization")
    # The ancestors field is a JSONField or an ArrayField of text.
    assert refused(f, model=Doc, columns={**COLUMNS, "ancestors": "title"}) == ("invalid_option", "columns.ancestors")
    # A column given as None is not given, and a condition needing it is refused, never dropped.
    assert refused(f, model=Doc, columns={**COLUMNS, "ancestors": None}) == ("missing_column", "columns.ancestors")
    assert refused(f, model=Doc, columns={"organization": "org_id", "ancestors": "ancestor_ids"}) == (
        "missing_column",
        "columns.id",
    )
    # The hierarchy.
    assert refused(f, model=Doc, columns=tree_cols, hierarchy=[tree]) == ("invalid_option", "hierarchy")
    assert refused(f, model=Doc, columns=tree_cols, hierarchy={**tree, "table": "folders"}) == (
        "invalid_option",
        "hierarchy.table",
    )
    no_model = {k: v for k, v in tree.items() if k != "model"}
    assert refused(f, model=Doc, columns=tree_cols, hierarchy=no_model) == ("invalid_option", "hierarchy.model")
    assert refused(f, model=Doc, columns=tree_cols, hierarchy={**tree, "model": "Folder"}) == (
        "invalid_option",
        "hierarchy.model",
    )
    assert refused(f, model=Doc, columns=tree_cols, hierarchy={**tree, "type": ""}) == (
        "invalid_option",
        "hierarchy.type",
    )
    assert refused(f, model=Doc, columns=tree_cols, hierarchy={**tree, "parent": "parent__parent"}) == (
        "invalid_option",
        "hierarchy.parent",
    )
    assert refused(f, model=Doc, columns=tree_cols, hierarchy={**tree, "id": "uid"}) == (
        "invalid_option",
        "hierarchy.id",
    )
    assert refused(f, model=Doc, columns={"id": "id", "organization": "org_id"}, hierarchy=tree) == (
        "missing_column",
        "columns.parent",
    )
    assert refused(f, model=Doc, columns={**tree_cols, "ancestors": "ancestor_ids"}, hierarchy=tree) == (
        "invalid_option",
        "hierarchy",
    )
    assert refused(f, model=Doc, columns=tree_cols) == ("invalid_option", "hierarchy")
    assert refused(f, model=Doc, columns=tree_cols, hierarchy={**tree, "type": "project"}) == (
        "unmapped_type",
        "conditions.subtrees[0]",
    )
    # Actions.
    assert refused(f, model=Doc, columns=COLUMNS, actions=[("doc:update", "can_update")]) == (
        "invalid_option",
        "actions",
    )
    assert refused(f, model=Doc, columns=COLUMNS, actions={"doc:update": ""}) == (
        "invalid_option",
        "actions.doc:update",
    )
    assert refused(f, model=Doc, columns=COLUMNS, actions={"doc:share": "can_share"}) == (
        "unknown_action",
        "doc:share",
    )


def test_it_is_typed_as_where_and_select() -> None:
    access = to_django(answer(kind="all"), model=Doc, columns={})
    assert isinstance(access, DjangoFilter)
    where, select = access
    assert where == Q()
    assert select == {}


@pytest.mark.skipif(not (POSTGRES_URL and MYSQL_URL), reason="RESOURCE_FILTERS=1 runs it on Postgres and MySQL")
def test_one_filter_is_written_for_each_querysets_database() -> None:
    access = to_django(answer({"subtrees": [folder("fin")]}), model=Doc, columns=COLUMNS)
    expected = {"default": "json_each(", "postgres": "?| %s::text[]", "mysql": "JSON_OVERLAPS("}
    for alias, sql in expected.items():
        query = Doc.objects.using(alias).filter(access.where).query
        assert sql in query.get_compiler(using=alias).as_sql()[0], alias
