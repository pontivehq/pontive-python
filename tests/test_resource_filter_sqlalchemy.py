"""
``pontive.sqlalchemy`` (pontive-spec 60 D13): the corpus's cases through
``to_sqlalchemy`` on SQLite, sync (ORM and Core) and async (aiosqlite), and
with ``RESOURCE_FILTERS=1`` on Postgres 16 (psycopg and asyncpg; ancestors as
``text[]``, ``varchar[]``, ``jsonb`` and ``json``) and MySQL 8.4 (PyMySQL and
aiomysql; ids in ``utf8mb4_bin``); the refusals it shares with ``to_sql``;
and the gotchas: the statement cache, NULL-keeping exclusions, empty lists,
flags that are never NULL, values only as parameters.
"""

from __future__ import annotations

import subprocess
import sys
from collections.abc import Iterator, Mapping
from typing import Any

import pytest
import sqlalchemy as sa
from sqlalchemy.dialects import mssql, mysql, oracle, postgresql, sqlite
from sqlalchemy.engine import Engine, make_url
from sqlalchemy.ext.asyncio import create_async_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, aliased, mapped_column
from sqlalchemy.pool import StaticPool

from pontive.management import ResourceFilter, ResourceFilterError
from pontive.sqlalchemy import SqlAlchemyFilter, to_sqlalchemy
from tests.resource_filter_corpus import (
    ADAPTER_REFUSALS,
    CASES,
    MYSQL_URL,
    POSTGRES_URL,
    actions,
    assert_outcome,
    case_id,
    field,
)

#: Ids are compared as stored: MySQL's default collation ignores case and accents (pontive-spec 60 §5.4).
ID = sa.String(64).with_variant(mysql.VARCHAR(64, collation="utf8mb4_bin"), "mysql")
#: A Python None is SQL NULL, not JSON null.
JSON = sa.JSON(none_as_null=True)

#: Postgres's ancestors column, by its type; MySQL and SQLite keep a JSON column.
SHAPES: dict[str, sa.types.TypeEngine[Any]] = {
    "text[]": postgresql.ARRAY(sa.Text),
    "varchar[]": postgresql.ARRAY(sa.String(64)),
    "jsonb": postgresql.JSONB(none_as_null=True),
    "json": postgresql.JSON(none_as_null=True),
}


class Models:
    """The corpus's copy (its docs and folders) as ORM models, with the ancestors column of one shape."""

    def __init__(self, ancestors: sa.types.TypeEngine[Any]) -> None:
        class Base(DeclarativeBase):
            pass

        class Doc(Base):
            __tablename__ = "sa_docs"
            id: Mapped[str] = mapped_column(ID, primary_key=True)
            org_id: Mapped[str | None] = mapped_column(ID)
            ancestor_ids: Mapped[Any] = mapped_column(ancestors.with_variant(JSON, "mysql", "sqlite"), nullable=True)
            parent_id: Mapped[str | None] = mapped_column(ID)
            title: Mapped[str | None] = mapped_column(sa.String(64))

        class Folder(Base):
            __tablename__ = "sa_folders"
            id: Mapped[str] = mapped_column(ID, primary_key=True)
            # Attribute "parent", column "parent_id": the adapter maps through SQLAlchemy, not names.
            parent: Mapped[str | None] = mapped_column("parent_id", ID)

        self.Base, self.Doc, self.Folder = Base, Doc, Folder
        self.docs: sa.Table = Doc.__table__  # type: ignore[assignment]
        self.folders: sa.Table = Folder.__table__  # type: ignore[assignment]

    def options(self, options: Mapping[str, Any], *, core: bool = False) -> dict[str, Any]:
        """The corpus's options in SQLAlchemy's terms: ORM attributes, or with ``core`` the tables' columns."""

        def column(expression: str) -> Any:
            name = field(expression)
            return self.docs.c[name] if core else getattr(self.Doc, name)

        out: dict[str, Any] = {"columns": {k: column(v) for k, v in options["columns"].items()}}
        if "hierarchy" in options:
            h = options["hierarchy"]
            assert (h["table"], h["id"], h["parent"]) == ("folders", "id", "parent_id")
            out["hierarchy"] = {
                "id": self.folders.c.id if core else self.Folder.id,
                "parent": self.folders.c.parent_id if core else self.Folder.parent,
                "type": h["type"],
            }
        if "actions" in options:
            out["actions"] = actions(options)
        return out

    def load(self, conn: sa.Connection, case: Mapping[str, Any]) -> None:
        conn.execute(sa.delete(self.docs))
        conn.execute(sa.delete(self.folders))
        conn.execute(
            sa.insert(self.docs),
            [
                {"id": r["id"], "org_id": r["organization"], "ancestor_ids": r["ancestors"], "parent_id": r["parent"]}
                for r in case["rows"]
            ],
        )
        if case.get("folders"):
            conn.execute(sa.insert(self.folders), [{"id": x["id"], "parent_id": x["parent"]} for x in case["folders"]])
        # A NULL ancestors column is SQL NULL, not JSON null.
        nulls = conn.scalar(sa.select(sa.func.count()).where(self.docs.c.ancestor_ids.is_(None)))
        assert nulls == sum(r["ancestors"] is None for r in case["rows"])


DEFAULT = Models(SHAPES["text[]"])

#: (database, ancestors shape) pairs the corpus runs on.
COPIES = [("sqlite", "text[]")]
if POSTGRES_URL:
    COPIES += [("postgres", shape) for shape in SHAPES]
if MYSQL_URL:
    COPIES += [("mysql", "text[]")]


def sync_url(database: str) -> sa.URL:
    if database == "postgres":
        return make_url(POSTGRES_URL).set(drivername="postgresql+psycopg")
    if database == "mysql":
        return make_url(MYSQL_URL).set(drivername="mysql+pymysql", query={"charset": "utf8mb4"})
    return make_url("sqlite://")


def async_url(database: str) -> sa.URL:
    if database == "postgres":
        return make_url(POSTGRES_URL).set(drivername="postgresql+asyncpg")
    if database == "mysql":
        return make_url(MYSQL_URL).set(drivername="mysql+aiomysql", query={"charset": "utf8mb4"})
    return make_url("sqlite+aiosqlite://")


def engine_for(database: str) -> Engine:
    if database == "sqlite":
        return sa.create_engine("sqlite://", poolclass=StaticPool)
    return sa.create_engine(sync_url(database))


@pytest.fixture(scope="module", params=COPIES, ids=[f"{d} {s}" for d, s in COPIES])
def copy(request: pytest.FixtureRequest) -> Iterator[tuple[Engine, Models]]:
    database, shape = request.param
    models = DEFAULT if database != "postgres" else Models(SHAPES[shape])
    engine = engine_for(database)
    models.Base.metadata.drop_all(engine)
    models.Base.metadata.create_all(engine)
    try:
        yield engine, models
    finally:
        models.Base.metadata.drop_all(engine)
        engine.dispose()


@pytest.fixture
def db() -> Iterator[Engine]:
    """SQLite in memory with the default copy's tables."""
    engine = engine_for("sqlite")
    DEFAULT.Base.metadata.create_all(engine)
    try:
        yield engine
    finally:
        engine.dispose()


def rows_of(session: Session | sa.Connection, statement: Any) -> list[dict[str, Any]]:
    return [dict(r) for r in session.execute(statement).mappings()]


@pytest.mark.parametrize("case", CASES, ids=case_id)
def test_corpus(copy: tuple[Engine, Models], case: dict[str, Any]) -> None:
    engine, m = copy
    with engine.begin() as conn:
        m.load(conn, case)
    f = ResourceFilter.from_answer(case["answer"])
    aliases = list(actions(case["options"]).values())

    # The ORM, with its attributes.
    access = to_sqlalchemy(f, **m.options(case["options"]))
    with Session(engine) as session:
        assert_outcome(case, aliases, rows_of(session, sa.select(m.Doc.id, *access.select).where(access.where)))
        # As a criterion beside the app's own, and as the whole entities.
        docs = session.scalars(sa.select(m.Doc).where(m.Doc.id.is_not(None), access.where)).all()
        assert sorted(d.id for d in docs) == sorted(case["expect"]["admitted"])

    # Core, with the table's columns.
    access = to_sqlalchemy(f, **m.options(case["options"], core=True))
    with engine.connect() as conn:
        assert_outcome(case, aliases, rows_of(conn, sa.select(m.docs.c.id, *access.select).where(access.where)))


ASYNC_DATABASES = ["sqlite"] + (["postgres"] if POSTGRES_URL else []) + (["mysql"] if MYSQL_URL else [])


@pytest.mark.parametrize("database", ASYNC_DATABASES)
async def test_corpus_async(database: str) -> None:
    from sqlalchemy.ext.asyncio import AsyncSession

    m = DEFAULT
    kwargs: dict[str, Any] = {"poolclass": StaticPool} if database == "sqlite" else {}
    engine = create_async_engine(async_url(database), **kwargs)
    try:
        async with engine.begin() as conn:
            await conn.run_sync(m.Base.metadata.drop_all)
            await conn.run_sync(m.Base.metadata.create_all)
        for case in CASES:
            async with engine.begin() as conn:
                await conn.run_sync(m.load, case)
            access = to_sqlalchemy(ResourceFilter.from_answer(case["answer"]), **m.options(case["options"]))
            async with AsyncSession(engine) as session:
                result = await session.execute(sa.select(m.Doc.id, *access.select).where(access.where))
                rows = [dict(r) for r in result.mappings()]
            assert_outcome(case, list(actions(case["options"]).values()), rows)
        async with engine.begin() as conn:
            await conn.run_sync(m.Base.metadata.drop_all)
    finally:
        await engine.dispose()


@pytest.mark.parametrize("refusal", ADAPTER_REFUSALS, ids=[f"{r['name']} ({r['error']})" for r in ADAPTER_REFUSALS])
def test_corpus_refusal(refusal: dict[str, Any]) -> None:
    f = ResourceFilter.from_answer(refusal["answer"])
    options = refusal["options"]
    # The SQL helper's refusal, which the adapter gives as well, with the same field.
    with pytest.raises(ResourceFilterError) as helper:
        f.to_sql(
            dialect=refusal["dialect"],
            paramstyle="numeric" if refusal["dialect"] == "postgres" else None,
            columns=options["columns"],
            hierarchy=options.get("hierarchy"),
            actions=actions(options) if "actions" in options else None,
        )
    with pytest.raises(ResourceFilterError) as info:
        to_sqlalchemy(f, **DEFAULT.options(options))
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


ROWS: list[dict[str, Any]] = [
    {"id": "d-own", "org_id": None, "ancestor_ids": None, "parent_id": None},
    {"id": "d-fin", "org_id": "o1", "ancestor_ids": ["folder:fin"], "parent_id": "fin"},
    {"id": "d-mkt", "org_id": "o2", "ancestor_ids": ["folder:mkt"], "parent_id": "mkt"},
    {"id": "d-ops", "org_id": "o3", "ancestor_ids": ["folder:ops"], "parent_id": "ops"},
]
FOLDERS: list[dict[str, Any]] = [
    {"id": "fin", "parent_id": None},
    {"id": "mkt", "parent_id": None},
    {"id": "ops", "parent_id": None},
]


def seed(engine: Engine, m: Models = DEFAULT) -> None:
    with engine.begin() as conn:
        conn.execute(sa.delete(m.docs))
        conn.execute(sa.delete(m.folders))
        conn.execute(sa.insert(m.docs), ROWS)
        conn.execute(sa.insert(m.folders), FOLDERS)


SYNC_DATABASES = ["sqlite"] + (["postgres"] if POSTGRES_URL else []) + (["mysql"] if MYSQL_URL else [])


@pytest.mark.parametrize("database", SYNC_DATABASES)
def test_the_statement_cache_reuses_the_sql_never_the_values(database: str) -> None:
    # Filters of one shape compile to one cached statement; each binds its own values, the
    # overlap's included, whose bound parameter is made by the construct, not by its compiler.
    engine = engine_for(database)
    m = DEFAULT
    m.Base.metadata.drop_all(engine)
    m.Base.metadata.create_all(engine)
    hierarchy = {"id": m.Folder.id, "parent": m.Folder.parent, "type": "folder"}
    shapes: dict[str, tuple[dict[str, Any], dict[str, Any] | None]] = {
        "subtrees": ({"organization": m.Doc.org_id, "ancestors": m.Doc.ancestor_ids}, None),
        "organizations": ({"organization": m.Doc.org_id}, None),
        "hierarchy": ({"organization": m.Doc.org_id, "parent": m.Doc.parent_id}, hierarchy),
        "resources": ({"id": m.Doc.id}, None),
    }
    try:
        seed(engine)
        for shape, (columns, tree) in shapes.items():
            hits: list[str] = []
            for name, organization in (("fin", "o1"), ("mkt", "o2"), ("ops", "o3")):
                conditions = {
                    "subtrees": {"subtrees": [folder(name)]},
                    "hierarchy": {"subtrees": [folder(name)]},
                    "organizations": {"organizations": [org(organization)]},
                    "resources": {"resources": [{"type": "doc", "external_id": f"d-{name}"}]},
                }[shape]
                where = to_sqlalchemy(answer(conditions), columns=columns, hierarchy=tree)
                flags = to_sqlalchemy(
                    answer(kind="all", more_actions={"doc:update": {"kind": "conditional", "conditions": conditions}}),
                    columns=columns,
                    hierarchy=tree,
                    actions={"doc:update": "can_update"},
                )
                with engine.connect() as conn:
                    result = conn.execute(sa.select(m.Doc.id).where(where.where))
                    assert [r[0] for r in result] == [f"d-{name}"], (shape, name)
                    hits.append(result.context.cache_hit.name)
                    flagged = conn.execute(sa.select(m.Doc.id, *flags.select).where(flags.where).order_by(m.Doc.id))
                    assert [r.id for r in flagged if r.can_update] == [f"d-{name}"], (shape, name)
                    hits.append(flagged.context.cache_hit.name)
            assert hits[2:] == ["CACHE_HIT"] * 4, (shape, hits)
    finally:
        m.Base.metadata.drop_all(engine)
        engine.dispose()


def test_suspended_organizations_keep_the_instances_own_rows(db: Engine) -> None:
    # NOT IN alone is NULL for a NULL organization, which would drop the instance's own rows.
    seed(db)
    m = DEFAULT
    every = to_sqlalchemy(
        answer(kind="all", suspended_organizations=[org("o2")]), columns={"organization": m.Doc.org_id}
    )
    any_org = to_sqlalchemy(
        answer({"any_organization": True}, suspended_organizations=[org("o2")]), columns={"organization": m.Doc.org_id}
    )
    with Session(db) as session:
        assert sorted(session.scalars(sa.select(m.Doc.id).where(every.where))) == ["d-fin", "d-ops", "d-own"]
        assert sorted(session.scalars(sa.select(m.Doc.id).where(any_org.where))) == ["d-fin", "d-ops"]


def test_flags_are_true_or_false_never_null(db: Engine) -> None:
    seed(db)
    m = DEFAULT
    f = answer(
        kind="all",
        more_actions={
            "doc:update": {
                "kind": "conditional",
                "conditions": {"organizations": [org("o1")], "subtrees": [folder("fin")]},
            },
            "doc:delete": {"kind": "none"},
            "doc:read": {"kind": "all"},
            "doc:share": {"kind": "all", "suspended_organizations": [org("o2")]},
        },
    )
    access = to_sqlalchemy(
        f,
        columns={"organization": m.Doc.org_id, "ancestors": m.Doc.ancestor_ids},
        actions={
            "doc:update": "can_update",
            "doc:delete": "can_delete",
            "doc:read": "can_read",
            "doc:share": "can_share",
        },
    )
    with Session(db) as session:
        rows = {r["id"]: r for r in rows_of(session, sa.select(m.Doc.id, *access.select).where(access.where))}
    assert rows["d-own"] == {
        "id": "d-own",
        "can_update": False,
        "can_delete": False,
        "can_read": True,
        "can_share": True,
    }
    assert rows["d-fin"] == {
        "id": "d-fin",
        "can_update": True,
        "can_delete": False,
        "can_read": True,
        "can_share": True,
    }
    assert rows["d-mkt"]["can_share"] is False
    # The constants stay constants; a condition is "IS true".
    sql = str(sa.select(*access.select).compile(dialect=postgresql.dialect()))
    assert "false AS can_delete" in sql
    assert "true AS can_read" in sql
    assert sql.count(" IS true AS ") == 2


def test_empty_lists_admit_nothing_and_write_no_empty_in(db: Engine) -> None:
    seed(db)
    m = DEFAULT
    columns = {"id": m.Doc.id, "organization": m.Doc.org_id, "ancestors": m.Doc.ancestor_ids}
    empty = to_sqlalchemy(
        answer({"organizations": [], "subtrees": [], "resources": [], "any_organization": False}),
        columns=columns,
        actions=None,
    )
    every = to_sqlalchemy(answer(kind="all", suspended_organizations=[]), columns=columns)
    for d in (postgresql.dialect(), mysql.dialect(), sqlite.dialect()):
        sql = str(sa.select(m.Doc.id).where(empty.where).compile(dialect=d))
        assert "IN (" not in sql
        assert "IN (" not in str(sa.select(m.Doc.id).where(every.where).compile(dialect=d))
    with Session(db) as session:
        assert session.scalars(sa.select(m.Doc.id).where(empty.where)).all() == []
        assert len(session.scalars(sa.select(m.Doc.id).where(every.where)).all()) == len(ROWS)
        # none is false too, beside the app's own criteria.
        none = to_sqlalchemy(answer(kind="none"), columns={})
        assert session.scalars(sa.select(m.Doc.id).where(m.Doc.id.is_not(None), none.where)).all() == []


def test_values_are_bound_parameters_never_sql_text() -> None:
    case = next(c for c in CASES if c["name"] == "values are parameters")
    f = ResourceFilter.from_answer(case["answer"])
    access = to_sqlalchemy(f, **DEFAULT.options(case["options"]))
    statement = sa.select(DEFAULT.Doc.id).where(access.where)
    values = [e["external_id"] for e in case["answer"]["conditions"]["subtrees"]]
    values += [e["external_id"] for e in case["answer"]["conditions"]["resources"]]
    for d in (postgresql.dialect(), mysql.dialect(), sqlite.dialect()):
        sql = str(statement.compile(dialect=d))
        assert not [v for v in values if v in sql], sql


def test_a_dialect_without_an_overlap_is_refused() -> None:
    f = answer({"subtrees": [folder("fin")], "organizations": [org("o1")]})
    access = to_sqlalchemy(f, columns={"organization": DEFAULT.Doc.org_id, "ancestors": DEFAULT.Doc.ancestor_ids})
    for d in (mssql.dialect(), oracle.dialect()):
        with pytest.raises(sa.exc.CompileError, match=f"no ancestors overlap for the {d.name} dialect"):
            sa.select(DEFAULT.Doc.id).where(access.where).compile(dialect=d)


def test_the_overlap_follows_the_column_type_on_postgres() -> None:
    f = answer({"subtrees": [folder("fin")]})
    expected = {
        "text[]": "&& ",
        "varchar[]": "&& ",
        "jsonb": "(sa_docs.ancestor_ids ?| ",
        "json": "(CAST(sa_docs.ancestor_ids AS JSONB) ?| ",
    }
    for shape, sql in expected.items():
        m = Models(SHAPES[shape])
        access = to_sqlalchemy(f, columns={"ancestors": m.Doc.ancestor_ids})
        assert sql in str(sa.select(m.Doc.id).where(access.where).compile(dialect=postgresql.dialect()))
        # The same statement on MySQL and SQLite, where the column is JSON: no dialect is asked for.
        assert "JSON_OVERLAPS(" in str(sa.select(m.Doc.id).where(access.where).compile(dialect=mysql.dialect()))
        assert "json_each(" in str(sa.select(m.Doc.id).where(access.where).compile(dialect=sqlite.dialect()))


def test_aliased_entities_and_core_columns(db: Engine) -> None:
    seed(db)
    m = DEFAULT
    d = aliased(m.Doc, name="d")
    f = answer({"subtrees": [folder("fin")], "resources": [{"type": "doc", "external_id": "d-ops"}]})
    access = to_sqlalchemy(f, columns={"id": d.id, "ancestors": d.ancestor_ids})
    with Session(db) as session:
        assert sorted(session.scalars(sa.select(d.id).where(access.where))) == ["d-fin", "d-ops"]
    t = sa.table("sa_docs", sa.column("id"), sa.column("ancestor_ids"))
    access = to_sqlalchemy(f, columns={"id": t.c.id, "ancestors": t.c.ancestor_ids})
    with db.connect() as conn:
        assert sorted(r[0] for r in conn.execute(sa.select(t.c.id).where(access.where))) == ["d-fin", "d-ops"]


def refused(f: ResourceFilter, **options: Any) -> tuple[str, str]:
    with pytest.raises(ResourceFilterError) as info:
        to_sqlalchemy(f, **options)
    return info.value.code, info.value.field


def test_refusals() -> None:
    m = DEFAULT
    f = answer(
        {"organizations": [org("o1")], "subtrees": [folder("fin", include_self=True)]},
        more_actions={"doc:update": {"kind": "all"}},
    )
    cols = {"id": m.Doc.id, "organization": m.Doc.org_id, "ancestors": m.Doc.ancestor_ids}
    tree_cols = {"id": m.Doc.id, "organization": m.Doc.org_id, "parent": m.Doc.parent_id}
    tree = {"id": m.Folder.id, "parent": m.Folder.parent, "type": "folder"}

    # Columns are column objects: a string is never SQL text.
    assert refused(f, columns={**cols, "id": "d.id"}) == ("invalid_option", "columns.id")
    assert refused(f, columns={**cols, "id": sa.text("d.id")}) == ("invalid_option", "columns.id")
    assert refused(f, columns=[("id", m.Doc.id)]) == ("invalid_option", "columns")
    assert refused(f, columns={**cols, "title": m.Doc.title}) == ("invalid_option", "columns.title")
    # A column given as None is not given, and a condition needing it is refused, never dropped.
    assert refused(f, columns={**cols, "ancestors": None}) == ("missing_column", "columns.ancestors")
    assert refused(f, columns={"organization": m.Doc.org_id, "ancestors": m.Doc.ancestor_ids}) == (
        "missing_column",
        "columns.id",
    )
    # The hierarchy.
    assert refused(f, columns=tree_cols, hierarchy=[tree]) == ("invalid_option", "hierarchy")
    assert refused(f, columns=tree_cols, hierarchy={**tree, "table": "folders"}) == (
        "invalid_option",
        "hierarchy.table",
    )
    assert refused(f, columns=tree_cols, hierarchy={"id": m.Folder.id, "type": "folder"}) == (
        "invalid_option",
        "hierarchy.parent",
    )
    assert refused(f, columns=tree_cols, hierarchy={**tree, "type": ""}) == ("invalid_option", "hierarchy.type")
    assert refused(f, columns=tree_cols, hierarchy={**tree, "parent": m.Doc.parent_id}) == (
        "invalid_option",
        "hierarchy.parent",
    )
    assert refused(f, columns=tree_cols, hierarchy={**tree, "id": sa.literal("fin")}) == (
        "invalid_option",
        "hierarchy.id",
    )
    assert refused(f, columns=tree_cols, hierarchy={**tree, "id": "id"}) == ("invalid_option", "hierarchy.id")
    assert refused(f, columns={"id": m.Doc.id, "organization": m.Doc.org_id}, hierarchy=tree) == (
        "missing_column",
        "columns.parent",
    )
    assert refused(f, columns=tree_cols, hierarchy={**tree, "type": "project"}) == (
        "unmapped_type",
        "conditions.subtrees[0]",
    )
    # Actions.
    assert refused(f, columns=cols, actions=[("doc:update", "can_update")]) == ("invalid_option", "actions")
    assert refused(f, columns=cols, actions={"doc:update": ""}) == ("invalid_option", "actions.doc:update")
    assert refused(f, columns=cols, actions={"doc:share": "can_share"}) == ("unknown_action", "doc:share")
    # And it is the SQL helper's error type, with its message prefix.
    with pytest.raises(ResourceFilterError, match=r"^pontive: resource filter: "):
        to_sqlalchemy(f, columns={})


def test_it_is_typed_as_where_and_select() -> None:
    access = to_sqlalchemy(answer(kind="all"), columns={})
    assert isinstance(access, SqlAlchemyFilter)
    where, select = access
    assert where is access.where
    assert select == []


def run(code: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=False)  # noqa: S603


def test_importing_pontive_loads_no_orm() -> None:
    result = run(
        "import sys, pontive, pontive.management\n"
        "loaded = [m for m in ('sqlalchemy', 'django') if m in sys.modules]\n"
        "assert not loaded, loaded"
    )
    assert result.returncode == 0, result.stderr


def test_without_the_extra_the_import_names_it() -> None:
    result = run("import sys\nsys.modules['sqlalchemy'] = None\nimport pontive.sqlalchemy")
    assert result.returncode != 0
    assert 'pip install "pontive[sqlalchemy]"' in result.stderr
