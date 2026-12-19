"""
SQLAlchemy adapter for a resource filter (pontive-spec 60 D13): the filter as
SQLAlchemy 2 expressions, for the ORM and Core, sync and async alike::

    from sqlalchemy import select
    from pontive.sqlalchemy import to_sqlalchemy

    f = client.authz.filter({...})
    access = to_sqlalchemy(
        f,
        columns={"id": Doc.id, "organization": Doc.org_id, "ancestors": Doc.ancestor_ids},
        actions={"doc:update": "can_update"},
    )
    docs = session.scalars(select(Doc).where(Doc.title.contains(q), access.where)).all()
    rows = session.execute(select(Doc, *access.select).where(access.where)).all()

No dialect is asked for: the statement is compiled for whichever engine runs
it. The ancestors overlap is one construct compiled per dialect (Postgres
``&&``, or ``?|`` on a JSON column; MySQL ``JSON_OVERLAPS``; SQLite
``json_each``), and any other dialect refuses it with a ``CompileError``;
the rest is SQLAlchemy's own ``IN``, ``IS NULL`` and a recursive CTE. Every
value from the answer is a bound parameter the statement holds, so
SQLAlchemy's statement cache reuses a filter's SQL, never its values.

Install with ``pip install "pontive[sqlalchemy]"``.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import TYPE_CHECKING, Any, NamedTuple

try:
    import sqlalchemy as sa
    from sqlalchemy.dialects import postgresql
    from sqlalchemy.exc import CompileError
    from sqlalchemy.ext.compiler import compiles
    from sqlalchemy.sql.elements import ColumnElement, False_, KeyedColumnElement, Label, True_
    from sqlalchemy.sql.selectable import FromClause
    from sqlalchemy.sql.visitors import InternalTraversal
    from sqlalchemy.types import TypeDecorator
except ImportError as e:  # pragma: no cover - the extra not installed
    raise ImportError('pontive.sqlalchemy needs SQLAlchemy 2: pip install "pontive[sqlalchemy]"') from e

if int(sa.__version__.split(".")[0]) < 2:  # pragma: no cover - SQLAlchemy 1.x installed
    raise ImportError(f'pontive.sqlalchemy needs SQLAlchemy 2, not {sa.__version__}: pip install "pontive[sqlalchemy]"')

from .management._resource_filter import (
    _COLUMN_KEYS,
    ActionFilter,
    ResourceFilter,
    _action_pairs,
    _check_columns,
    _check_tree,
    _json_list,
    _option,
    _plain,
    _resource_ids,
    _subtree_value,
)

if TYPE_CHECKING:
    from sqlalchemy.engine import Dialect
    from sqlalchemy.sql.compiler import SQLCompiler

__all__ = ["SqlAlchemyFilter", "to_sqlalchemy"]


class SqlAlchemyFilter(NamedTuple):
    """
    ``where``: the asked action's condition, for ``.where(access.where)``;
    ``select``: one labeled boolean column per entry of ``actions``, in order,
    each true or false (never ``NULL``), for ``select(Doc, *access.select)``.
    """

    where: ColumnElement[bool]
    select: list[Label[bool]]


_HIERARCHY_KEYS = ("id", "parent", "type")


def to_sqlalchemy(
    f: ResourceFilter,
    *,
    columns: Mapping[str, Any],
    hierarchy: Mapping[str, Any] | None = None,
    actions: Mapping[str, str] | None = None,
) -> SqlAlchemyFilter:
    """
    The filter as SQLAlchemy expressions: ``where`` for the rows the asked
    action admits, and ``select``, one labeled boolean column per entry of
    ``actions``. A condition needing a column the mapping lacks raises
    :class:`~pontive.management.ResourceFilterError` (``missing_column``); it
    is never dropped.

    :param columns: ``id``, ``organization`` and ``ancestors``, or ``parent`` with ``hierarchy``: each a
        column of the queried table, as an ORM attribute (``Doc.org_id``) or a Core column
        (``docs.c.org_id``). ``ancestors`` is an ``ARRAY`` of text in Postgres (or a JSON column) and a
        JSON column in MySQL and SQLite.
    :param hierarchy: For a copy that keeps only parents: ``{"id": Folder.id, "parent": Folder.parent_id,
        "type": "folder"}``, two columns of the one table the recursive query walks, and the type of its rows.
    :param actions: Each of the answer's ``more_actions`` wanted as a column, by its label:
        ``{"doc:update": "can_update"}``.
    """
    cols = _columns(columns)
    tree = _hierarchy(hierarchy)
    _check_tree(cols, tree is not None)
    if actions is not None and not isinstance(actions, Mapping):
        raise _option("actions", "actions maps each action to its column label")
    pairs = _action_pairs(f, actions or {})

    # Every filter's columns are checked before any is built.
    tree_type = tree.type if tree is not None else None
    for af, _ in pairs:
        _check_columns(af, cols, tree_type)
    _check_columns(f, cols, tree_type)

    return SqlAlchemyFilter(
        where=_condition(f, cols, tree),
        select=[_strict(_condition(af, cols, tree)).label(alias) for af, alias in pairs],
    )


class _Tree(NamedTuple):
    table: FromClause
    id: KeyedColumnElement[Any]
    parent: KeyedColumnElement[Any]
    type: str


def _column(value: object, field: str) -> ColumnElement[Any]:
    """An ORM attribute or a column as a column expression. A string is refused: names come only from code."""
    element = value
    if not isinstance(element, ColumnElement) and hasattr(element, "__clause_element__"):
        element = element.__clause_element__()
    if not isinstance(element, ColumnElement):
        raise _option(field, f"{field} is a column, as Doc.org_id or docs.c.org_id, not {type(value).__name__}")
    return element


def _columns(columns: object) -> dict[str, ColumnElement[Any]]:
    if not isinstance(columns, Mapping):
        raise _option("columns", "columns are required")
    given: dict[str, ColumnElement[Any]] = {}
    for key, value in columns.items():
        if key not in _COLUMN_KEYS:
            raise _option(f"columns.{key}", f"unknown column {key}")
        if value is not None:
            given[key] = _column(value, f"columns.{key}")
    return given


def _hierarchy(hierarchy: object) -> _Tree | None:
    if hierarchy is None:
        return None
    if not isinstance(hierarchy, Mapping):
        raise _option("hierarchy", "hierarchy is not an object")
    for key in hierarchy:
        if key not in _HIERARCHY_KEYS:
            raise _option(f"hierarchy.{key}", f"unknown hierarchy field {key}")
    for key in _HIERARCHY_KEYS:
        if hierarchy.get(key) is None:
            raise _option(f"hierarchy.{key}", f"hierarchy.{key} is required")
    type_ = hierarchy["type"]
    if not isinstance(type_, str) or type_ == "":
        raise _option("hierarchy.type", "hierarchy.type is the type of the hierarchy's rows, as folder")
    id_ = _column(hierarchy["id"], "hierarchy.id")
    parent = _column(hierarchy["parent"], "hierarchy.parent")
    table = getattr(id_, "table", None)
    if not isinstance(id_, KeyedColumnElement) or not isinstance(table, FromClause):
        raise _option("hierarchy.id", "hierarchy.id is a column of the hierarchy's table, as Folder.id")
    one_table = getattr(parent, "table", None) is table
    if not isinstance(parent, KeyedColumnElement) or not one_table:
        raise _option("hierarchy.parent", "hierarchy.id and hierarchy.parent are columns of one table")
    return _Tree(table, id_, parent, type_)


def _condition(f: ActionFilter, cols: Mapping[str, ColumnElement[Any]], tree: _Tree | None) -> ColumnElement[bool]:
    """One filter's condition; its columns were checked by ``_check_columns``."""
    suspended = [_plain(e) for e in f.suspended_organizations]
    if f.kind == "none":
        return sa.false()
    if f.kind == "all":
        if not suspended:
            return sa.true()
        org = cols["organization"]
        # NOT IN alone would drop the instance's own rows, whose organization is NULL.
        return sa.or_(org.is_(None), org.not_in(suspended))

    c = f.conditions
    terms: list[ColumnElement[bool]] = []
    if c.any_organization:
        org = cols["organization"]
        terms.append(org.is_not(None) if not suspended else sa.and_(org.is_not(None), org.not_in(suspended)))
    if c.organizations:
        terms.append(cols["organization"].in_([_plain(e) for e in c.organizations]))
    if c.subtrees:
        if tree is not None:
            terms.append(_in_tree(cols["parent"], tree, [_plain(e) for e in c.subtrees]))
        else:
            terms.append(_Overlap(cols["ancestors"], [_subtree_value(e) for e in c.subtrees]))
    ids = _resource_ids(f)
    if ids:
        terms.append(cols["id"].in_(ids))
    return sa.or_(*terms) if terms else sa.false()


def _strict(condition: ColumnElement[bool]) -> ColumnElement[bool]:
    """An action column is true or false: a NULL organization or ancestors makes a condition NULL, not false."""
    if isinstance(condition, (True_, False_)):
        return condition
    return condition.is_(sa.true())


def _in_tree(parent: ColumnElement[Any], tree: _Tree, anchors: list[str]) -> ColumnElement[bool]:
    """``parent`` is an anchor or below one: a recursive walk down the hierarchy, nested in its own subquery."""
    seed = tree.table.alias()
    seed_id = _corresponding(seed, tree.id)
    walk = sa.select(seed_id.label("id")).where(seed_id.in_(anchors)).cte(recursive=True, nesting=True)
    step = tree.table.alias()
    walk = walk.union(
        sa.select(_corresponding(step, tree.id)).join(walk, _corresponding(step, tree.parent) == walk.c.id)
    )
    return parent.in_(sa.select(walk.c.id))


def _corresponding(table: FromClause, column: KeyedColumnElement[Any]) -> ColumnElement[Any]:
    found = table.corresponding_column(column)
    if found is None:  # pragma: no cover - checked in _hierarchy: both columns are the table's
        raise _option("hierarchy", "hierarchy.id and hierarchy.parent are columns of one table")
    return found


class _Values(TypeDecorator[list[str]]):
    """A list of strings as one bound parameter: a ``text[]`` in Postgres, a JSON array's text elsewhere."""

    impl = sa.Text
    cache_ok = True

    def load_dialect_impl(self, dialect: Dialect) -> sa.types.TypeEngine[Any]:
        if dialect.name == "postgresql":
            return dialect.type_descriptor(postgresql.ARRAY(sa.Text))
        return dialect.type_descriptor(sa.Text())

    def process_bind_param(self, value: list[str] | None, dialect: Dialect) -> Any:
        if value is None:  # pragma: no cover - the construct always binds a list
            return None
        return list(value) if dialect.name == "postgresql" else _json_list(value)


class _Overlap(ColumnElement[bool]):
    """
    The row's ancestors share a value with ``values``. Compiled per dialect;
    the bound parameter is made here, never in the compiler, and listed in
    ``_traverse_internals``, so it is part of the statement's cache key and
    each statement binds its own values.
    """

    __visit_name__ = "pontive_ancestors_overlap"
    inherit_cache = True
    # A comparison already: never "= 1" on the dialects without a native boolean.
    _is_implicitly_boolean = True
    _traverse_internals = [  # noqa: RUF012 - SQLAlchemy's own attribute
        ("column", InternalTraversal.dp_clauseelement),
        ("values", InternalTraversal.dp_clauseelement),
    ]

    def __init__(self, column: ColumnElement[Any], values: list[str]) -> None:
        self.column = column
        self.values = sa.bindparam(None, list(values), type_=_Values(), unique=True)
        self.type = sa.Boolean()


@compiles(_Overlap)
def _overlap(element: _Overlap, compiler: SQLCompiler, **kw: Any) -> str:
    # Fail closed: a dialect without a rendering of its own is refused, never guessed.
    raise CompileError(
        f"pontive: resource filter: no ancestors overlap for the {compiler.dialect.name} dialect: "
        "pontive.sqlalchemy renders it for postgresql, mysql and sqlite"
    )


@compiles(_Overlap, "postgresql")
def _overlap_postgresql(element: _Overlap, compiler: SQLCompiler, **kw: Any) -> str:
    column = compiler.process(element.column, **kw)
    values = compiler.process(element.values, **kw)
    stored = element.column.type.dialect_impl(compiler.dialect)
    if isinstance(stored, TypeDecorator):
        stored = stored.load_dialect_impl(compiler.dialect)
    if isinstance(stored, sa.JSON):
        # A JSON array: ?| is true when one of the strings is one of its elements.
        if isinstance(stored, postgresql.JSONB):
            return f"({column} ?| {values})"
        return f"(CAST({column} AS JSONB) ?| {values})"
    if isinstance(stored, sa.ARRAY) and not isinstance(stored.item_type, sa.Text):
        # && takes two arrays of one type: varchar[] && text[] does not exist. The values take the
        # column's type, never the column the values', which would leave its index unused.
        values = f"CAST({values} AS {compiler.dialect.type_compiler_instance.process(stored)})"
    return f"({column} && {values})"


@compiles(_Overlap, "mysql")
def _overlap_mysql(element: _Overlap, compiler: SQLCompiler, **kw: Any) -> str:
    column = compiler.process(element.column, **kw)
    # A string argument is read as JSON; MariaDB refuses CAST(? AS JSON).
    return f"JSON_OVERLAPS({column}, {compiler.process(element.values, **kw)})"


@compiles(_Overlap, "sqlite")
def _overlap_sqlite(element: _Overlap, compiler: SQLCompiler, **kw: Any) -> str:
    column = compiler.process(element.column, **kw)
    values = compiler.process(element.values, **kw)
    # The column and the placeholder as SQLAlchemy compiled them: nothing from the answer enters the text.
    return (
        f"EXISTS (SELECT 1 FROM json_each({column}) AS pontive_a "  # noqa: S608
        f"WHERE pontive_a.value IN (SELECT pontive_v.value FROM json_each({values}) AS pontive_v))"
    )
