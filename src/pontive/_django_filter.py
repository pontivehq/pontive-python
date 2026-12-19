"""
A resource filter as Django ``Q`` objects and boolean annotations
(pontive-spec 60 D13): ``pontive.django.to_django``. Imported by
``pontive.django`` only, as it imports Django.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import TYPE_CHECKING, Any, NamedTuple

from django.core.exceptions import FieldDoesNotExist
from django.db import NotSupportedError
from django.db.models import BooleanField, Case, Expression, F, Field, JSONField, Lookup, Model, Q, Value, When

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
    from django.db.backends.base.base import BaseDatabaseWrapper
    from django.db.models.sql.compiler import SQLCompiler

    #: SQL and its parameters, one of them a list (Postgres's text[]).
    _Sql = tuple[str, tuple[Any, ...]]

__all__ = ["DjangoFilter", "to_django"]

if TYPE_CHECKING:
    _ListLookup = Lookup[list[str]]
else:  # Django's Lookup takes no type argument at runtime.
    _ListLookup = Lookup

#: The databases the overlap and the recursive walk are written for, by Django's vendor names.
_VENDORS = ("postgresql", "mysql", "sqlite")


class DjangoFilter(NamedTuple):
    """
    ``where``: the asked action's condition, for ``.filter(access.where)``;
    ``select``: one boolean expression per entry of ``actions``, by its name,
    each true or false (never ``NULL``), for ``.annotate(**access.select)``.
    """

    where: Q
    select: dict[str, Expression]


class _Ancestors(NamedTuple):
    path: str
    #: ``array``: a Postgres ``ArrayField`` of text, matched with ``__overlap``; ``json``: a ``JSONField``.
    kind: str


class _Tree(NamedTuple):
    model: type[Model]
    id: Field[Any, Any]
    parent: Field[Any, Any]
    type: str


def to_django(
    f: ResourceFilter,
    *,
    model: type[Model],
    columns: Mapping[str, str],
    hierarchy: Mapping[str, Any] | None = None,
    actions: Mapping[str, str] | None = None,
) -> DjangoFilter:
    """
    The filter as Django expressions: ``where``, a ``Q`` for the rows the
    asked action admits, and ``select``, one boolean expression per entry of
    ``actions``. The SQL is the queryset's database's, written when Django
    compiles the query. A condition needing a field the mapping lacks raises
    :class:`~pontive.management.ResourceFilterError` (``missing_column``); it
    is never dropped.

    :param model: The model queried: its ``ancestors`` field's type picks the SQL.
    :param columns: ``id``, ``organization`` and ``ancestors``, or ``parent`` with ``hierarchy``: field
        names of ``model``, ``__`` paths through its forward relations allowed (``"account__org"``).
        ``ancestors`` is an ``ArrayField`` of text (Postgres) or a ``JSONField`` holding a list
        (Postgres, MySQL, SQLite).
    :param hierarchy: For a copy that keeps only parents: ``{"model": Folder, "id": "id", "parent": "parent",
        "type": "folder"}``, the model the recursive query walks, two of its field names and the type of its rows.
    :param actions: Each of the answer's ``more_actions`` wanted as an annotation, by its name:
        ``{"doc:update": "can_update"}``.
    """
    if not (isinstance(model, type) and issubclass(model, Model)):
        raise _option("model", "model is the Django model queried")
    paths, ancestors = _columns(model, columns)
    tree = _hierarchy(hierarchy)
    _check_tree(paths, tree is not None)
    if actions is not None and not isinstance(actions, Mapping):
        raise _option("actions", "actions maps each action to its annotation's name")
    pairs = _action_pairs(f, actions or {})

    # Every filter's columns are checked before any is built.
    tree_type = tree.type if tree is not None else None
    for af, _ in pairs:
        _check_columns(af, paths, tree_type)
    _check_columns(f, paths, tree_type)

    return DjangoFilter(
        where=_q(f, paths, ancestors, tree),
        select={alias: _flag(af, paths, ancestors, tree) for af, alias in pairs},
    )


def _columns(model: type[Model], columns: object) -> tuple[dict[str, str], _Ancestors | None]:
    if not isinstance(columns, Mapping):
        raise _option("columns", "columns are required")
    paths: dict[str, str] = {}
    ancestors: _Ancestors | None = None
    for key, path in columns.items():
        if key not in _COLUMN_KEYS:
            raise _option(f"columns.{key}", f"unknown column {key}")
        if path is None:
            continue
        if not isinstance(path, str) or path == "":
            raise _option(f"columns.{key}", f"columns.{key} is a field name, as org_id or account__org")
        field = _field(model, path, f"columns.{key}")
        if key == "ancestors":
            ancestors = _Ancestors(path, _ancestors_kind(field, path))
        paths[key] = path
    return paths, ancestors


def _field(model: type[Model], path: str, option: str) -> Field[Any, Any]:
    """The field ``path`` names on ``model``, through forward relations, each holding one row."""
    current = model
    parts = path.split("__")
    for i, part in enumerate(parts):
        try:
            found = current._meta.pk if part == "pk" else current._meta.get_field(part)
        except FieldDoesNotExist as e:
            raise _option(option, f"{current.__name__} has no field {part} ({option} is {path})") from e
        if not isinstance(found, Field) or found.many_to_many or found.one_to_many:
            # A many-valued relation would match a row by any one of its related rows.
            raise _option(option, f"{part} in {path} is not a field holding one value")
        if i == len(parts) - 1:
            return found
        related = found.related_model if found.is_relation else None
        if not (isinstance(related, type) and issubclass(related, Model)):
            raise _option(option, f"{part} in {path} is not a relation")
        current = related
    raise _option(option, f"{option} is a field name")  # pragma: no cover - a split string has a part


def _ancestors_kind(field: Field[Any, Any], path: str) -> str:
    if isinstance(field, JSONField):
        return "json"
    # By name, so that importing this module never imports django.contrib.postgres (and psycopg).
    if any(
        c.__name__ == "ArrayField" and c.__module__.startswith("django.contrib.postgres") for c in type(field).__mro__
    ):
        base = getattr(field, "base_field", None)
        if base is not None and base.get_internal_type() in ("CharField", "TextField"):
            return "array"
    raise _option(
        "columns.ancestors",
        f"{path} is a JSONField or an ArrayField of CharField or TextField, not {type(field).__name__}",
    )


def _hierarchy(hierarchy: object) -> _Tree | None:
    if hierarchy is None:
        return None
    if not isinstance(hierarchy, Mapping):
        raise _option("hierarchy", "hierarchy is not an object")
    for key in hierarchy:
        if key not in ("model", "id", "parent", "type"):
            raise _option(f"hierarchy.{key}", f"unknown hierarchy field {key}")
    for key in ("model", "id", "parent", "type"):
        if hierarchy.get(key) is None:
            raise _option(f"hierarchy.{key}", f"hierarchy.{key} is required")
    model = hierarchy["model"]
    if not (isinstance(model, type) and issubclass(model, Model)):
        raise _option("hierarchy.model", "hierarchy.model is the Django model of the hierarchy's rows")
    type_ = hierarchy["type"]
    if not isinstance(type_, str) or type_ == "":
        raise _option("hierarchy.type", "hierarchy.type is the type of the hierarchy's rows, as folder")
    fields: dict[str, Field[Any, Any]] = {}
    for key in ("id", "parent"):
        name = hierarchy[key]
        if not isinstance(name, str) or name == "" or "__" in name:
            raise _option(f"hierarchy.{key}", f"hierarchy.{key} is a field name of {model.__name__}")
        field = _field(model, name, f"hierarchy.{key}")
        if not field.concrete or field.column is None:
            raise _option(f"hierarchy.{key}", f"{model.__name__}.{name} has no column")
        fields[key] = field
    return _Tree(model, fields["id"], fields["parent"], type_)


def _q(f: ActionFilter, paths: Mapping[str, str], ancestors: _Ancestors | None, tree: _Tree | None) -> Q:
    """One filter's condition; its columns were checked by ``_check_columns``."""
    suspended = [_plain(e) for e in f.suspended_organizations]
    if f.kind == "none":
        return Q(pk__in=[])
    if f.kind == "all":
        if not suspended:
            return Q()
        org = paths["organization"]
        # NOT IN alone would drop the instance's own rows, whose organization is NULL.
        return Q(**{f"{org}__isnull": True}) | ~Q(**{f"{org}__in": suspended})

    c = f.conditions
    terms: list[Q] = []
    if c.any_organization:
        org = paths["organization"]
        term = Q(**{f"{org}__isnull": False})
        terms.append(term if not suspended else term & ~Q(**{f"{org}__in": suspended}))
    if c.organizations:
        terms.append(Q(**{f"{paths['organization']}__in": [_plain(e) for e in c.organizations]}))
    if c.subtrees:
        if tree is not None:
            terms.append(Q(_InTree(F(paths["parent"]), [_plain(e) for e in c.subtrees], tree)))
        else:
            assert ancestors is not None  # checked: subtrees need columns.ancestors
            values = [_subtree_value(e) for e in c.subtrees]
            if ancestors.kind == "array":
                terms.append(Q(**{f"{ancestors.path}__overlap": values}))
            else:
                terms.append(Q(_JsonOverlap(F(ancestors.path), values)))
    ids = _resource_ids(f)
    if ids:
        terms.append(Q(**{f"{paths['id']}__in": ids}))
    if not terms:
        return Q(pk__in=[])
    where = terms[0]
    for term in terms[1:]:
        where |= term
    return where


def _flag(f: ActionFilter, paths: Mapping[str, str], ancestors: _Ancestors | None, tree: _Tree | None) -> Expression:
    """An action as a column that is true or false: a NULL organization or ancestors makes a condition NULL."""
    c = f.conditions
    if f.kind == "none" or (
        f.kind == "conditional" and not (c.any_organization or c.organizations or c.subtrees or c.resources)
    ):
        return Value(False, output_field=BooleanField())
    if f.kind == "all" and not f.suspended_organizations:
        return Value(True, output_field=BooleanField())
    return Case(
        When(_q(f, paths, ancestors, tree), then=Value(True)),
        default=Value(False),
        output_field=BooleanField(),
    )


class _JsonOverlap(_ListLookup):
    """
    A ``JSONField`` holding a list shares a string with ``rhs``. Django's
    JSON lookups have no array overlap (``has_any_keys`` matches keys, which
    a list has none of on MySQL and SQLite), so each database's is written
    here. A ``Lookup``, used directly and never registered, so a filter on
    it is the condition itself, not ``condition = true``.
    """

    lookup_name = "pontive_json_overlap"
    prepare_rhs = False

    def as_sql(self, compiler: SQLCompiler, connection: BaseDatabaseWrapper) -> _Sql:
        raise _unsupported(connection)

    def as_postgresql(self, compiler: SQLCompiler, connection: BaseDatabaseWrapper) -> _Sql:
        lhs, params = compiler.compile(self.lhs)
        # jsonb ?| text[]: one of the strings is an element of the list.
        return f"({lhs} ?| %s::text[])", (*params, list(self.rhs))

    def as_mysql(self, compiler: SQLCompiler, connection: BaseDatabaseWrapper) -> _Sql:
        lhs, params = compiler.compile(self.lhs)
        # A string argument is read as JSON; MariaDB refuses CAST(%s AS JSON).
        return f"JSON_OVERLAPS({lhs}, %s)", (*params, _json_list(self.rhs))

    def as_sqlite(self, compiler: SQLCompiler, connection: BaseDatabaseWrapper) -> _Sql:
        lhs, params = compiler.compile(self.lhs)
        # The column as Django compiled it, the values as one parameter: nothing from the answer enters the text.
        sql = (
            f"EXISTS (SELECT 1 FROM json_each({lhs}) AS pontive_a "  # noqa: S608
            "WHERE pontive_a.value IN (SELECT pontive_v.value FROM json_each(%s) AS pontive_v))"
        )
        return sql, (*params, _json_list(self.rhs))


class _InTree(_ListLookup):
    """
    ``lhs`` (the row's parent) is an anchor or below one: a recursive walk
    down the hierarchy's table, its names from the hierarchy model's
    ``_meta``, quoted for the connection, nested in its own subquery.
    """

    lookup_name = "pontive_in_tree"
    prepare_rhs = False

    def __init__(self, lhs: Any, rhs: list[str], tree: _Tree) -> None:
        self.tree = tree
        super().__init__(lhs, rhs)

    @property
    def identity(self) -> tuple[Any, ...]:
        return (*super().identity, self.tree.model, self.tree.id.name, self.tree.parent.name)

    def as_sql(self, compiler: SQLCompiler, connection: BaseDatabaseWrapper) -> _Sql:
        if connection.vendor not in _VENDORS:
            raise _unsupported(connection)
        lhs, params = compiler.compile(self.lhs)
        qn = connection.ops.quote_name
        table = qn(self.tree.model._meta.db_table)
        id_, up = qn(self.tree.id.column), qn(self.tree.parent.column)
        anchors = [self.tree.id.get_db_prep_value(v, connection) for v in self.rhs]
        marks = ", ".join(["%s"] * len(anchors))
        # Names from the models' _meta, quoted; values as parameters.
        seed = f"SELECT t.{id_} FROM {table} t WHERE t.{id_} IN ({marks})"  # noqa: S608
        step = f"UNION SELECT t.{id_} FROM {table} t JOIN pontive_tree p ON t.{up} = p.id"  # noqa: S608
        sql = f"{lhs} IN (WITH RECURSIVE pontive_tree(id) AS ({seed} {step}) SELECT id FROM pontive_tree)"  # noqa: S608
        return sql, (*params, *anchors)


def _unsupported(connection: BaseDatabaseWrapper) -> NotSupportedError:
    # Fail closed: a database without a rendering of its own is refused, never guessed.
    return NotSupportedError(
        f"pontive: resource filter: no rendering for the {connection.vendor} database: "
        "pontive.django.to_django renders it for postgresql, mysql and sqlite"
    )
