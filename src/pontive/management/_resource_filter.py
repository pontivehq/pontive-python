"""
A resource filter (pontive-spec 60): which rows of a type a subject may act
on, as conditions on the customer's own copy of its organizations and
resources, never a list of rows. ``client.authz.filter()`` asks for one;
:meth:`ResourceFilter.from_answer` takes an answer already in hand.
:meth:`ResourceFilter.to_sql` turns it into a ``WHERE`` clause and action
columns for Postgres, MySQL or SQLite, and :meth:`ResourceFilter.explain`
says why a row is admitted.

Parsing fails closed: a ``kind`` or a field this SDK does not know raises
:class:`ResourceFilterError`, so a later addition to the answer is never read
as a wider grant. The SQL is byte for byte what ``@pontive/server`` and
pontive-go render, which the shared corpus (pontive-conformance's
``resource-filter-vectors.json``) checks.
"""

from __future__ import annotations

import json
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, Literal, NamedTuple, TypedDict, cast

from ..errors import PontiveError

if TYPE_CHECKING:
    from typing_extensions import Required

ResourceFilterErrorCode = Literal[
    "unknown_kind",
    "unknown_field",
    "invalid_answer",
    "missing_column",
    "unmapped_type",
    "unknown_action",
    "invalid_option",
]
"""
Why a resource filter, or what was asked of it, was refused:

- ``unknown_kind``: the answer's ``kind`` is not ``all``, ``none`` or ``conditional``.
- ``unknown_field``: the answer has a field this SDK does not know.
- ``invalid_answer``: a field has the wrong shape, an entry is named both by ``id`` and by
  ``external_id`` or by neither, or ``all`` or ``none`` comes with conditions.
- ``missing_column``: a condition needs a column (or a row value, for ``explain``) the mapping does
  not give.
- ``unmapped_type``: a subtree's type is not the one the ``hierarchy`` table holds.
- ``unknown_action``: an action that is not among the answer's ``more_actions``.
- ``invalid_option``: an option is missing, unknown or malformed.
"""


class ResourceFilterError(PontiveError):
    """
    Why a resource filter, or what was asked of it, was refused. Every helper
    fails closed: a field or kind it does not know, or a condition it cannot
    render, raises instead of being left out (pontive-spec 60 D13).
    """

    def __init__(self, code: ResourceFilterErrorCode, field: str, message: str) -> None:
        super().__init__(f"pontive: resource filter: {message}")
        #: Why: one of :data:`ResourceFilterErrorCode`.
        self.code: ResourceFilterErrorCode = code
        #: The field, column or option at fault, as ``conditions.subtrees[0].include_self`` or ``columns.ancestors``.
        self.field = field


ResourceFilterKind = Literal["all", "none", "conditional"]
"""``all``: every row of the type; ``none``: no row; ``conditional``: the rows the conditions admit."""


class ResourceFilterEntry(TypedDict, total=False):
    """
    One anchor of a filter, named by its Pontive ``id`` or by its
    ``external_id`` (one of the two, as the request's ``identify_by`` asked).
    """

    type: Required[str]
    id: str
    external_id: str
    include_self: bool
    """On a subtree: whether the anchor itself is admitted, which it only is when it is a row of the type asked for."""
    roles: list[str]
    """The roles held at the anchor that put it in the filter."""


@dataclass(frozen=True)
class ResourceFilterConditions:
    """What a ``conditional`` filter admits: a row matching any one of them."""

    #: Rows belonging to one of these organizations; for type ``org``, the organizations themselves.
    organizations: tuple[ResourceFilterEntry, ...] = ()
    #: Rows below one of these resources at any depth, and the resource itself where ``include_self``.
    subtrees: tuple[ResourceFilterEntry, ...] = ()
    #: These rows, and nothing below them.
    resources: tuple[ResourceFilterEntry, ...] = ()
    #: Rows belonging to any organization, none of the instance's own.
    any_organization: bool = False


class ExplainRow(TypedDict, total=False):
    """
    A row of the copy, under the names :meth:`ResourceFilter.to_sql`'s
    ``columns`` use. A key left out is a value not given; ``organization``
    ``None`` is a row of the instance's own.
    """

    id: str | int | None
    organization: str | int | None
    ancestors: Sequence[str] | None
    """
    The row's ancestors, root side first: Pontive ids, or ``type:external_id`` where the copy names
    resources by external id.
    """


class Explanation(TypedDict, total=False):
    """Why a row is admitted: the condition, and for an entry, the entry with its roles."""

    matched: Required[Literal["all", "any_organization", "organization", "subtree", "resource"]]
    entry: ResourceFilterEntry


SqlDialect = Literal["postgres", "mysql", "sqlite"]

SqlParamstyle = Literal["qmark", "format", "numeric"]
"""
The driver's placeholders, by DB-API's names: ``qmark`` (``?``: sqlite3),
``format`` (``%s``: psycopg, PyMySQL, mysqlclient, aiomysql, asyncmy) or
``numeric`` (``$1``: asyncpg).
"""


class SqlColumns(TypedDict, total=False):
    """Where the copy keeps what a filter matches; each a column expression such as ``d.org_id``."""

    id: str
    """The row's id: its Pontive id, or its external id where the copy names resources by one."""
    organization: str
    """The row's organization: its Pontive id or its external id; ``NULL`` for the instance's own rows."""
    ancestors: str
    """The row's ancestors, root side first, as an array (``text[]`` in Postgres, a JSON array in MySQL and SQLite)."""
    parent: str
    """Instead of ``ancestors``, with ``hierarchy``: the row's parent, which the recursive query walks up from."""


class SqlHierarchy(TypedDict):
    """For a copy that keeps only parents: the one table holding the resources rows sit below, all of one type."""

    table: str
    """The table, as ``folders``."""
    id: str
    """Its id column, as ``id``."""
    parent: str
    """Its parent column, as ``parent_id``."""
    type: str
    """The type of its rows, as ``folder``: a subtree of another type cannot be walked and raises ``unmapped_type``."""


class SqlFragments(NamedTuple):
    """
    ``select``: the action columns, each true or false (``""`` without
    actions); ``where``: the asked action's condition; ``params``: their
    values in the order ``SELECT …, {select} FROM … WHERE {where}`` uses them.
    """

    select: str
    where: str
    params: list[Any]


_KINDS = frozenset(("all", "none", "conditional"))
_ACTION_FIELDS = frozenset(
    ("kind", "conditions", "suspended_organizations", "via_descendant", "missing_external_id", "reason")
)
_ANSWER_FIELDS = _ACTION_FIELDS | {"more_actions"}
_CONDITION_FIELDS = frozenset(("organizations", "subtrees", "resources", "any_organization"))
_ENTRY_FIELDS = frozenset(("type", "id", "external_id", "include_self", "roles"))


class ActionFilter:
    """
    The filter for one permission: the asked action's, or one of
    ``more_actions``. Read an answer with :meth:`ResourceFilter.from_answer`.
    """

    __slots__ = (
        "_conditions",
        "_kind",
        "_missing_external_id",
        "_reason",
        "_suspended_organizations",
        "_via_descendant",
    )

    def __init__(self, raw: object, path: str = "", fields: frozenset[str] = _ACTION_FIELDS) -> None:
        obj = _object(raw, path or "answer")
        for key in obj:
            if key not in fields:
                raise ResourceFilterError("unknown_field", _join(path, key), f"unknown field {_join(path, key)}")

        kind = obj.get("kind")
        if not isinstance(kind, str):
            raise _invalid(_join(path, "kind"), "kind is required")
        if kind not in _KINDS:
            raise ResourceFilterError("unknown_kind", _join(path, "kind"), f'unknown kind "{kind}"')
        self._kind = cast("ResourceFilterKind", kind)

        self._conditions = _conditions(obj.get("conditions"), _join(path, "conditions"))
        self._suspended_organizations = _entries(
            obj.get("suspended_organizations"), _join(path, "suspended_organizations"), subtree=False
        )
        self._via_descendant = _entries(obj.get("via_descendant"), _join(path, "via_descendant"), subtree=False)

        missing = obj.get("missing_external_id")
        if missing is None:
            missing = 0
        if (
            isinstance(missing, bool)
            or not isinstance(missing, (int, float))
            or (isinstance(missing, float) and not missing.is_integer())
            or missing < 0
        ):
            raise _invalid(_join(path, "missing_external_id"), "missing_external_id is not a count")
        self._missing_external_id = int(missing)

        reason = obj.get("reason")
        if reason is not None and not isinstance(reason, str):
            raise _invalid(_join(path, "reason"), "reason is not a string")
        self._reason: str | None = reason

        c = self._conditions
        if self._kind != "conditional" and (c.any_organization or c.organizations or c.subtrees or c.resources):
            raise _invalid(_join(path, "conditions"), f"a filter of kind {self._kind} has conditions")

    @property
    def kind(self) -> ResourceFilterKind:
        """``all``, ``none`` or ``conditional``."""
        return self._kind

    @property
    def conditions(self) -> ResourceFilterConditions:
        """With ``conditional``: what admits a row. Empty otherwise."""
        return self._conditions

    @property
    def suspended_organizations(self) -> tuple[ResourceFilterEntry, ...]:
        """With ``all`` or ``any_organization``: the suspended organizations, whose rows never match."""
        return self._suspended_organizations

    @property
    def via_descendant(self) -> tuple[ResourceFilterEntry, ...]:
        """With ``include_ancestors``: rows above what is admitted. They grant nothing and never enter the SQL."""
        return self._via_descendant

    @property
    def missing_external_id(self) -> int:
        """With ``identify_by`` ``external_id``: how many entries had none and were left out."""
        return self._missing_external_id

    @property
    def reason(self) -> str | None:
        """With ``none``, why: ``principal_inactive`` or ``delegation_inactive``."""
        return self._reason

    def explain(self, row: ExplainRow | Mapping[str, Any]) -> Explanation | None:
        """
        Which condition admits ``row``, or ``None`` if none does. The row's
        values are under ``to_sql``'s column names; a condition the filter
        holds needs its value (``organization``, ``ancestors``, ``id``), or
        this raises ``missing_column``. Why a row is *not* admitted is
        ``POST /v1/authz/explain`` for that row.
        """

        def need(key: str) -> None:
            if key not in row:
                raise ResourceFilterError("missing_column", key, f"explain needs the row's {key}")

        given = row.get("ancestors")
        if isinstance(given, (str, bytes)):
            # A JSON array read back as text would be matched character by character.
            raise ResourceFilterError(
                "invalid_option", "ancestors", "the row's ancestors is a list of ids, not a string"
            )

        c = self._conditions
        suspended = {_plain(e) for e in self._suspended_organizations}

        if self._kind == "none":
            return None
        if self._kind == "all":
            if not suspended:
                return {"matched": "all"}
            need("organization")
            org = row["organization"]
            return None if org is not None and str(org) in suspended else {"matched": "all"}

        if c.any_organization or c.organizations:
            need("organization")
        if c.subtrees:
            need("ancestors")
        if c.resources or any(e.get("include_self") for e in c.subtrees):
            need("id")

        org = _text(row.get("organization"))
        id_ = _text(row.get("id"))
        ancestors = set(given or ())

        if c.any_organization and org is not None and org not in suspended:
            return {"matched": "any_organization"}
        for entry in c.organizations:
            if org is not None and _plain(entry) == org:
                return {"matched": "organization", "entry": _copy(entry)}
        for entry in c.subtrees:
            if _subtree_value(entry) in ancestors or (
                entry.get("include_self") is True and id_ is not None and _plain(entry) == id_
            ):
                return {"matched": "subtree", "entry": _copy(entry)}
        for entry in c.resources:
            if id_ is not None and _plain(entry) == id_:
                return {"matched": "resource", "entry": _copy(entry)}
        return None


class ResourceFilter(ActionFilter):
    """
    A resource filter: the asked action's filter, and one per further action
    in ``more_actions``. :meth:`to_sql` renders it for Postgres, MySQL or
    SQLite; :meth:`explain` says why a row is admitted.

    A filter decides what a list, a search or a retrieval shows. Opening,
    changing, deleting, sharing or exporting a row, and any tool an agent
    calls on one, takes a live check.
    """

    __slots__ = ("_etag", "_more_actions")

    def __init__(self, answer: object, *, etag: str | None = None) -> None:
        super().__init__(answer, "", _ANSWER_FIELDS)
        more = cast("Mapping[str, Any]", answer).get("more_actions")
        actions: dict[str, ActionFilter] = {}
        if more is not None:
            for name, filter_ in _object(more, "more_actions").items():
                actions[name] = ActionFilter(filter_, f"more_actions.{name}", _ACTION_FIELDS)
        self._more_actions: Mapping[str, ActionFilter] = MappingProxyType(actions)
        self._etag = etag or None

    @classmethod
    def from_answer(cls, answer: Mapping[str, Any], *, etag: str | None = None) -> ResourceFilter:
        """
        A filter from an answer of ``POST /v1/resource-filters`` already in
        hand, fetched or cached elsewhere; makes no call. Raises
        :class:`ResourceFilterError` on anything this SDK does not know.

        :param etag: The answer's ``ETag``, for ``client.authz.filter(…, previous=…)`` to revalidate with.
        """
        return cls(answer, etag=etag)

    @property
    def more_actions(self) -> Mapping[str, ActionFilter]:
        """One filter per further permission asked in ``context.more_actions``, by its key. Read-only."""
        return self._more_actions

    @property
    def etag(self) -> str | None:
        """The answer's ``ETag``, for ``client.authz.filter(…, previous=…)`` to revalidate with."""
        return self._etag

    def action(self, name: str) -> ActionFilter:
        """The filter of one of ``more_actions``; raises ``unknown_action`` for any other."""
        filter_ = self._more_actions.get(name)
        if filter_ is None:
            raise ResourceFilterError("unknown_action", name, f'"{name}" is not among the answer\'s more_actions')
        return filter_

    def explain(self, row: ExplainRow | Mapping[str, Any], action: str | None = None) -> Explanation | None:
        """
        Why ``row`` is admitted for the asked action, or for one of
        ``more_actions``; ``None`` if it is not. See :meth:`ActionFilter.explain`.
        """
        return super().explain(row) if action is None else self.action(action).explain(row)

    def to_sql(
        self,
        *,
        dialect: SqlDialect,
        columns: SqlColumns,
        hierarchy: SqlHierarchy | None = None,
        actions: Mapping[str, str] | None = None,
        param_start: int | None = None,
        expand_lists: bool | None = None,
        paramstyle: SqlParamstyle | None = None,
    ) -> SqlFragments:
        """
        The filter as SQL: ``where``, a boolean expression for the rows the
        asked action admits, and ``select``, one boolean column per entry of
        ``actions`` (``""`` without), each true or false, never ``NULL``
        (``(…) IS TRUE``), with ``params`` in the order a
        ``SELECT …, {select} FROM … WHERE {where}`` query uses them. Every
        value from the answer is a parameter; column names come only from
        these options. A condition needing a column the mapping lacks raises
        ``missing_column``; it is never dropped.

        :param dialect: ``postgres``, ``mysql`` or ``sqlite``. Required: the placeholders and functions differ.
        :param columns: ``id``, ``organization`` and ``ancestors``, or ``parent`` with ``hierarchy``.
        :param hierarchy: With ``columns["parent"]``: the table the recursive query walks.
        :param actions: Each of the answer's ``more_actions`` wanted as a boolean column, by its column alias:
            ``{"doc:update": "can_update"}``, in this order.
        :param param_start: Postgres with ``numeric``: the first placeholder's number, after the caller's own
            (default 1).
        :param expand_lists: Postgres: one placeholder per value instead of one array per list, for drivers
            that bind no arrays.
        :param paramstyle: The driver's placeholders: ``qmark`` (``?``), ``format`` (``%s``) or ``numeric``
            (``$1``, Postgres only). Default: ``qmark`` for SQLite, ``format`` for MySQL; Postgres has none,
            and takes ``numeric`` (asyncpg) or ``format`` (psycopg). With ``format``, a ``%`` in a column
            name is written ``%%``.
        """
        return _render_sql(
            self,
            dialect=dialect,
            columns=columns,
            hierarchy=hierarchy,
            actions=actions,
            param_start=param_start,
            expand_lists=expand_lists,
            paramstyle=paramstyle,
        )


def _subtree_value(entry: ResourceFilterEntry) -> str:
    """The value a subtree matches in a row's ``ancestors``: the Pontive id, or ``type:external_id``."""
    return entry["id"] if "id" in entry else f"{entry['type']}:{entry['external_id']}"


def _plain(entry: ResourceFilterEntry) -> str:
    """The value an entry matches in an id or organization column: its Pontive id or its external id."""
    return entry["id"] if "id" in entry else entry["external_id"]


def _text(value: object) -> str | None:
    return None if value is None else str(value)


def _copy(entry: ResourceFilterEntry) -> ResourceFilterEntry:
    out = entry.copy()
    if "roles" in entry:
        out["roles"] = list(entry["roles"])
    return out


def _conditions(raw: object, path: str) -> ResourceFilterConditions:
    if raw is None:
        return ResourceFilterConditions()
    obj = _object(raw, path)
    for key in obj:
        if key not in _CONDITION_FIELDS:
            raise ResourceFilterError("unknown_field", _join(path, key), f"unknown field {_join(path, key)}")
    any_ = obj.get("any_organization")
    if any_ is None:
        any_ = False
    if not isinstance(any_, bool):
        raise _invalid(_join(path, "any_organization"), "any_organization is not a boolean")
    return ResourceFilterConditions(
        organizations=_entries(obj.get("organizations"), _join(path, "organizations"), subtree=False),
        subtrees=_entries(obj.get("subtrees"), _join(path, "subtrees"), subtree=True),
        resources=_entries(obj.get("resources"), _join(path, "resources"), subtree=False),
        any_organization=any_,
    )


def _entries(raw: object, path: str, *, subtree: bool) -> tuple[ResourceFilterEntry, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list):
        raise _invalid(path, f"{path} is not a list")
    return tuple(_entry(item, f"{path}[{i}]", subtree=subtree) for i, item in enumerate(raw))


def _entry(raw: object, path: str, *, subtree: bool) -> ResourceFilterEntry:
    obj = _object(raw, path)
    for key in obj:
        if key not in _ENTRY_FIELDS or (key == "include_self" and not subtree):
            raise ResourceFilterError("unknown_field", _join(path, key), f"unknown field {_join(path, key)}")
    type_ = obj.get("type")
    if not isinstance(type_, str) or type_ == "":
        raise _invalid(_join(path, "type"), "an entry has no type")
    id_ = _optional_string(obj.get("id"), _join(path, "id"))
    ext = _optional_string(obj.get("external_id"), _join(path, "external_id"))
    if (id_ is None) == (ext is None):
        raise _invalid(path, "an entry is named by exactly one of id and external_id")
    out: ResourceFilterEntry = {"type": type_}
    if id_ is not None:
        out["id"] = id_
    if ext is not None:
        out["external_id"] = ext
    include_self = obj.get("include_self")
    if include_self is not None:
        if not isinstance(include_self, bool):
            raise _invalid(_join(path, "include_self"), "include_self is not a boolean")
        out["include_self"] = include_self
    roles = obj.get("roles")
    if roles is not None:
        if not isinstance(roles, list) or any(not isinstance(r, str) for r in roles):
            raise _invalid(_join(path, "roles"), "roles is not a list of strings")
        out["roles"] = list(roles)
    return out


def _optional_string(raw: object, path: str) -> str | None:
    if raw is None or raw == "":
        return None
    if not isinstance(raw, str):
        raise _invalid(path, f"{path} is not a string")
    return raw


def _object(raw: object, path: str) -> Mapping[str, Any]:
    if not isinstance(raw, Mapping):
        raise _invalid(path, f"{path} is not an object")
    return raw


def _join(path: str, key: object) -> str:
    return f"{path}.{key}" if path else str(key)


def _invalid(field: str, message: str) -> ResourceFilterError:
    return ResourceFilterError("invalid_answer", field, message)


# The SQL (pontive-spec 60 D13, *WP4's design*). One call gives the WHERE
# expression and the action columns with their parameters in query order, so
# the two can never be bound out of order. Every value from the answer is a
# parameter; column and table names come only from the caller's options.

_DIALECTS = frozenset(("postgres", "mysql", "sqlite"))
_PARAMSTYLES = frozenset(("qmark", "format", "numeric"))
_COLUMN_KEYS = frozenset(("id", "organization", "ancestors", "parent"))
_HIERARCHY_KEYS = ("table", "id", "parent", "type")


@dataclass(frozen=True)
class _Options:
    dialect: str
    paramstyle: str
    #: The columns given, none of them None.
    columns: Mapping[str, str]
    hierarchy: Mapping[str, str] | None
    actions: Mapping[str, object]
    param_start: int
    expand_lists: bool


def _render_sql(
    f: ResourceFilter,
    *,
    dialect: object,
    columns: object,
    hierarchy: object,
    actions: object,
    param_start: object,
    expand_lists: object,
    paramstyle: object,
) -> SqlFragments:
    o = _check_options(dialect, columns, hierarchy, actions, param_start, expand_lists, paramstyle)
    pairs = _action_pairs(f, o.actions)

    # Every filter's columns are checked before any is rendered.
    tree_type = o.hierarchy["type"] if o.hierarchy is not None else None
    for af, _ in pairs:
        _check_columns(af, o.columns, tree_type)
    _check_columns(f, o.columns, tree_type)

    b = _Builder(o)
    select = ", ".join([f"{_strict(b.expression(af))} AS {b.name(alias)}" for af, alias in pairs])
    where = b.expression(f)
    return SqlFragments(select, where, b.params)


def _strict(expression: str) -> str:
    """
    An action column is true or false, never NULL: a NULL organization or
    ancestors column makes a condition NULL, which a WHERE reads as false but
    a column would return as NULL. The constants are true or false already.
    """
    return expression if expression in ("(1=0)", "(1=1)") else f"{expression} IS TRUE"


def _action_pairs(f: ResourceFilter, actions: Mapping[str, object]) -> list[tuple[ActionFilter, str]]:
    """Each of ``actions`` with its filter: an alias is a non-empty string, an action one of ``more_actions``."""
    pairs: list[tuple[ActionFilter, str]] = []
    for name, alias in actions.items():
        if not isinstance(alias, str) or alias == "":
            raise _option(f"actions.{name}", "an action's column alias is required")
        pairs.append((f.action(name), alias))
    return pairs


def _check_tree(given: Collection[str], hierarchy: bool) -> None:
    """``ancestors`` or ``parent`` with a hierarchy, never both: the two ways to match subtrees."""
    if hierarchy:
        if "ancestors" in given:
            raise _option("hierarchy", "columns.ancestors and hierarchy are two ways to match subtrees: give one")
        if "parent" not in given:
            raise ResourceFilterError("missing_column", "columns.parent", "hierarchy walks up from columns.parent")
    elif "parent" in given:
        raise _option("hierarchy", "columns.parent needs the hierarchy table it walks")


def _check_options(
    dialect: object,
    columns: object,
    hierarchy: object,
    actions: object,
    param_start: object,
    expand_lists: object,
    paramstyle: object,
) -> _Options:
    if not isinstance(dialect, str) or dialect not in _DIALECTS:
        raise _option("dialect", "dialect is postgres, mysql or sqlite")

    if not isinstance(columns, Mapping):
        raise _option("columns", "columns are required")
    given: dict[str, str] = {}
    for key, value in columns.items():
        if key not in _COLUMN_KEYS:
            raise _option(f"columns.{key}", f"unknown column {key}")
        if value is not None:
            if not isinstance(value, str) or value == "":
                raise _option(f"columns.{key}", f"columns.{key} is not a column")
            given[key] = value

    tree: dict[str, str] | None = None
    if hierarchy is not None:
        if not isinstance(hierarchy, Mapping):
            raise _option("hierarchy", "hierarchy is not an object")
        for key in hierarchy:
            if key not in _HIERARCHY_KEYS:
                raise _option(f"hierarchy.{key}", f"unknown hierarchy field {key}")
        tree = {}
        for key in _HIERARCHY_KEYS:
            value = hierarchy.get(key)
            if not isinstance(value, str) or value == "":
                raise _option(f"hierarchy.{key}", f"hierarchy.{key} is required")
            tree[key] = value
    _check_tree(given, tree is not None)

    if param_start is not None:
        if dialect != "postgres":
            raise _option("param_start", "param_start numbers Postgres placeholders only")
        if isinstance(param_start, bool) or not isinstance(param_start, int) or param_start < 1:
            raise _option("param_start", "param_start is a whole number from 1")
    if expand_lists is not None:
        if dialect != "postgres":
            raise _option("expand_lists", "expand_lists is for Postgres; MySQL and SQLite always expand")
        if not isinstance(expand_lists, bool):
            raise _option("expand_lists", "expand_lists is a boolean")
    if actions is not None and not isinstance(actions, Mapping):
        raise _option("actions", "actions maps each action to its column alias")

    # Python's own option, after every option the other SDKs share, so theirs are refused in the same order.
    if paramstyle is None:
        if dialect == "postgres":
            # As with dialect, a default would give another driver's placeholders without a word.
            raise _option("paramstyle", "Postgres takes paramstyle numeric ($1, asyncpg) or format (%s, psycopg)")
        paramstyle = "qmark" if dialect == "sqlite" else "format"
    if not isinstance(paramstyle, str) or paramstyle not in _PARAMSTYLES:
        raise _option("paramstyle", "paramstyle is qmark, format or numeric")
    if paramstyle == "numeric" and dialect != "postgres":
        raise _option("paramstyle", "paramstyle numeric ($1) is Postgres's")
    if paramstyle == "qmark" and dialect == "postgres":
        raise _option("paramstyle", "Postgres takes paramstyle numeric ($1, asyncpg) or format (%s, psycopg)")
    if param_start is not None and paramstyle != "numeric":
        raise _option("param_start", "param_start numbers paramstyle numeric's $n placeholders only")

    return _Options(
        dialect=dialect,
        paramstyle=paramstyle,
        columns=given,
        hierarchy=tree,
        actions=actions if actions is not None else {},
        param_start=param_start if isinstance(param_start, int) else 1,
        expand_lists=expand_lists is True,
    )


def _check_columns(f: ActionFilter, columns: Collection[str], tree_type: str | None) -> None:
    """
    The columns ``f`` needs, refused before anything is rendered: a condition
    is never dropped. ``tree_type`` is the hierarchy's type, ``None`` without one.
    """
    c = f.conditions

    def needs(key: str, why: str) -> None:
        if key not in columns:
            raise ResourceFilterError("missing_column", f"columns.{key}", f"{why} needs columns.{key}")

    if f.kind == "none":
        return
    if f.kind == "all":
        if f.suspended_organizations:
            needs("organization", "excluding suspended organizations")
        return
    if c.any_organization:
        needs("organization", "any_organization")
    if c.organizations:
        needs("organization", "organizations")
    if c.subtrees:
        if tree_type is not None:
            for i, e in enumerate(c.subtrees):
                if e["type"] != tree_type:
                    raise ResourceFilterError(
                        "unmapped_type",
                        f"conditions.subtrees[{i}]",
                        f"a {e['type']} subtree is not in the {tree_type} hierarchy",
                    )
        else:
            needs("ancestors", "subtrees")
    if c.resources or any(e.get("include_self") for e in c.subtrees):
        needs("id", "resources")


def _resource_ids(f: ActionFilter) -> list[str]:
    """The ids an ``id`` column matches: the resources', then the subtrees' with ``include_self``, once each."""
    c = f.conditions
    return list(
        dict.fromkeys([*(_plain(e) for e in c.resources), *(_plain(e) for e in c.subtrees if e.get("include_self"))])
    )


class _Builder:
    """
    Writes the SQL, a placeholder per value as it goes. Placeholders are
    written as they are made, never substituted into the text after; with
    ``format`` every name from the caller's options passes :meth:`name`,
    which doubles its ``%``, and the SQL's own text has none.
    """

    def __init__(self, o: _Options) -> None:
        self.params: list[Any] = []
        self._o = o
        self._next = o.param_start
        self._arrays = o.dialect == "postgres" and not o.expand_lists

    def name(self, text: str) -> str:
        """A name from the caller's options as SQL text."""
        return text.replace("%", "%%") if self._o.paramstyle == "format" else text

    def column(self, key: str) -> str:
        return self.name(self._o.columns.get(key, ""))

    def expression(self, f: ActionFilter) -> str:
        suspended = [_plain(e) for e in f.suspended_organizations]
        org = self.column("organization")

        if f.kind == "none":
            return "(1=0)"
        if f.kind == "all":
            return "(1=1)" if not suspended else f"({org} IS NULL OR {self._not_in(org, suspended)})"

        c = f.conditions
        terms: list[str] = []
        if c.any_organization:
            terms.append(
                f"{org} IS NOT NULL" if not suspended else f"({org} IS NOT NULL AND {self._not_in(org, suspended)})"
            )
        if c.organizations:
            terms.append(self._in(org, [_plain(e) for e in c.organizations]))
        if c.subtrees:
            terms.append(
                self._tree(self.column("parent"), [_plain(e) for e in c.subtrees])
                if self._o.hierarchy is not None
                else self._overlap(self.column("ancestors"), [_subtree_value(e) for e in c.subtrees])
            )
        ids = _resource_ids(f)
        if ids:
            terms.append(self._in(self.column("id"), ids))
        return f"({' OR '.join(terms)})" if terms else "(1=0)"

    def _placeholder(self, value: object) -> str:
        self.params.append(value)
        if self._o.paramstyle == "numeric":
            n = self._next
            self._next += 1
            return f"${n}"
        return "%s" if self._o.paramstyle == "format" else "?"

    def _each(self, values: Sequence[str]) -> str:
        return ", ".join([self._placeholder(v) for v in values])

    def _in(self, col: str, values: Sequence[str]) -> str:
        if self._arrays:
            return f"{col} = ANY({self._placeholder(list(values))})"
        return f"{col} IN ({self._each(values)})"

    def _not_in(self, col: str, values: Sequence[str]) -> str:
        if self._arrays:
            return f"NOT ({col} = ANY({self._placeholder(list(values))}))"
        return f"{col} NOT IN ({self._each(values)})"

    def _overlap(self, col: str, values: Sequence[str]) -> str:
        if self._o.dialect == "postgres":
            if self._arrays:
                # One array parameter, typed by the column, so a varchar[]
                # column works as a text[] one does.
                return f"{col} && {self._placeholder(list(values))}"
            # Spelled out, the array is text[], so the column must be text[].
            return f"{col} && ARRAY[{self._each(values)}]::text[]"
        if self._o.dialect == "mysql":
            # A string argument is read as JSON; MariaDB refuses CAST(? AS JSON).
            return f"JSON_OVERLAPS({col}, {self._placeholder(_json_list(values))})"
        # Names from the caller's options, values as placeholders: nothing from the answer enters the text.
        return f"EXISTS (SELECT 1 FROM json_each({col}) WHERE value IN ({self._each(values)}))"  # noqa: S608

    def _tree(self, parent: str, values: Sequence[str]) -> str:
        h = cast("Mapping[str, str]", self._o.hierarchy)
        table, id_, up = self.name(h["table"]), self.name(h["id"]), self.name(h["parent"])
        anchors = self._in(f"t.{id_}", values)
        # Names from the caller's options, values as placeholders: nothing from the answer enters the text.
        seed = f"SELECT t.{id_} FROM {table} t WHERE {anchors}"  # noqa: S608
        step = f"UNION SELECT t.{id_} FROM {table} t JOIN pontive_tree p ON t.{up} = p.id"  # noqa: S608
        return f"{parent} IN (WITH RECURSIVE pontive_tree(id) AS ({seed} {step}) SELECT id FROM pontive_tree)"  # noqa: S608


def _json_list(values: Sequence[str]) -> str:
    """A list as a JSON array's text, byte for byte JavaScript's ``JSON.stringify``, as the other SDKs send it."""
    return json.dumps(list(values), separators=(",", ":"), ensure_ascii=False)


def _option(field: str, message: str) -> ResourceFilterError:
    return ResourceFilterError("invalid_option", field, message)
