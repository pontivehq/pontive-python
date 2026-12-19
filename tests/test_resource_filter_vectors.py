"""
The resource filter corpus (pontive-spec 60 D13, WP4's design): ``testdata/resource-filter-vectors.json``, byte for
byte pontive-conformance's ``test/testdata/resource-filter-vectors.json``, which runs every render on Postgres 16 and
MySQL 8.4, and the copy in pontkit. Every answer parses, every refusal raises its code, every explanation matches,
every render is byte for byte the corpus's (and, with ``paramstyle="format"``, the same with ``%s`` placeholders), and
the SQLite render admits the expected rows of the case's copy in memory.

The corpus's Postgres renders are ``paramstyle="numeric"``'s, its MySQL renders ``"qmark"``'s.
"""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from pathlib import Path
from typing import Any

import pytest

from pontive.management import ResourceFilter, ResourceFilterError, SqlFragments

FILE = Path(__file__).parent / "testdata" / "resource-filter-vectors.json"
RAW = FILE.read_bytes()
CORPUS: dict[str, Any] = json.loads(RAW)
CASES: list[dict[str, Any]] = CORPUS["cases"]
REFUSALS: list[dict[str, Any]] = CORPUS["refusals"]
PIN = "dcdaa0003635b07eec9c095330fe8cc1e736fe790b0d9dc605a579c72c03ba80"

#: The paramstyle each dialect's corpus render is written in.
CORPUS_STYLE = {"postgres": "numeric", "mysql": "qmark", "sqlite": "qmark"}
PLACEHOLDER = {"postgres": re.compile(r"\$\d+"), "mysql": re.compile(r"\?")}


def render_id(c: dict[str, Any], r: dict[str, Any]) -> str:
    start = f" from ${r['param_start']}" if "param_start" in r else ""
    expanded = " expanded" if r.get("expand_lists") else ""
    return f"{c['name']}: {r['dialect']}{start}{expanded}"


RENDERS = [(c, r) for c in CASES for r in c["renders"]]
FORMAT_RENDERS = [(c, r) for c, r in RENDERS if r["dialect"] in PLACEHOLDER]


def to_sql(
    f: ResourceFilter,
    dialect: str,
    options: dict[str, Any],
    render: dict[str, Any] | None = None,
    paramstyle: str | None = None,
) -> SqlFragments:
    """The corpus's options, actions as pairs and render-level param_start and expand_lists, as to_sql takes them."""
    kwargs: dict[str, Any] = {"dialect": dialect, "columns": options["columns"]}
    if "hierarchy" in options:
        kwargs["hierarchy"] = options["hierarchy"]
    if "actions" in options:
        kwargs["actions"] = dict(options["actions"])
    param_start = (render or {}).get("param_start", options.get("param_start"))
    if param_start is not None:
        kwargs["param_start"] = param_start
    if (render or {}).get("expand_lists") or options.get("expand_lists"):
        kwargs["expand_lists"] = True
    style = paramstyle or CORPUS_STYLE.get(dialect)
    if style is not None and not (style == "qmark" and dialect == "sqlite"):
        kwargs["paramstyle"] = style
    return f.to_sql(**kwargs)


def explain_row(row: dict[str, Any]) -> dict[str, Any]:
    return {"id": row["id"], "organization": row["organization"], "ancestors": row["ancestors"]}


def json_column(ancestors: list[str] | None) -> str | None:
    """A row's ancestors as a JSON column holds them: a NULL column is SQL NULL, not JSON null."""
    return None if ancestors is None else json.dumps(ancestors, separators=(",", ":"), ensure_ascii=False)


def test_the_file_is_the_shared_one() -> None:
    # Byte for byte pontive-conformance's test/testdata/resource-filter-vectors.json.
    assert hashlib.sha256(RAW).hexdigest() == PIN
    assert CORPUS["version"] == 1
    assert len(CASES) == 19
    assert len(RENDERS) == 65
    assert len(REFUSALS) == 26
    # A format render is the corpus's with %s placeholders only because the corpus has no % of its own.
    assert not any("%" in r["select"] + r["where"] for _, r in RENDERS)


@pytest.mark.parametrize(("case", "render"), RENDERS, ids=[render_id(c, r) for c, r in RENDERS])
def test_render(case: dict[str, Any], render: dict[str, Any]) -> None:
    f = ResourceFilter.from_answer(case["answer"])
    got = to_sql(f, render["dialect"], case["options"], render)
    assert got == SqlFragments(render["select"], render["where"], render["params"])
    select, where, params = got
    assert (select, where, params) == (render["select"], render["where"], render["params"])


@pytest.mark.parametrize(
    ("case", "render"),
    FORMAT_RENDERS,
    ids=[render_id(c, r) for c, r in FORMAT_RENDERS],
)
def test_render_with_format_placeholders(case: dict[str, Any], render: dict[str, Any]) -> None:
    f = ResourceFilter.from_answer(case["answer"])
    if "param_start" in render:
        # param_start numbers $n placeholders: %s has none to number.
        with pytest.raises(ResourceFilterError) as info:
            to_sql(f, render["dialect"], case["options"], render, paramstyle="format")
        assert (info.value.code, info.value.field) == ("invalid_option", "param_start")
        return
    pattern = PLACEHOLDER[render["dialect"]]
    got = to_sql(f, render["dialect"], case["options"], render, paramstyle="format")
    assert got == SqlFragments(
        pattern.sub("%s", render["select"]), pattern.sub("%s", render["where"]), render["params"]
    )


@pytest.mark.parametrize("case", CASES, ids=[c["name"] for c in CASES])
def test_explain(case: dict[str, Any]) -> None:
    f = ResourceFilter.from_answer(case["answer"])
    for row in case["rows"]:
        assert f.explain(explain_row(row)) == case["expect"]["explain"][row["id"]], row["id"]
    for action, rows in case["expect"].get("explain_actions", {}).items():
        for row in case["rows"]:
            assert f.explain(explain_row(row), action) == rows[row["id"]], f"{action} {row['id']}"


@pytest.mark.parametrize("case", CASES, ids=[c["name"] for c in CASES])
def test_sqlite_admits_the_expected_rows(case: dict[str, Any]) -> None:
    render = next(r for r in case["renders"] if r["dialect"] == "sqlite")
    f = ResourceFilter.from_answer(case["answer"])
    select, where, params = to_sql(f, "sqlite", case["options"])
    assert (select, where, params) == (render["select"], render["where"], render["params"])

    db = sqlite3.connect(":memory:")
    try:
        db.executescript(
            "CREATE TABLE docs (id TEXT, org_id TEXT, ancestor_ids TEXT, parent_id TEXT);"
            "CREATE TABLE folders (id TEXT, parent_id TEXT)"
        )
        db.executemany(
            "INSERT INTO docs VALUES (?, ?, ?, ?)",
            [(r["id"], r["organization"], json_column(r["ancestors"]), r["parent"]) for r in case["rows"]],
        )
        db.executemany("INSERT INTO folders VALUES (?, ?)", [(x["id"], x["parent"]) for x in case.get("folders", [])])
        # The corpus's query, as its header gives it.
        query = f"SELECT d.id{', ' + select if select else ''} FROM docs d WHERE {where}"  # noqa: S608
        cur = db.execute(query, params)
        names = [d[0] for d in cur.description]
        rows = [dict(zip(names, values, strict=True)) for values in cur.fetchall()]
    finally:
        db.close()
    assert sorted(r["id"] for r in rows) == case["expect"]["admitted"]
    for alias, ids in case["expect"].get("flags", {}).items():
        # A flag is true or false, never NULL.
        assert all(r[alias] in (0, 1) for r in rows), (alias, rows)
        assert sorted(r["id"] for r in rows if r[alias] == 1) == ids, alias


@pytest.mark.parametrize("refusal", REFUSALS, ids=[f"{r['name']} ({r['error']})" for r in REFUSALS])
def test_refusal(refusal: dict[str, Any]) -> None:
    def attempt() -> None:
        f = ResourceFilter.from_answer(refusal["answer"])
        if "options" in refusal:
            to_sql(f, refusal["dialect"], refusal["options"])
        if "explain_row" in refusal:
            f.explain(refusal["explain_row"], refusal.get("action"))

    with pytest.raises(ResourceFilterError) as info:
        attempt()
    assert info.value.code == refusal["error"]
    assert str(info.value).startswith("pontive: resource filter: ")
