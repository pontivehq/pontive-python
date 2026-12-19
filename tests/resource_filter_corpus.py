"""
The resource filter corpus as the ORM adapters' tests read it
(``testdata/resource-filter-vectors.json``, pinned by
``test_resource_filter_vectors.py``), and the databases they run it on:
SQLite always; Postgres and MySQL with ``RESOURCE_FILTERS=1``, at
``POSTGRES_URL`` and ``MYSQL_URL`` (``postgresql://user:password@host:port/db``,
``mysql://user:password@host:port/db``), as pontive-conformance runs them.
"""

from __future__ import annotations

import json
import os
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

FILE = Path(__file__).parent / "testdata" / "resource-filter-vectors.json"
CORPUS: dict[str, Any] = json.loads(FILE.read_bytes())
CASES: list[dict[str, Any]] = CORPUS["cases"]

#: The refusals an adapter can meet: those of the options it shares with to_sql, on a dialect it renders.
ADAPTER_REFUSALS: list[dict[str, Any]] = [
    r
    for r in CORPUS["refusals"]
    if "options" in r
    and r["dialect"] in ("postgres", "mysql", "sqlite")
    and set(r["options"]) <= {"columns", "hierarchy", "actions"}
]

ENABLED = os.environ.get("RESOURCE_FILTERS") == "1"
POSTGRES_URL = os.environ.get("POSTGRES_URL", "") if ENABLED else ""
MYSQL_URL = os.environ.get("MYSQL_URL", "") if ENABLED else ""
if ENABLED and not (POSTGRES_URL and MYSQL_URL):
    raise RuntimeError("RESOURCE_FILTERS=1 runs on Postgres and MySQL: set POSTGRES_URL and MYSQL_URL")


def case_id(case: Mapping[str, Any]) -> str:
    return str(case["name"])


def field(expression: str) -> str:
    """A corpus column (``d.org_id``) as a field of the copy's model (``org_id``)."""
    return expression.split(".", 1)[1]


def actions(options: Mapping[str, Any]) -> dict[str, str]:
    """The corpus's ``[action, alias]`` pairs as an adapter's ``actions``, in order."""
    return {action: alias for action, alias in options.get("actions", [])}


def assert_outcome(case: Mapping[str, Any], aliases: Sequence[str], rows: Sequence[Mapping[str, Any]]) -> None:
    """The rows admitted, and per flag the admitted rows whose flag is true; every flag a bool, never NULL."""
    for row in rows:
        for alias in aliases:
            assert type(row[alias]) is bool, f"{row['id']}'s {alias} is {row[alias]!r}, not True or False"
    assert sorted(row["id"] for row in rows) == sorted(case["expect"]["admitted"])
    for alias in aliases:
        got = sorted(row["id"] for row in rows if row[alias])
        assert got == sorted(case["expect"]["flags"][alias]), alias
