"""
The shared call digest vectors (pontive-spec 56 §5.1, 58 §12 finding 1): ``testdata/call-digest-vectors.json``,
byte for byte the same file in pontkit, pontive-go and pontive-python. Each vector's call and arguments digest to
its ``call_digest`` through its canonical text, and a route's request target, served by FastAPI under the route's
template, gives the same call by default.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

from pontive import call_digest, canonical_json
from pontive.fastapi import route_arguments, route_call
from pontive.management import DecisionCall

FILE = Path(__file__).parent / "testdata" / "call-digest-vectors.json"
VECTORS: list[dict[str, Any]] = json.loads(FILE.read_text())["vectors"]


def test_the_file_is_the_shared_one() -> None:
    # Byte for byte pontive-go's transactions/testdata/call-digest-vectors.json at pontivehq/pontive-go 1666323.
    assert hashlib.sha256(FILE.read_bytes()).hexdigest() == (
        "98fa17b0a7bd3113fc8b3c5f3d4167e7af831c3fff18e803b26419fd906dbf39"
    )
    assert any("route" in v for v in VECTORS) and any("route" not in v for v in VECTORS)


@pytest.mark.parametrize("vector", VECTORS, ids=[v["name"] for v in VECTORS])
def test_vector(vector: dict[str, Any]) -> None:
    want = vector["call_digest"]
    assert "sha256:" + hashlib.sha256(vector["canonical"].encode("utf-8")).hexdigest() == want
    arguments = vector["arguments"]
    # The canonical text itself, so a mismatch shows where.
    canonical = canonical_json({"call": vector["call"], "arguments": {} if arguments is None else arguments})
    assert canonical == vector["canonical"]
    assert call_digest(vector["call"], arguments) == want
    assert DecisionCall(vector["call"], arguments).digest() == want
    if "route" in vector:
        check_route(vector)


def check_route(vector: dict[str, Any]) -> None:
    """Serves the route's target under its template, and checks route_call gives the vector's call."""
    route = vector["route"]
    app = FastAPI()
    seen: list[DecisionCall] = []

    async def endpoint(request: Request) -> dict[str, Any]:
        seen.append(route_call(request))
        return route_arguments(request)

    app.add_api_route(route["template"], endpoint, methods=[route["method"]])
    with TestClient(app) as client:
        res = client.request(route["method"], route["target"])
    assert res.status_code == 200, res.text
    assert res.json() == vector["arguments"]
    (call,) = seen
    assert (call.name, call.arguments) == (vector["call"], vector["arguments"])
    assert call.digest() == vector["call_digest"]
