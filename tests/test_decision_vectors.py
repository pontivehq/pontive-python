"""
The shared decision vectors (pontive-spec 56 §6.1): ``testdata/decision-vectors.json``, copied byte for
byte from pontkit's ``packages/server/src/decisions/testdata``, run against ``require_and_consume`` and
``require_and_hold``, sync and async, with what the HTTP adapters answer and the MCP tool error.
"""

from __future__ import annotations

import dataclasses
import json
import threading
from pathlib import Path
from typing import Any

import httpx
import pytest

from pontive import (
    ApprovalContext,
    ApprovalRequiredError,
    AuthorizationRefusedError,
    EntitlementRefusedError,
    InsufficientScopeError,
    Principal,
    ResourceServer,
    TransactionIdRequiredError,
    details_digest,
)
from pontive.management import (
    APIError,
    AsyncPontive,
    AuthorizationUnavailableError,
    ConsumeBusyError,
    EntitlementUnavailableError,
    Pontive,
    SettleDeliveryError,
    _decisions,
    decision_response,
)
from pontive.mcp import _refusal_text
from tests.issuer import ISSUER, RESOURCE, MockIssuer

FILE = Path(__file__).parent / "testdata" / "decision-vectors.json"
SHARED = json.loads(FILE.read_text())
VECTORS: list[dict[str, Any]] = SHARED["vectors"]
KEY = "pontive_sk_sandbox_us_abcdefghijklmnopqrstuvwxyz012345"

#: Each kind of error the vectors name, as this SDK raises it.
KINDS: dict[str, type[Exception]] = {
    "insufficient_scope": InsufficientScopeError,
    "transaction_id_required": TransactionIdRequiredError,
    "authorization_refused": AuthorizationRefusedError,
    "approval_required": ApprovalRequiredError,
    "approval_denied": ApprovalRequiredError,
    "approval": ApprovalRequiredError,
    "entitlement_refused": EntitlementRefusedError,
    "consume_busy": ConsumeBusyError,
    "authorization_unavailable": AuthorizationUnavailableError,
    "entitlement_unavailable": EntitlementUnavailableError,
    "api_error": APIError,
}


_LATE_CONSUME = "billing does not answer, and the feature was last seen allow: allowed, and the consume is sent with the same transaction_id once billing answers"
_LATE_HOLD = "billing does not answer in hold mode, and every line was last seen allow: allowed with no hold, and the settle holds and settles once billing answers"
_DELEGATED = {
    "subject": {"type": "organization", "id": "org_acme"},
    "actor": {"type": "agent", "id": "agt_research", "instance": "pod-7f3"},
    "on_behalf_of": {"type": "user", "id": "user_alice"},
}


def _recorded(event_id: str) -> dict[str, Any]:
    """A record-only consume's answer: a consume's shape, value and limit null."""
    return {
        "status": 200,
        "body": {
            "object": "entitlement_consumption",
            "allowed": True,
            "reason": None,
            "value": None,
            "limit": None,
            "event_id": event_id,
            "replayed": False,
            "warnings": [],
            "explanation": None,
            "customer_id": "cus_acme",
            "on_unavailable": "allow",
        },
    }


def _record_only(feature: str, transaction_id: str, quantity: str, **rest: Any) -> dict[str, Any]:
    body = {**_DELEGATED, "feature": feature, "transaction_id": transaction_id, "quantity": quantity, **rest}
    return {"method": "POST", "path": "/v1/entitlements/consume", "body": {**body, "record_only": True}}


#: The late write after a billing outage as this SDK sends it, billing's record-only consume
#: (pontive-spec 56 §5.8; billing-svc P162), in place of the two vectors' background, which
#: still describe the interim consume and hold-then-settle that pontkit's a31e255b sends: in
#: consume mode one under the plain transaction_id, and in hold mode one per settled line under
#: {transaction_id}:{n}, the held line's place. The vectors' exchanges and outcomes stand.
LATE_WRITES: dict[str, list[dict[str, Any]]] = {
    _LATE_CONSUME: [
        {
            "request": _record_only(
                "ai_credits", "mcp_s81Hq2:17", "12", event_type="tool_call", properties={"tool": "pay_invoice"}
            ),
            "response": _recorded("usage_01jf8x2k3m4n5p6q7r8s9t0v1w"),
        }
    ],
    _LATE_HOLD: [
        {
            "request": _record_only("llm_input_tokens", "mcp_s81Hq2:18:1", "812"),
            "response": _recorded("usage_01jf8x2k3m4n5p6q7r8s9t0v1e"),
        },
        {
            "request": _record_only("llm_output_tokens", "mcp_s81Hq2:18:2", "301"),
            "response": _recorded("usage_01jf8x2k3m4n5p6q7r8s9t0v1f"),
        },
    ],
}


def background_of(vector: dict[str, Any]) -> list[dict[str, Any]]:
    background: list[dict[str, Any]] = LATE_WRITES.get(vector["name"], vector["background"])
    return background


class Script:
    """The authz host as a vector scripts it: each request answered in turn, its exchanges, then its background."""

    def __init__(self, vector: dict[str, Any]) -> None:
        self.expected: list[dict[str, Any]] = [*vector["exchanges"], *background_of(vector)]
        self.sent: list[dict[str, Any]] = []
        self._lock = threading.Lock()

    def __call__(self, request: httpx.Request) -> httpx.Response:
        with self._lock:
            n = len(self.sent)
            sent: dict[str, Any] = {"method": request.method, "path": request.url.path}
            if request.content:
                sent["body"] = json.loads(request.content)
            self.sent.append(sent)
        if n >= len(self.expected):
            return httpx.Response(500, json={"error": {"code": "unexpected_request"}})
        answer = self.expected[n]["response"]
        return httpx.Response(answer["status"], json=answer.get("body"), headers=answer.get("headers") or {})

    def check(self) -> None:
        assert self.sent == [exchange["request"] for exchange in self.expected]


def payer_key(payer: dict[str, Any]) -> str:
    if "customer_id" in payer:
        return f"customer:{payer['customer_id']}"
    subject = payer["subject"]
    assert subject["type"] == "organization"
    return f"organization:{subject['id']}"


def principal_for(issuer: MockIssuer, name: str) -> Principal:
    """The principal the resource-server middleware verifies from the vector's claims, carrying its token."""
    shared = SHARED["principals"][name]
    rs = ResourceServer(issuer=ISSUER, resource=RESOURCE, **issuer.clients())
    verified = rs.verify_token(issuer.access_token(**shared["claims"]))
    return dataclasses.replace(verified, token=shared["token"])


def arguments(vector: dict[str, Any]) -> dict[str, Any]:
    """The vector's options as this SDK's keyword arguments."""
    options = dict(vector["options"])
    kwargs: dict[str, Any] = {"transaction_id": options.pop("transaction_id", None)}
    approval = options.pop("approval", None)
    if approval is not None:
        digest = details_digest(approval["details"]) if "details" in approval else None
        kwargs["approval"] = ApprovalContext(summary=approval.get("summary"), details_digest=digest)
    if "deadline_seconds" in options:
        kwargs["deadline"] = options.pop("deadline_seconds")
    kwargs.update(options)
    return kwargs


def feature_of(vector: dict[str, Any]) -> str | None:
    options = vector["options"]
    feature: str | None = options.get("feature") or (options.get("lines") or [{}])[0].get("feature")
    return feature


def answer_of(vector: dict[str, Any]) -> Any:
    expected = vector["returns"]
    return vector["exchanges"][-1]["response"]["body"] if expected == "answer" else expected


def check_error(vector: dict[str, Any], err: Exception) -> None:
    want = vector["error"]
    kind = KINDS[want["kind"]]
    assert isinstance(err, kind), f"{type(err).__name__} is not {kind.__name__}"
    if want["kind"] == "api_error":
        assert not isinstance(err, tuple(k for k in KINDS.values() if k is not APIError))
    if isinstance(err, InsufficientScopeError):
        assert err.scopes == want["scopes"]
    if isinstance(err, (AuthorizationRefusedError, EntitlementRefusedError)) or (
        isinstance(err, ApprovalRequiredError) and "refused_by" in want
    ):
        assert err.reason == want["reason"]
        decision = err.decision
        assert decision is not None and decision["refused_by"] == want["refused_by"]
        assert "explanation" not in decision
    if isinstance(err, AuthorizationRefusedError):
        assert err.refused_side == want["refused_side"]
    if isinstance(err, ApprovalRequiredError):
        assert err.request_id == want.get("approval_request_id")
        assert err.approval_url == want.get("approval_url")
        assert err.retry_after == want.get("retry_after")
    if isinstance(err, EntitlementRefusedError):
        assert err.limit == want["limit"]
    if isinstance(err, APIError):
        assert (err.status, err.code) == (want["status"], want["code"])
    if isinstance(err, ConsumeBusyError):
        assert err.retry_after == want["retry_after"]

    http = vector.get("http")
    answered = decision_response(err)
    if http is None:
        assert answered is None
    else:
        assert answered is not None and answered.status == http["status"]
        body = answered.json()
        error = body["error"]
        assert (error if isinstance(error, str) else error["code"]) == http["code"]
        for name, value in (http.get("headers") or {}).items():
            assert answered.header(name) == value
        if "limit" in http:
            assert error.get("limit") == http["limit"]

    if "tool_error" in vector:
        assert _refusal_text("pay_invoice", err, feature_of(vector)) == vector["tool_error"]


def check_after(vector: dict[str, Any], client: Pontive | AsyncPontive, script: Script) -> None:
    script.check()
    memory = client.decisions._on_unavailable
    for entry in vector.get("remembers") or []:
        for feature, value in entry["on_unavailable"].items():
            assert memory.get(payer_key(entry["payer"]), feature) == value


def check_returned(vector: dict[str, Any], returned: Any, handle: Any) -> None:
    assert vector["error"] is None, f"returned, and the vector raises {vector['error']['kind']}"
    assert returned == answer_of(vector)
    if handle is not None:
        assert handle.hold_id == vector["hold_id"]


def check_outcome(
    vector: dict[str, Any],
    raised: Exception | None,
    client: Pontive | AsyncPontive,
    script: Script,
    failures: list[SettleDeliveryError],
) -> None:
    if raised is not None:
        assert vector["error"] is not None, f"raised {raised!r}"
        check_error(vector, raised)
    check_after(vector, client, script)
    assert failures == []


def seed(vector: dict[str, Any], client: Pontive | AsyncPontive) -> None:
    for entry in vector.get("remembered") or []:
        for feature, value in entry["on_unavailable"].items():
            client.decisions._on_unavailable.put(payer_key(entry["payer"]), feature, value)


@pytest.fixture(autouse=True)
def _isolated() -> Any:
    _decisions._live.clear()
    yield
    _decisions._live.clear()


def test_the_late_writes_replaced_are_the_vectors() -> None:
    names = {vector["name"] for vector in VECTORS}
    assert set(LATE_WRITES) <= names


def test_the_file_is_the_shared_one() -> None:
    # Byte for byte: git's blob id of pontkit's file at revotech-group/pontkit a31e255b.
    import hashlib

    data = FILE.read_bytes()
    blob = hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()  # noqa: S324 - git's object id
    assert blob == "acebd7d884c77d69f972c714f902a76cd6bbf03d"
    assert set(SHARED["kinds"]) == set(KINDS)


@pytest.mark.parametrize("vector", VECTORS, ids=[v["name"] for v in VECTORS])
def test_vector(issuer: MockIssuer, vector: dict[str, Any]) -> None:
    script = Script(vector)
    failures: list[SettleDeliveryError] = []
    client = Pontive(
        secret_key=KEY,
        management_url="https://api.test.example",
        env={},
        http_client=httpx.Client(transport=httpx.MockTransport(script)),
        on_settle_error=failures.append,
    )
    client._core.config.sleep = lambda seconds: None
    seed(vector, client)
    principal = principal_for(issuer, vector["principal"])
    raised: Exception | None = None
    handle = None
    try:
        if vector["call"] == "require_and_consume":
            returned: Any = client.decisions.require_and_consume(principal, **arguments(vector))
        else:
            handle = client.decisions.require_and_hold(principal, **arguments(vector))
            returned = handle.decision
    except Exception as err:  # the vector says what is raised
        raised = err
    if raised is None:
        check_returned(vector, returned, handle)
        then = vector.get("then") or {}
        if handle is not None and "settle" in then:
            handle.settle(then["settle"])
        if handle is not None and then.get("release"):
            handle.release()
    client.close()
    check_outcome(vector, raised, client, script, failures)


@pytest.mark.parametrize("vector", VECTORS, ids=[v["name"] for v in VECTORS])
async def test_vector_async(issuer: MockIssuer, vector: dict[str, Any]) -> None:
    script = Script(vector)
    failures: list[SettleDeliveryError] = []
    client = AsyncPontive(
        secret_key=KEY,
        management_url="https://api.test.example",
        env={},
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(script)),
        on_settle_error=failures.append,
    )

    async def no_wait(seconds: float) -> None:
        return None

    client._core.config.async_sleep = no_wait
    seed(vector, client)
    principal = principal_for(issuer, vector["principal"])
    raised: Exception | None = None
    handle = None
    try:
        if vector["call"] == "require_and_consume":
            returned: Any = await client.decisions.require_and_consume(principal, **arguments(vector))
        else:
            handle = await client.decisions.require_and_hold(principal, **arguments(vector))
            returned = handle.decision
    except Exception as err:  # the vector says what is raised
        raised = err
    if raised is None:
        check_returned(vector, returned, handle)
        then = vector.get("then") or {}
        if handle is not None and "settle" in then:
            await handle.settle(then["settle"])
        if handle is not None and then.get("release"):
            await handle.release()
    await client.close()
    check_outcome(vector, raised, client, script, failures)
