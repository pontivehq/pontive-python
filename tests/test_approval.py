from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

import pytest

from pontive import (
    ApprovalContext,
    ApprovalRequest,
    ApprovalRequiredError,
    ApprovalUnavailableError,
    canonical_json,
    details_digest,
)
from pontive.approval import approval_error_of

# pontive-spec 51 §6.2, "The digest format": shared by every SDK's tests.
VECTORS = [
    ("{}", "{}", "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"),
    (
        '{"path":"src/app.ts","content":"hi"}',
        '{"content":"hi","path":"src/app.ts"}',
        "sha256:9ce8541564051a5ff6ff293af87d70b179ba97462110a2d338ebf08aa6610ef1",
    ),
    (
        '{"invoice":"INV-0042","amount":2500.0,"currency":"AUD"}',
        '{"amount":2500,"currency":"AUD","invoice":"INV-0042"}',
        "sha256:1051a3b271461a58566f44778b7e1ccdb4d859bafa5aae5966b1d27de8f8a414",
    ),
    (
        '{"b":[3,{"z":true,"a":null}],"a":"é😀","n":-0.5,"big":1e21,"x":1.0}',
        '{"a":"é😀","b":[3,{"a":null,"z":true}],"big":1e+21,"n":-0.5,"x":1}',
        "sha256:0f4c60a0d1fbb61947e4c0627a9159099b794db4d109d2e40251a704037e8af0",
    ),
    (
        '{"é":1,"e":2,"Z":3}',
        '{"Z":3,"e":2,"é":1}',
        "sha256:296eddcfab96cda8a8310adbc82430c08592083c6fcc7f74873df6ce62b35e2f",
    ),
]


class TestDigest:
    @pytest.mark.parametrize(("arguments", "canonical", "digest"), VECTORS)
    def test_shared_vectors(self, arguments: str, canonical: str, digest: str) -> None:
        parsed = json.loads(arguments)
        assert canonical_json(parsed) == canonical
        assert details_digest(parsed) == digest

    def test_python_values_digest_as_their_json(self) -> None:
        # The same call built in Python, not parsed: ints and floats alike, tuples as arrays.
        assert details_digest({"invoice": "INV-0042", "amount": 2500, "currency": "AUD"}) == VECTORS[2][2]
        assert details_digest(None) == VECTORS[0][2]

    @pytest.mark.parametrize(
        ("value", "text"),
        [
            (0.0, "0"),
            (-0.0, "0"),
            (1.0, "1"),
            (-0.5, "-0.5"),
            (2500.0, "2500"),
            (0.1, "0.1"),
            (1e-6, "0.000001"),
            (1e-7, "1e-7"),
            (1.5e-7, "1.5e-7"),
            (123456789012345680000.0, "123456789012345680000"),
            (1e21, "1e+21"),
            (1e23, "1e+23"),
            (333333333.33333329, "333333333.3333333"),
            (5e-324, "5e-324"),
            (1.7976931348623157e308, "1.7976931348623157e+308"),
            (2**60, "1152921504606847000"),
            (9007199254740993, "9007199254740992"),
            (True, "true"),
            (None, "null"),
        ],
    )
    def test_numbers_in_ecmascript_form(self, value: Any, text: str) -> None:
        assert canonical_json(value) == text

    def test_strings_and_key_order(self) -> None:
        # UTF-16 code units: U+FB33 (one unit) sorts after U+1F600 (a surrogate pair, 0xD83D first).
        heb, smile, ls = chr(0xFB33), chr(0x1F600), chr(0x2028)
        assert canonical_json({heb: 1, smile: 2}) == f'{{"{smile}":2,"{heb}":1}}'
        assert canonical_json('a\u0007\n"\\/' + ls) == '"a\\u0007\\n\\"\\\\/' + ls + '"'
        assert canonical_json([1, (2, "x")]) == '[1,[2,"x"]]'

    @pytest.mark.parametrize("bad", [float("nan"), float("inf"), {1: "a"}, b"x", object(), 10**400])
    def test_refuses_what_json_cannot_hold(self, bad: Any) -> None:
        with pytest.raises((ValueError, TypeError)):
            canonical_json(bad)


class TestContext:
    def test_action_check_context(self) -> None:
        assert ApprovalContext().context() == {"approval": {}}
        ctx = ApprovalContext(summary="Pay", details_digest="sha256:ab", request_id="apr_1")
        assert ctx.context() == {
            "approval": {"summary": "Pay", "details_digest": "sha256:ab"},
            "approval_request_id": "apr_1",
        }


class TestError:
    ANSWER: dict[str, Any] = {
        "decision": False,
        "context": {
            "reason": "approval_required",
            "approval_request": {
                "id": "apr_1",
                "status": "pending",
                "url": "https://auth.acme.com/approve?approval_request=apr_1",
                "expires_at": "2026-12-09T05:10:00Z",
                "retry_after": 5,
            },
        },
    }

    def test_parses_the_answer(self) -> None:
        err = approval_error_of(self.ANSWER, "invoice_pay")
        assert err is not None
        assert (err.reason, err.code, err.request_id, err.retry_after) == (
            "approval_required",
            "approval_required",
            "apr_1",
            5,
        )
        assert err.approval_url == "https://auth.acme.com/approve?approval_request=apr_1"
        assert err.expires_at == datetime(2026, 12, 9, 5, 10, tzinfo=timezone.utc)
        assert err.request is not None and err.request.status == "pending"
        assert err.permission == "invoice_pay"
        assert "approve at https://auth.acme.com" in str(err)

    def test_other_answers(self) -> None:
        assert approval_error_of({"decision": True}, "p") is None
        assert approval_error_of({"decision": False}, "p") is None
        assert approval_error_of({"decision": False, "context": {"reason": "no_role"}}, "p") is None
        limited = approval_error_of(
            {"decision": False, "context": {"reason": "approval_rate_limited", "retry_after": 60}}, "p"
        )
        assert limited is not None and limited.request is None and limited.retry_after == 60
        denied = approval_error_of(
            {"decision": False, "context": {"reason": "approval_denied", "approval_request": {"id": "apr_2"}}}, "p"
        )
        assert denied is not None and denied.reason == "approval_denied" and denied.request_id == "apr_2"

    def test_http_answer(self) -> None:
        err = ApprovalRequiredError(
            request=ApprovalRequest("apr_1", "pending", "https://auth.acme.com/approve?approval_request=apr_1", None, 5)
        )
        res = err.to_response()
        assert res.status == 403
        headers = dict(res.headers)
        assert headers["retry-after"] == "5" and headers["cache-control"] == "no-store"
        assert json.loads(res.body) == {
            "error": {
                "code": "approval_required",
                "approval_request_id": "apr_1",
                "approval_url": "https://auth.acme.com/approve?approval_request=apr_1",
                "retry_after": 5,
            }
        }
        unavailable = ApprovalUnavailableError("no key")
        assert isinstance(unavailable, ApprovalRequiredError)
        assert json.loads(unavailable.to_response().body) == {"error": {"code": "approval_unavailable"}}
