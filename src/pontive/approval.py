"""
Agent approvals (pontive-spec 51): what a resource server sends with an
action check, and the digest that binds an approval to the exact call.

The digest is ``sha256:`` and the lowercase hex SHA-256 of the details'
canonical JSON, per RFC 8785 (JCS): object keys sorted by UTF-16 code units,
no whitespace, numbers in ECMAScript form (``2500.0`` is ``2500``, ``1e21`` is
``1e+21``). Every Pontive SDK digests the same call to the same value.
:func:`call_digest`, a paid call's ``call_digest`` (pontive-spec 56 §5.1),
is canonicalized the same way.
"""

from __future__ import annotations

import hashlib
import json
import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from .errors import APPROVAL_REASONS, ApprovalRequest, ApprovalRequiredError, approval_error

__all__ = ["ApprovalContext", "call_digest", "canonical_json", "details_digest"]


@dataclass(frozen=True)
class ApprovalContext:
    """
    Makes a check an **action check** (pontive-spec 51 §6.3): the resource
    server is about to act. Only an action check creates an approval request
    or spends an approval; any other check never does. Every field is
    optional: ``ApprovalContext()`` is an action check with nothing to add.
    """

    #: Shown to the approver, 1 to 200 characters of plain text: "Pay invoice INV-0042, $2,500.00 to Globex".
    summary: str | None = None
    #: :func:`details_digest` of the call's details, which ties a one-call approval to this exact call.
    details_digest: str | None = None
    #: Pins the request to use (``context.approval_request_id``); one that does not match the binding is ignored.
    request_id: str | None = None

    def context(self) -> dict[str, Any]:
        """The check's ``context`` entries: ``approval``, and ``approval_request_id`` when pinned."""
        approval: dict[str, Any] = {}
        if self.summary:
            approval["summary"] = self.summary
        if self.details_digest:
            approval["details_digest"] = self.details_digest
        out: dict[str, Any] = {"approval": approval}
        if self.request_id:
            out["approval_request_id"] = self.request_id
        return out


def _number(value: float) -> str:
    """ECMAScript's Number.prototype.toString, as RFC 8785 §3.2.2.3 requires."""
    if math.isnan(value) or math.isinf(value):
        raise ValueError("canonical JSON has no NaN or Infinity")
    if value == 0:
        return "0"  # -0 too
    sign = "-" if value < 0 else ""
    # repr is the shortest string that round-trips, as ECMAScript's digits are.
    mantissa, _, exp = repr(abs(value)).partition("e")
    whole, _, frac = mantissa.partition(".")
    digits = whole + frac
    significant = digits.lstrip("0")
    # The value is 0.<significant> * 10**n.
    n = len(whole) + (int(exp) if exp else 0) - (len(digits) - len(significant))
    d = significant.rstrip("0")
    k = len(d)
    if k <= n <= 21:
        out = d + "0" * (n - k)
    elif 0 < n <= 21:
        out = f"{d[:n]}.{d[n:]}"
    elif -6 < n <= 0:
        out = "0." + "0" * -n + d
    else:
        e = n - 1
        out = d[0] + (f".{d[1:]}" if k > 1 else "") + f"e{'+' if e >= 0 else '-'}{abs(e)}"
    return sign + out


def _string(value: str) -> str:
    # json's escaping is RFC 8785's: \\b \\f \\n \\r \\t, other controls as \\u00xx, the rest as is.
    return json.dumps(value, ensure_ascii=False)


def _utf16(key: str) -> bytes:
    return key.encode("utf-16-be", "surrogatepass")


def _canonical(value: Any, out: list[str]) -> None:
    if value is None:
        out.append("null")
    elif value is True:
        out.append("true")
    elif value is False:
        out.append("false")
    elif isinstance(value, int):
        # Every JSON number is an IEEE double (I-JSON): 2**60 is 1152921504606847000.
        try:
            out.append(_number(float(value)))
        except OverflowError:
            raise ValueError("canonical JSON: an integer too large for a double") from None
    elif isinstance(value, float):
        out.append(_number(value))
    elif isinstance(value, str):
        out.append(_string(value))
    elif isinstance(value, Mapping):
        keys = list(value)
        if any(not isinstance(k, str) for k in keys):
            raise TypeError("canonical JSON: object keys must be strings")
        out.append("{")
        for i, key in enumerate(sorted(keys, key=_utf16)):
            if i:
                out.append(",")
            out.append(_string(key))
            out.append(":")
            _canonical(value[key], out)
        out.append("}")
    elif isinstance(value, Sequence) and not isinstance(value, (bytes, bytearray)):
        out.append("[")
        for i, item in enumerate(value):
            if i:
                out.append(",")
            _canonical(item, out)
        out.append("]")
    else:
        raise TypeError(f"canonical JSON: {type(value).__name__} is not JSON")


def canonical_json(value: Any) -> str:
    """``value`` as RFC 8785 (JCS) canonical JSON. Raises for what JSON cannot hold (NaN, bytes, non-string keys)."""
    out: list[str] = []
    _canonical(value, out)
    return "".join(out)


def details_digest(details: Any) -> str:
    """
    ``sha256:<hex>`` of the canonical JSON of a call's details: for an MCP
    tool, its arguments. Send it as :attr:`ApprovalContext.details_digest`;
    Pontive sees only the digest, never the details.
    """
    data = canonical_json({} if details is None else details).encode("utf-8")
    return "sha256:" + hashlib.sha256(data).hexdigest()


def call_digest(call: str, arguments: Any = None) -> str:
    """
    A paid call's ``call_digest`` (pontive-spec 56 §5.1, 58 §12 finding 1):
    ``sha256:<hex>`` of the canonical JSON of ``{"call": call, "arguments":
    arguments}``, canonicalized as :func:`details_digest` is. A replay of a
    transaction id must send the same, or billing refuses it
    ``idempotency_key_reused``.

    ``call`` is a tool's name, ``"pay_invoice"``, or a route's method in
    uppercase, a space and its path template from the server's root, each
    path parameter written ``{name}``: ``"POST /v1/invoices/{id}/pay"``.
    ``arguments`` are a tool's arguments as sent, or a route's details: by
    default ``{"path": {name: value}, "query": {name: [values]}}``. None
    digests as ``{}``. Raises ``ValueError`` for an empty ``call``, and as
    :func:`canonical_json` does for what JSON cannot hold.
    """
    if not isinstance(call, str) or not call:
        raise ValueError("pontive: a call digest needs the call: the tool's name, or the route's method and template")
    document = {"call": call, "arguments": {} if arguments is None else arguments}
    return "sha256:" + hashlib.sha256(canonical_json(document).encode("utf-8")).hexdigest()


# --- answers ------------------------------------------------------------------------


def _int(value: Any) -> int | None:
    return int(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else None


def _time(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def approval_request_of(value: Any) -> ApprovalRequest | None:
    """The approval request an answer names, or None."""
    if not isinstance(value, dict) or not isinstance(value.get("id"), str) or not value["id"]:
        return None
    url = value.get("url") or value.get("approval_url")
    status = value.get("status")
    return ApprovalRequest(
        id=value["id"],
        status=status if isinstance(status, str) else "",
        url=url if isinstance(url, str) and url else None,
        expires_at=_time(value.get("expires_at")),
        retry_after=_int(value.get("retry_after")),
        raw=value,
    )


def approval_error_of(answer: Any, permission: str, resource: Any = None) -> ApprovalRequiredError | None:
    """
    The :class:`~pontive.ApprovalRequiredError` an AuthZEN answer stands for:
    ``decision: false`` with an approval reason in its context, an
    :class:`~pontive.ApprovalDeniedError` for a denial or an expiry. None for
    any other answer.
    """
    if not isinstance(answer, dict) or answer.get("decision") is True:
        return None
    context = answer.get("context")
    reason = context.get("reason") if isinstance(context, dict) else None
    if not isinstance(reason, str) or reason not in APPROVAL_REASONS:
        return None
    assert isinstance(context, dict)
    return approval_error(
        reason,
        approval_request_of(context.get("approval_request")),
        retry_after=_int(context.get("retry_after")),
        permission=permission,
        resource=resource,
    )
