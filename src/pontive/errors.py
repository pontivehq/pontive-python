"""Every exception the SDK raises on purpose."""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from typing import TYPE_CHECKING, Any, Literal

from .http import AuthResponse

if TYPE_CHECKING:
    from .authorization import ResourceRef

BearerErrorCode = Literal["invalid_token", "insufficient_scope", "insufficient_permission"]


class PontiveError(Exception):
    """The base of every error this package raises on purpose."""


class ConfigurationError(PontiveError, ValueError):
    """The SDK was configured in a way that cannot work: a missing issuer, a short session secret."""


class BearerError(PontiveError):
    """
    Why a request was refused: a ``401`` (no token, or one that failed) or a
    ``403`` (a valid token without a scope, role or permission the route
    needs). :meth:`to_response` is the answer to send.
    """

    def __init__(
        self,
        status: Literal[401, 403],
        code: BearerErrorCode | None,
        www_authenticate: str,
        description: str,
    ) -> None:
        super().__init__(description)
        self.status: Literal[401, 403] = status
        #: Absent when no token was sent (RFC 6750 §3.1).
        self.code: BearerErrorCode | None = code
        #: The ``WWW-Authenticate`` header value.
        self.www_authenticate = www_authenticate
        self.description = description

    def body(self) -> dict[str, str]:
        return {"error": self.code or "unauthorized", "error_description": self.description}

    def headers(self) -> dict[str, str]:
        return {"www-authenticate": self.www_authenticate, "cache-control": "no-store"}

    def to_response(self) -> AuthResponse:
        return AuthResponse(
            self.status,
            [("content-type", "application/json"), *self.headers().items()],
            json.dumps(self.body()).encode(),
        )


class TokenEndpointError(PontiveError):
    """An error from the token endpoint, carrying its OAuth error code."""

    def __init__(self, status: int, code: str, description: str) -> None:
        super().__init__(f"token endpoint {status} {code}: {description}")
        self.status = status
        self.code = code
        self.description = description


class AuthorizationError(PontiveError):
    """
    A refused authorization request. ``code`` tells "authenticate again"
    (``invalid_token``) from a configuration problem (``403``: the credential
    lacks ``sys:authz:check``) and from a bad request
    (``delegated_permission_required``). A denied check is not an error: it is
    ``False``.
    """

    def __init__(self, status: int, code: str | None, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.code = code


class ListingTooLargeError(PontiveError):
    """A listing that reaches more resources than ``filter_accessible`` will page through."""

    def __init__(self, resource_type: str, max_listed: int) -> None:
        super().__init__(
            f"filter_accessible: the principal reaches more than {max_listed} {resource_type} resources; "
            "filter fewer candidates, or pass threshold=math.inf to check them by batch"
        )
        self.resource_type = resource_type
        self.max_listed = max_listed


#: The reasons a check answers ``decision: false`` for approval (pontive-spec 51 §7.1, §13, §14).
APPROVAL_REASONS = frozenset(
    {
        "approval_required",
        "approval_denied",
        "approval_expired",
        "approval_queue_full",
        "approval_rate_limited",
        "approval_limit_reached",
    }
)


@dataclass(frozen=True)
class ApprovalRequest:
    """
    The approval request a check's answer names (pontive-spec 51 §7.1): its
    ``id`` (``apr_…``), ``status``, the hosted page's ``url`` where a person
    approves it, when it stops waiting, and how long to wait before retrying.
    """

    id: str
    #: ``pending``, ``approved``, ``used``, ``denied``, ``expired`` or ``canceled``.
    status: str
    #: The hosted ``/approve`` page.
    url: str | None = None
    #: When a pending request expires.
    expires_at: datetime | None = None
    #: Seconds to wait before retrying.
    retry_after: int | None = None
    #: Every field the answer carried.
    raw: Mapping[str, Any] = field(default_factory=dict, repr=False, compare=False)


class ApprovalRequiredError(PontiveError):
    """
    The action needs a person's approval first (pontive-spec 51 §7): the
    check would allow it, and an approval rule holds it until someone
    approves. ``reason`` is the check's: ``approval_required`` while waiting,
    ``approval_denied`` or ``approval_expired`` once the request ended (a
    retry asks again), or a limit (``approval_queue_full``,
    ``approval_rate_limited``, ``approval_limit_reached``).

    :attr:`request` is the approval request when the answer named one: send
    its :attr:`approval_url` to the caller and retry after
    :attr:`retry_after`. :meth:`to_response` is the ``403`` an HTTP API
    answers (§7.2).
    """

    def __init__(
        self,
        reason: str = "approval_required",
        request: ApprovalRequest | None = None,
        *,
        retry_after: int | None = None,
        permission: str | None = None,
        resource: ResourceRef | None = None,
        message: str | None = None,
    ) -> None:
        self.reason = reason
        self.request = request
        #: Seconds to wait before retrying: the request's, else the answer's.
        self.retry_after = retry_after if retry_after is not None else (request.retry_after if request else None)
        #: The permission (or scope) checked.
        self.permission = permission
        #: The resource checked, when there was one.
        self.resource = resource
        super().__init__(message or self._message())

    def _message(self) -> str:
        what = f" for {self.permission}" if self.permission else ""
        where = f": approve at {self.approval_url}" if self.approval_url else ""
        return f"{self.reason.replace('_', ' ')}{what}{where}"

    @property
    def code(self) -> str:
        return self.reason

    @property
    def request_id(self) -> str | None:
        return self.request.id if self.request else None

    @property
    def approval_url(self) -> str | None:
        return self.request.url if self.request else None

    @property
    def expires_at(self) -> datetime | None:
        return self.request.expires_at if self.request else None

    def body(self) -> dict[str, Any]:
        """The ``403`` body: ``{"error": {"code", "approval_request_id", "approval_url", "retry_after"}}``."""
        err: dict[str, Any] = {"code": self.reason}
        if self.request_id:
            err["approval_request_id"] = self.request_id
        if self.approval_url:
            err["approval_url"] = self.approval_url
        if self.retry_after is not None:
            err["retry_after"] = self.retry_after
        return {"error": err}

    def headers(self) -> dict[str, str]:
        headers = {"cache-control": "no-store"}
        if self.retry_after is not None:
            headers["retry-after"] = str(self.retry_after)
        return headers

    def to_response(self) -> AuthResponse:
        return AuthResponse(
            403,
            [("content-type", "application/json"), *self.headers().items()],
            json.dumps(self.body()).encode(),
        )


class ApprovalUnavailableError(ApprovalRequiredError):
    """
    A gated action this server cannot ask Pontive about: it has no secret key
    (or authorization client) to make the action check with, or no API id for
    a tool gate. Refused, never allowed: failing open would make the rule
    optional (pontive-spec 51 §10.2).
    """

    def __init__(self, message: str, *, permission: str | None = None) -> None:
        super().__init__("approval_unavailable", permission=permission, message=message)
