"""Every exception the SDK raises on purpose."""

from __future__ import annotations

import json
from typing import Literal

from .http import AuthResponse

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
