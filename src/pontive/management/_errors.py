"""The management API's refusals, one class per status."""

from __future__ import annotations

from typing import Any

import httpx

from ..errors import PontiveError


class APIError(PontiveError):
    """
    A refusal from the management API: a non-2xx answer, with the API's error
    envelope. Each status has its own subclass (:class:`NotFoundError`,
    :class:`RateLimitError`, …); read :attr:`code` for the precise reason::

        try:
            client.organizations.create_member(org, {"user_id": user})
        except pontive.management.APIError as err:
            if err.code != "seat_limit_reached":
                raise
    """

    def __init__(self, status: int, headers: httpx.Headers, body: Any) -> None:
        env = body.get("error") if isinstance(body, dict) else None
        env = env if isinstance(env, dict) else {}

        def text(key: str) -> str | None:
            v = env.get(key)
            return v if isinstance(v, str) and v else None

        #: The HTTP status.
        self.status = status
        #: The category: validation_error, authentication_error, authorization_error,
        #: not_found, conflict_error, rate_limit_error or internal_error.
        self.type = text("type")
        #: The machine-readable reason, such as ``permission_denied`` or ``seat_limit_reached``.
        self.code = text("code")
        #: The request parameter the error is about, when there is one.
        self.param = text("param")
        #: Documentation about the error, when there is some.
        self.doc_url = text("doc_url")
        details = env.get("details")
        #: Per-field findings, on a refusal that has them.
        self.details: list[dict[str, Any]] = details if isinstance(details, list) else []
        #: The ``X-Request-ID`` the API answered with; quote it to support.
        self.request_id = headers.get("x-request-id")
        #: The response's headers.
        self.headers = headers
        #: The response body: parsed JSON, or text.
        self.body = body
        message = text("message") or f"HTTP {status}"
        super().__init__(
            f"pontive: {status}{' ' + self.code if self.code else ''}: {message}"
            + (f" (request {self.request_id})" if self.request_id else "")
        )

    @staticmethod
    def from_response(res: httpx.Response) -> APIError:
        try:
            body: Any = res.json()
        except ValueError:
            body = res.text
        kind = _STATUS.get(res.status_code, InternalServerError if res.status_code >= 500 else APIError)
        return kind(res.status_code, res.headers, body)


class BadRequestError(APIError):
    """400."""


class AuthenticationError(APIError):
    """401: the credential is missing, wrong, expired or for another API."""


class PermissionDeniedError(APIError):
    """403: the credential may not do this."""


class NotFoundError(APIError):
    """404."""


class ConflictError(APIError):
    """409."""


class PreconditionFailedError(APIError):
    """412: an ``if_match`` that no longer matches."""


class UnprocessableEntityError(APIError):
    """422: the request is understood but invalid; ``details`` says where."""


class RateLimitError(APIError):
    """429: retried automatically first; this is what is left after the retries."""


class InternalServerError(APIError):
    """5xx."""


_STATUS: dict[int, type[APIError]] = {
    400: BadRequestError,
    401: AuthenticationError,
    403: PermissionDeniedError,
    404: NotFoundError,
    409: ConflictError,
    412: PreconditionFailedError,
    422: UnprocessableEntityError,
    429: RateLimitError,
}


class APIConnectionError(PontiveError):
    """A call that got no answer: a network failure or a timeout."""
