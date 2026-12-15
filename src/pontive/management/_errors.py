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
        if res.status_code == 409 and isinstance(body, dict) and isinstance(body.get("error"), dict):
            kind = _CONFLICT_CODE.get(body["error"].get("code"), kind)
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


class PreviewStaleError(ConflictError):
    """
    409 ``preview_stale``: a project's upgrade to b2b was sent with a token that is missing,
    expired or not the current preview's, or whose figures no longer hold. Call
    ``projects.preview_upgrade`` again, show its figures, and upgrade with its token.
    """


class OrganizationLimitExceededError(ConflictError):
    """
    409 ``organization_limit_exceeded``: an instance of the project holds more organizations than
    the workspace's plan allows, which refuses its upgrade to b2b. Change the plan first.
    """


class TenancyModeB2BError(ConflictError):
    """409 ``tenancy_mode_b2b``: the project is already b2b. A project is upgraded once, and never back."""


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


#: A 409's own class by its code: the refusals of a project's upgrade to b2b.
_CONFLICT_CODE: dict[Any, type[APIError]] = {
    "preview_stale": PreviewStaleError,
    "organization_limit_exceeded": OrganizationLimitExceededError,
    "tenancy_mode_b2b": TenancyModeB2BError,
}


class APIConnectionError(PontiveError):
    """A call that got no answer: a network failure or a timeout."""


class CustomerUnresolvedError(PontiveError):
    """
    ``customer_unresolved``: ``from_token`` found no Customer to bill, so
    nothing was sent (pontive-spec 33, *SDK*, *Who pays, by token*). The token
    names no organization (a user in none, a third-party client the instance
    keeps out of organizations, an agent's or a service account's own token
    outside one), or its organization has no Customer. Pass ``customer_id`` to
    ``from_token``, or create the organization's Customer first: the SDK never
    creates one.
    """

    #: Always ``customer_unresolved``.
    code = "customer_unresolved"

    def __init__(self, org_id: str | None) -> None:
        #: The token's organization, when it named one that has no Customer.
        self.org_id = org_id
        super().__init__(
            f"pontive: customer_unresolved: the organization {org_id} has no Customer; create it or pass customer_id"
            if org_id
            else "pontive: customer_unresolved: the token names no organization; pass customer_id"
        )


class UsageDeliveryError(PontiveError):
    """
    Tracked usage events that were not stored. Passed to the client's
    ``on_usage_error`` (else logged), since ``track`` returns before its batch
    is sent. :attr:`code` is an event's rejection by ingest
    (``customer_not_found``, ``duplicate_mismatch``, ``timestamp_too_old``, …),
    the code of a batch refused after its retries (``rate_limit_error``, or
    ``None`` for no answer at all, the cause chained), or ``usage_queue_full``
    when the SDK already holds its limit of unsent events. :attr:`events` are
    the events as built, to store and resend with the same transaction ids.
    """

    def __init__(self, code: str | None, message: str, events: list[Any]) -> None:
        #: Why the events were not stored.
        self.code = code
        #: The events, as they were (or would have been) sent.
        self.events = events
        count = f"{len(events)} usage event{'' if len(events) == 1 else 's'}"
        super().__init__(f"pontive: {count} not stored: {code + ': ' if code else ''}{message}")
