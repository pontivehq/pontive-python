"""The management API's refusals, one class per status."""

from __future__ import annotations

import email.utils
import json
import math
import time
from typing import TYPE_CHECKING, Any, cast

import httpx

from ..errors import PontiveError

if TYPE_CHECKING:
    from ._generated.types import OrganizationAgentFilter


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
        env = body.get("error") if isinstance(body, dict) else None
        code = env.get("code") if isinstance(env, dict) else None
        # A code takes its own class only with the status it is documented at.
        by_code = _CODE.get(code) if isinstance(code, str) else None
        if by_code is not None and by_code[0] == res.status_code:
            kind = by_code[1]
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

    def __init__(self, status: int, headers: httpx.Headers, body: Any) -> None:
        super().__init__(status, headers, body)
        #: The seconds the API asked to wait before trying again, from its
        #: ``Retry-After`` header (an HTTP date counted from now); ``None``
        #: when it named none.
        self.retry_after = retry_after_seconds(headers)


class InternalServerError(APIError):
    """5xx."""


# --- actor limits (pontive-spec 39, Error Handling) --------------------------------


class ActorLimitConflictError(ConflictError):
    """
    409 ``actor_limit_conflict``: the Customer already has an actor limit in
    this source for the same target, ``counts`` and measure. Change that one
    instead.
    """


class ActorLimitQuotaReachedError(ConflictError):
    """
    409 ``actor_limit_quota_reached``: the limit would pass a cap: the
    Customer's 100 in its source, the instance's ``limits.actor_limits``, a
    package's 20 or billing settings' 20 defaults.
    """


class ActorLimitFromPlanError(ConflictError):
    """
    409 ``actor_limit_from_plan``: an update or delete through
    ``billing.actor_limits`` of a ``plan`` limit, a default included. A plan
    limit changes by a contract edit (``set_actor_limit``,
    ``unset_actor_limit``) or in billing settings' ``default_actor_limits``.
    """


class ActorLimitNotAllowedError(PermissionDeniedError):
    """
    403 ``actor_limit_not_allowed``: an end customer set a customer-layer limit
    while the package's ``self_service.actor_limits`` is off. A delete is still
    allowed, and the limits already set stay in force.
    """


class ActorLimitNotEditableError(PermissionDeniedError):
    """
    403 ``actor_limit_not_editable``: an end customer changed a ``plan`` or
    ``manual`` limit, or the client updated a ``customer`` one. Only the source
    that set a limit changes it.
    """


class ActorLimitTargetInvalidError(UnprocessableEntityError):
    """
    422 ``actor_limit_target_invalid``: a target the limit's source does not
    take: a named one in a package or a default; in the customer layer one that
    is not the Customer's own member, agent or service account, a named
    ``secret_key`` or ``external`` one, or ``each`` with ``service_account``; or
    ``counts`` on a target that is not a person. :attr:`param` and
    :attr:`details` name the field.
    """


class ActorLimitMeasureUnsupportedError(UnprocessableEntityError):
    """
    422 ``actor_limit_measure_unsupported``: a ``feature`` measure on a feature
    that is not consumable, or a ``pricing_unit`` measure over a product priced
    in the unit by a graduated, volume or package rate, or on a ``max``,
    ``latest`` or ``unique_count`` meter.
    """


# --- installed-agent limits (pontive-spec 57 §6.5) ----------------------------------


class InstalledAgentLimitReachedError(ConflictError):
    """
    409 ``installed_agent_limit_reached``: an install, an organization
    agent's creation or a resume would take the organization past one of its
    installed-agent limits, so nothing was written. :attr:`agents` is that
    limit's agents filter and :attr:`limit` its limit, read off the error's
    ``details``; :func:`~pontive.management.agent_limits_reached` says ahead
    of time which limits an install would pass::

        try:
            client.organizations.create_agent_installation(org, {"agent_id": agent_id})
        except pontive.management.InstalledAgentLimitReachedError as err:
            ...  # err.agents == {"definer": "instance", "keys": ["research"]}, err.limit == 3
    """

    def __init__(self, status: int, headers: httpx.Headers, body: Any) -> None:
        super().__init__(status, headers, body)
        found = {d.get("field"): d.get("message") for d in self.details if isinstance(d, dict)}
        #: The limit's agents filter: ``definer``, with ``keys`` or ``except_keys``; None when not named.
        self.agents: OrganizationAgentFilter | None = _agent_filter(found.get("agents"))
        #: The limit: at most this many distinct agents the filter counts; None when not named.
        self.limit: int | None = _whole(found.get("limit"))


def _agent_filter(text: object) -> OrganizationAgentFilter | None:
    """A detail's agents filter, sent as its JSON."""
    if not isinstance(text, str):
        return None
    try:
        value = json.loads(text)
    except ValueError:
        return None
    return cast("OrganizationAgentFilter", value) if isinstance(value, dict) else None


def _whole(text: object) -> int | None:
    """A detail's whole number, sent as its digits."""
    if not isinstance(text, str):
        return None
    try:
        return int(text)
    except ValueError:
        return None


# --- the catalog import (pontive-spec 34, Catalog templates) -------------------------


class EffectiveAtBeforeRatesError(UnprocessableEntityError):
    """
    422 ``effective_at_before_rates``: the catalog import's ``effective_at``
    would end a rate series on a rate card the instance has while the
    document's first rate of that series starts later, leaving the series
    unpriced in between. For a template that is any ``effective_at`` before the
    first of its version's month on a card priced earlier. :attr:`param` is
    ``effective_at``, and the message names the earliest ``effective_at`` that
    leaves no gap. Refused on a dry run too; a ``create_only`` import is never
    refused so::

        try:
            client.billing.catalog.import_({"template": template, "effective_at": "2026-11-20T00:00:00Z"})
        except pontive.management.EffectiveAtBeforeRatesError as err:
            ...  # str(err) ends "use an effective_at at or after 2026-12-01T00:00:00Z"
    """


# --- replays (pontive-spec 56 §5.5, 58 §12 finding 1) -------------------------------


class IdempotencyKeyReusedError(UnprocessableEntityError):
    """
    422 ``idempotency_key_reused``: the transaction id was first decided for
    another call, by its ``call_digest``, or for another Customer, event type
    or attribution. Nothing was consumed or held. The call must not run; a
    new call needs a new transaction id.
    """


class IdempotencyKeyExhaustedError(UnprocessableEntityError):
    """
    422 ``idempotency_key_exhausted``: a replay of the transaction id more than
    24 hours after its first decision, or past its third replay. Nothing was
    consumed or held. The call must not run; send it again with a new
    transaction id.
    """


class AuthorizationUnavailableError(InternalServerError):
    """
    503 ``authorization_unavailable``: a decision's authorization half got no
    answer, so nothing was decided and billing was not asked (pontive-spec 56
    §5.8). Refused, never allowed: authorization fails closed.
    """


class EntitlementUnavailableError(InternalServerError):
    """
    503 ``entitlement_unavailable``: a decision's authorization half answered
    and billing did not (pontive-spec 56 §5.8). :attr:`details` holds the
    authorization half. ``require_and_consume`` and ``require_and_hold`` apply
    the feature's ``on_unavailable`` first, and raise this only when it does
    not allow the call.
    """


class ConsumeBusyError(RateLimitError):
    """
    429 ``consume_busy``: a consume could not take its lock in time. The client
    already retried it after each ``Retry-After`` with the same transaction id;
    this is what is left after the retries. Try again later with the same
    transaction id, which never consumes twice; :attr:`retry_after` says when.
    """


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


#: A code's own class, and the status it comes with.
_CODE: dict[str, tuple[int, type[APIError]]] = {
    # A project's upgrade to b2b.
    "preview_stale": (409, PreviewStaleError),
    "organization_limit_exceeded": (409, OrganizationLimitExceededError),
    "tenancy_mode_b2b": (409, TenancyModeB2BError),
    # Actor limits and consume.
    "actor_limit_conflict": (409, ActorLimitConflictError),
    "actor_limit_quota_reached": (409, ActorLimitQuotaReachedError),
    "actor_limit_from_plan": (409, ActorLimitFromPlanError),
    "actor_limit_not_allowed": (403, ActorLimitNotAllowedError),
    "actor_limit_not_editable": (403, ActorLimitNotEditableError),
    "actor_limit_target_invalid": (422, ActorLimitTargetInvalidError),
    "actor_limit_measure_unsupported": (422, ActorLimitMeasureUnsupportedError),
    "consume_busy": (429, ConsumeBusyError),
    # A transaction id billing will not replay.
    "idempotency_key_reused": (422, IdempotencyKeyReusedError),
    "idempotency_key_exhausted": (422, IdempotencyKeyExhaustedError),
    # Installed-agent limits.
    "installed_agent_limit_reached": (409, InstalledAgentLimitReachedError),
    # The catalog import.
    "effective_at_before_rates": (422, EffectiveAtBeforeRatesError),
    # Decisions.
    "authorization_unavailable": (503, AuthorizationUnavailableError),
    "entitlement_unavailable": (503, EntitlementUnavailableError),
}


def retry_after_seconds(headers: httpx.Headers | None) -> float | None:
    """
    ``Retry-After`` in seconds: a number of seconds, or an HTTP date counted
    from now; ``None`` when absent or unreadable.
    """
    ra = headers.get("retry-after", "").strip() if headers is not None else ""
    if not ra:
        return None
    try:
        secs = float(ra)
    except ValueError:
        pass
    else:
        return secs if math.isfinite(secs) and secs >= 0 else None
    try:
        at = email.utils.parsedate_to_datetime(ra).timestamp()
    except (TypeError, ValueError):
        return None
    return max(at - time.time(), 0.0)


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


class SettleDeliveryError(PontiveError):
    """
    A hold's settle or release that billing never took (pontive-spec 56 §6.1;
    57 §7.3), or the late write of a call billing did not answer for. Each is
    sent off the response path and retried, keyed by the hold or the
    transaction, until billing answers or the hold expires; this is what is
    left. Passed to the client's ``on_settle_error`` (else logged). An
    unsettled hold expires at its held amounts.

    :attr:`action` is ``settle``, ``release``, ``release_by_transaction`` or
    ``record_only``, the late write's record-only consume of the call or of
    one of its lines; :attr:`code` is billing's refusal (``hold_closed``,
    ``hold_not_found``, ``hold_lines_invalid``, ``module_required``, …), or
    None for no answer, the cause chained.
    """

    def __init__(
        self,
        code: str | None,
        message: str,
        *,
        action: str,
        hold_id: str | None,
        transaction_id: str,
        lines: list[Any] | None = None,
    ) -> None:
        #: Why it was not taken.
        self.code = code
        #: ``settle``, ``release``, ``release_by_transaction`` or ``record_only``.
        self.action = action
        #: The hold, when its id was known.
        self.hold_id = hold_id
        #: The hold's transaction id.
        self.transaction_id = transaction_id
        #: A settle's lines, as they were sent; for ``record_only``, the lines not recorded.
        self.lines = lines or []
        what = f"hold {hold_id}" if hold_id else f"the hold of transaction {transaction_id}"
        super().__init__(f"pontive: {action} of {what} not taken: {code + ': ' if code else ''}{message}")
