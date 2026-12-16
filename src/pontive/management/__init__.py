"""
The Pontive management API client.

:class:`Pontive` (sync) and :class:`AsyncPontive` (asyncio) cover the
management API, the authorization host and usage ingestion, generated from
their OpenAPI documents. Objects are plain dicts, typed in
:mod:`pontive.management.types`.

``client.usage`` and ``client.entitlements`` are written by hand: usage,
checks and consumes attributed to a verified token (``from_token``), and
usage sent in batches. So are ``client.decisions.require_and_consume`` and
``require_and_hold``, beside the generated ``decide``: a paid call's
authorization and its consume, or its hold, in one request.
:func:`actor_limit_reached` reads the actor limit that refused off any check
or consume, and :func:`metered_limit` a metered feature's limit.
"""

from ..errors import AuthorizationRefusedError, EntitlementRefusedError
from ._client import AsyncPontive, Pontive, secret_key_region
from ._core import AsyncPage, AsyncPager, RequestOptions, SyncPage
from ._decisions import (
    AsyncDecisionHold,
    AsyncDecisions,
    DecisionHold,
    DecisionHoldLine,
    Decisions,
    SettleErrorHandler,
    SettleLine,
    decision_response,
)
from ._errors import (
    ActorLimitConflictError,
    ActorLimitFromPlanError,
    ActorLimitMeasureUnsupportedError,
    ActorLimitNotAllowedError,
    ActorLimitNotEditableError,
    ActorLimitQuotaReachedError,
    ActorLimitTargetInvalidError,
    APIConnectionError,
    APIError,
    AuthenticationError,
    AuthorizationUnavailableError,
    BadRequestError,
    ConflictError,
    ConsumeBusyError,
    CustomerUnresolvedError,
    EntitlementUnavailableError,
    InternalServerError,
    NotFoundError,
    OrganizationLimitExceededError,
    PermissionDeniedError,
    PreconditionFailedError,
    PreviewStaleError,
    RateLimitError,
    SettleDeliveryError,
    TenancyModeB2BError,
    UnprocessableEntityError,
    UsageDeliveryError,
)
from ._usage import (
    AsyncEntitlements,
    AsyncTokenEntitlements,
    AsyncTokenUsage,
    AsyncUsage,
    Attribution,
    EntitlementDenialReason,
    Entitlements,
    TokenEntitlements,
    TokenUsage,
    Usage,
    actor_limit_reached,
    metered_limit,
    token_attribution,
)

__all__ = [
    "APIConnectionError",
    "APIError",
    "ActorLimitConflictError",
    "ActorLimitFromPlanError",
    "ActorLimitMeasureUnsupportedError",
    "ActorLimitNotAllowedError",
    "ActorLimitNotEditableError",
    "ActorLimitQuotaReachedError",
    "ActorLimitTargetInvalidError",
    "AsyncDecisionHold",
    "AsyncDecisions",
    "AsyncEntitlements",
    "AsyncPage",
    "AsyncPager",
    "AsyncPontive",
    "AsyncTokenEntitlements",
    "AsyncTokenUsage",
    "AsyncUsage",
    "Attribution",
    "AuthenticationError",
    "AuthorizationRefusedError",
    "AuthorizationUnavailableError",
    "BadRequestError",
    "ConflictError",
    "ConsumeBusyError",
    "CustomerUnresolvedError",
    "DecisionHold",
    "DecisionHoldLine",
    "Decisions",
    "EntitlementDenialReason",
    "EntitlementRefusedError",
    "EntitlementUnavailableError",
    "Entitlements",
    "InternalServerError",
    "NotFoundError",
    "OrganizationLimitExceededError",
    "PermissionDeniedError",
    "Pontive",
    "PreconditionFailedError",
    "PreviewStaleError",
    "RateLimitError",
    "RequestOptions",
    "SettleDeliveryError",
    "SettleErrorHandler",
    "SettleLine",
    "SyncPage",
    "TenancyModeB2BError",
    "TokenEntitlements",
    "TokenUsage",
    "UnprocessableEntityError",
    "Usage",
    "UsageDeliveryError",
    "actor_limit_reached",
    "decision_response",
    "metered_limit",
    "secret_key_region",
    "token_attribution",
]
