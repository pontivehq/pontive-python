"""
The Pontive management API client.

:class:`Pontive` (sync) and :class:`AsyncPontive` (asyncio) cover the
management API, the authorization host and usage ingestion, generated from
their OpenAPI documents. Objects are plain dicts, typed in
:mod:`pontive.management.types`.

``client.usage`` and ``client.entitlements`` are written by hand: usage,
checks and consumes attributed to a verified token (``from_token``), and
usage sent in batches. So are ``client.transactions.require_and_consume`` and
``require_and_hold``, beside the generated ``authorize``: a paid call's
authorization and its consume, or its hold, in one request, bound to the
:class:`DecisionCall` it pays for. :func:`tool_transaction_id` is a paid MCP
tool call's transaction id, and :func:`session_transaction_id` its fallback
from the MCP session id's hash and the JSON-RPC request id.
:func:`actor_limit_reached` reads the actor limit that refused off any check
or consume, and :func:`metered_limit` a metered feature's limit. A
transaction id billing will not replay raises
:class:`IdempotencyKeyReusedError`, first decided for another call, or
:class:`IdempotencyKeyExhaustedError`, replayed too late or too often.

Agents priced by how many are installed (pontive-spec 57): a subscription's
quantity mode ``agents`` (:data:`QuantityMode`), an organization's
installed-agent limits by source (:data:`AgentLimitSource`), and
:func:`agent_filter_counts` and :func:`agent_limits_reached` over the filter
both count by. An install past a limit raises
:class:`InstalledAgentLimitReachedError`. ``client.billing.catalog.templates``
lists the catalog templates billing renders, such as ``ai_credits_starter``,
reads a version's parameters and billing's record of a template's imports, and
renders one into a catalog document. ``client.billing.catalog.import_`` takes
a template by reference in place of its document; an ``effective_at`` that
would leave a rate series unpriced raises :class:`EffectiveAtBeforeRatesError`.

``client.authz.filter`` asks which rows of a type a subject may act on, for
your own copy of your organizations and resources (pontive-spec 60), and gives
a :class:`ResourceFilter`: ``to_sql`` renders it for Postgres, MySQL or SQLite,
``explain`` says why a row is admitted, and ``pontive.sqlalchemy.to_sqlalchemy``
and ``pontive.django.to_django`` give it for those ORMs. :meth:`ResourceFilter.from_answer`
reads an answer fetched or cached elsewhere. Anything it cannot read or render
raises :class:`ResourceFilterError`.
"""

from ..errors import AuthorizationRefusedError, CallerError, EntitlementRefusedError
from ._agents import AgentDefiner, AgentLimitSource, QuantityMode, agent_filter_counts, agent_limits_reached
from ._authz import AsyncAuthz, Authz, FilterRequest
from ._client import AsyncPontive, Pontive, secret_key_region
from ._core import AsyncPage, AsyncPager, RequestOptions, SyncPage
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
    EffectiveAtBeforeRatesError,
    EntitlementUnavailableError,
    IdempotencyKeyExhaustedError,
    IdempotencyKeyReusedError,
    InstalledAgentLimitReachedError,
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
from ._resource_filter import (
    ActionFilter,
    ExplainRow,
    Explanation,
    ResourceFilter,
    ResourceFilterConditions,
    ResourceFilterEntry,
    ResourceFilterError,
    ResourceFilterErrorCode,
    ResourceFilterKind,
    SqlColumns,
    SqlDialect,
    SqlFragments,
    SqlHierarchy,
    SqlParamstyle,
)
from ._transactions import (
    IDEMPOTENCY_KEY_ARGUMENT,
    AsyncDecisionHold,
    AsyncTransactions,
    DecisionCall,
    DecisionHold,
    DecisionHoldLine,
    SettleErrorHandler,
    SettleLine,
    Transactions,
    decision_response,
    session_transaction_id,
    tool_transaction_id,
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
    "IDEMPOTENCY_KEY_ARGUMENT",
    "APIConnectionError",
    "APIError",
    "ActionFilter",
    "ActorLimitConflictError",
    "ActorLimitFromPlanError",
    "ActorLimitMeasureUnsupportedError",
    "ActorLimitNotAllowedError",
    "ActorLimitNotEditableError",
    "ActorLimitQuotaReachedError",
    "ActorLimitTargetInvalidError",
    "AgentDefiner",
    "AgentLimitSource",
    "AsyncAuthz",
    "AsyncDecisionHold",
    "AsyncEntitlements",
    "AsyncPage",
    "AsyncPager",
    "AsyncPontive",
    "AsyncTokenEntitlements",
    "AsyncTokenUsage",
    "AsyncTransactions",
    "AsyncUsage",
    "Attribution",
    "AuthenticationError",
    "AuthorizationRefusedError",
    "AuthorizationUnavailableError",
    "Authz",
    "BadRequestError",
    "CallerError",
    "ConflictError",
    "ConsumeBusyError",
    "CustomerUnresolvedError",
    "DecisionCall",
    "DecisionHold",
    "DecisionHoldLine",
    "EffectiveAtBeforeRatesError",
    "EntitlementDenialReason",
    "EntitlementRefusedError",
    "EntitlementUnavailableError",
    "Entitlements",
    "ExplainRow",
    "Explanation",
    "FilterRequest",
    "IdempotencyKeyExhaustedError",
    "IdempotencyKeyReusedError",
    "InstalledAgentLimitReachedError",
    "InternalServerError",
    "NotFoundError",
    "OrganizationLimitExceededError",
    "PermissionDeniedError",
    "Pontive",
    "PreconditionFailedError",
    "PreviewStaleError",
    "QuantityMode",
    "RateLimitError",
    "RequestOptions",
    "ResourceFilter",
    "ResourceFilterConditions",
    "ResourceFilterEntry",
    "ResourceFilterError",
    "ResourceFilterErrorCode",
    "ResourceFilterKind",
    "SettleDeliveryError",
    "SettleErrorHandler",
    "SettleLine",
    "SqlColumns",
    "SqlDialect",
    "SqlFragments",
    "SqlHierarchy",
    "SqlParamstyle",
    "SyncPage",
    "TenancyModeB2BError",
    "TokenEntitlements",
    "TokenUsage",
    "Transactions",
    "UnprocessableEntityError",
    "Usage",
    "UsageDeliveryError",
    "actor_limit_reached",
    "agent_filter_counts",
    "agent_limits_reached",
    "decision_response",
    "metered_limit",
    "secret_key_region",
    "session_transaction_id",
    "token_attribution",
    "tool_transaction_id",
]
