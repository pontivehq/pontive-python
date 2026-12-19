"""
Pontive SDK for Python.

- :class:`ResourceServer`: protect an API or an MCP server with Pontive access tokens.
- :class:`ServerAuth`: server-side sessions for web apps (sign-in, a sealed session cookie, safe refresh).
- :class:`AuthorizationClient`: permission checks and listings for a verified principal.
- Agent approvals (pontive-spec 51): :class:`ApprovalRequiredError`, :class:`ApprovalContext`,
  :func:`details_digest`, and :class:`CibaClient` for an agent asking a person first.
- :class:`ProviderTokens`: a user's provider token (Google, Slack, …) released to an agent acting for them, or
  to an API's backend, by token exchange (pontive-spec 62), with :class:`InteractionRequiredError` when the
  user must connect, reconnect, grant a scope or have the release approved first.
- :class:`Pontive` and :class:`AsyncPontive`: the management API client (``pontive.management``), with
  ``client.transactions.require_and_consume`` and ``require_and_hold`` for a paid call (pontive-spec 56),
  which sends :func:`call_digest` of the call it pays for.
- :class:`Platform` and :class:`AsyncPlatform`: the platform API client (``pontive.platform``).
- ``pontive.ai``: metered LLM calls through the ``anthropic`` and ``openai`` SDKs, bound per request
  with ``client.ai.from_token(principal).bind(…)`` (pontive-spec 57 §7.3).

Framework adapters: ``pontive.fastapi``, ``pontive.flask``, ``pontive.django``, ``pontive.mcp``; a
resource filter for an ORM: ``pontive.sqlalchemy``, ``pontive.django``.
"""

from ._env import PONTIVE_ENV
from ._management import ClientCredentials, ManagementCredential, management_audience
from ._version import __version__
from .approval import ApprovalContext, call_digest, canonical_json, details_digest
from .authorization import AccessibleResourcePage, AuthorizationClient, CheckDecision, CheckItem, ResourceRef
from .ciba import ApprovalToken, BackchannelAuthorization, CibaClient
from .errors import (
    ApprovalDeniedError,
    ApprovalRequest,
    ApprovalRequiredError,
    ApprovalUnavailableError,
    AuthorizationError,
    AuthorizationRefusedError,
    BearerError,
    CallerError,
    ConfigurationError,
    EntitlementRefusedError,
    InsufficientScopeError,
    InteractionRequiredError,
    JSONRPCBodyError,
    ListingTooLargeError,
    MeteredCallRefusedError,
    PontiveError,
    TokenEndpointError,
    TransactionIdRequiredError,
    UnmeteredCallError,
)
from .http import AuthRequest, AuthResponse
from .management import AsyncPontive, Pontive
from .organization import (
    ORGANIZATION_ERROR_PARAM,
    SWITCH_ORGANIZATION_ROUTE,
    Organization,
    switch_organization_path,
)
from .platform import AsyncPlatform, Platform
from .provider_tokens import PROVIDER_ACCESS_TOKEN_TYPE, ProviderToken, ProviderTokens
from .resource_server import (
    ApiScope,
    ApiScopeTool,
    MetadataFetch,
    Principal,
    PrincipalActor,
    PrincipalKind,
    ResourceServer,
    ThirdPartyClient,
    bearer_token,
)
from .server_auth import (
    ACCESS_COOKIE,
    SESSION_HINT_COOKIE,
    Api,
    ProviderProps,
    RefreshOutcome,
    ServerAuth,
    Session,
    SessionUser,
    is_page_navigation,
)

__all__ = [
    "ACCESS_COOKIE",
    "ORGANIZATION_ERROR_PARAM",
    "PONTIVE_ENV",
    "PROVIDER_ACCESS_TOKEN_TYPE",
    "SESSION_HINT_COOKIE",
    "SWITCH_ORGANIZATION_ROUTE",
    "AccessibleResourcePage",
    "Api",
    "ApiScope",
    "ApiScopeTool",
    "ApprovalContext",
    "ApprovalDeniedError",
    "ApprovalRequest",
    "ApprovalRequiredError",
    "ApprovalToken",
    "ApprovalUnavailableError",
    "AsyncPlatform",
    "AsyncPontive",
    "AuthRequest",
    "AuthResponse",
    "AuthorizationClient",
    "AuthorizationError",
    "AuthorizationRefusedError",
    "BackchannelAuthorization",
    "BearerError",
    "CallerError",
    "CheckDecision",
    "CheckItem",
    "CibaClient",
    "ClientCredentials",
    "ConfigurationError",
    "EntitlementRefusedError",
    "InsufficientScopeError",
    "InteractionRequiredError",
    "JSONRPCBodyError",
    "ListingTooLargeError",
    "ManagementCredential",
    "MetadataFetch",
    "MeteredCallRefusedError",
    "Organization",
    "Platform",
    "Pontive",
    "PontiveError",
    "Principal",
    "PrincipalActor",
    "PrincipalKind",
    "ProviderProps",
    "ProviderToken",
    "ProviderTokens",
    "RefreshOutcome",
    "ResourceRef",
    "ResourceServer",
    "ServerAuth",
    "Session",
    "SessionUser",
    "ThirdPartyClient",
    "TokenEndpointError",
    "TransactionIdRequiredError",
    "UnmeteredCallError",
    "__version__",
    "ai",
    "bearer_token",
    "call_digest",
    "canonical_json",
    "details_digest",
    "is_page_navigation",
    "management_audience",
    "switch_organization_path",
]

# Last: pontive.ai is built on the management client, which is loaded above.
from . import ai
