"""
Pontive SDK for Python.

- :class:`ResourceServer`: protect an API or an MCP server with Pontive access tokens.
- :class:`ServerAuth`: server-side sessions for web apps (sign-in, a sealed session cookie, safe refresh).
- :class:`AuthorizationClient`: permission checks and listings for a verified principal.
- :class:`Pontive` and :class:`AsyncPontive`: the management API client (``pontive.management``).
- :class:`Platform` and :class:`AsyncPlatform`: the platform API client (``pontive.platform``).

Framework adapters: ``pontive.fastapi``, ``pontive.flask``, ``pontive.django``, ``pontive.mcp``.
"""

from ._env import PONTIVE_ENV
from ._management import ClientCredentials, ManagementCredential, management_audience
from ._version import __version__
from .authorization import AccessibleResourcePage, AuthorizationClient, CheckItem, ResourceRef
from .errors import (
    AuthorizationError,
    BearerError,
    ConfigurationError,
    ListingTooLargeError,
    PontiveError,
    TokenEndpointError,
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
from .resource_server import (
    ApiScope,
    ApiScopeTool,
    MetadataFetch,
    Principal,
    PrincipalActor,
    PrincipalKind,
    ResourceServer,
    bearer_token,
)
from .server_auth import (
    ACCESS_COOKIE,
    SESSION_HINT_COOKIE,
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
    "SESSION_HINT_COOKIE",
    "SWITCH_ORGANIZATION_ROUTE",
    "AccessibleResourcePage",
    "ApiScope",
    "ApiScopeTool",
    "AsyncPlatform",
    "AsyncPontive",
    "AuthRequest",
    "AuthResponse",
    "AuthorizationClient",
    "AuthorizationError",
    "BearerError",
    "CheckItem",
    "ClientCredentials",
    "ConfigurationError",
    "ListingTooLargeError",
    "ManagementCredential",
    "MetadataFetch",
    "Organization",
    "Platform",
    "Pontive",
    "PontiveError",
    "Principal",
    "PrincipalActor",
    "PrincipalKind",
    "ProviderProps",
    "RefreshOutcome",
    "ResourceRef",
    "ResourceServer",
    "ServerAuth",
    "Session",
    "SessionUser",
    "TokenEndpointError",
    "__version__",
    "bearer_token",
    "is_page_navigation",
    "management_audience",
    "switch_organization_path",
]
