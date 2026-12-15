"""
The Pontive management API client.

:class:`Pontive` (sync) and :class:`AsyncPontive` (asyncio) cover the
management API, the authorization host and usage ingestion, generated from
their OpenAPI documents. Objects are plain dicts, typed in
:mod:`pontive.management.types`.

``client.usage`` and ``client.entitlements`` are written by hand: usage,
checks and consumes attributed to a verified token (``from_token``), and
usage sent in batches.
"""

from ._client import AsyncPontive, Pontive, secret_key_region
from ._core import AsyncPage, AsyncPager, RequestOptions, SyncPage
from ._errors import (
    APIConnectionError,
    APIError,
    AuthenticationError,
    BadRequestError,
    ConflictError,
    CustomerUnresolvedError,
    InternalServerError,
    NotFoundError,
    OrganizationLimitExceededError,
    PermissionDeniedError,
    PreconditionFailedError,
    PreviewStaleError,
    RateLimitError,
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
    Entitlements,
    TokenEntitlements,
    TokenUsage,
    Usage,
    token_attribution,
)

__all__ = [
    "APIConnectionError",
    "APIError",
    "AsyncEntitlements",
    "AsyncPage",
    "AsyncPager",
    "AsyncPontive",
    "AsyncTokenEntitlements",
    "AsyncTokenUsage",
    "AsyncUsage",
    "Attribution",
    "AuthenticationError",
    "BadRequestError",
    "ConflictError",
    "CustomerUnresolvedError",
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
    "SyncPage",
    "TenancyModeB2BError",
    "TokenEntitlements",
    "TokenUsage",
    "UnprocessableEntityError",
    "Usage",
    "UsageDeliveryError",
    "secret_key_region",
    "token_attribution",
]
