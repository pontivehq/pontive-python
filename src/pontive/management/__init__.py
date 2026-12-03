"""
The Pontive management API client.

:class:`Pontive` (sync) and :class:`AsyncPontive` (asyncio) cover the
management API, the authorization host and usage ingestion, generated from
their OpenAPI documents. Objects are plain dicts, typed in
:mod:`pontive.management.types`.
"""

from ._client import AsyncPontive, Pontive, secret_key_region
from ._core import AsyncPage, AsyncPager, RequestOptions, SyncPage
from ._errors import (
    APIConnectionError,
    APIError,
    AuthenticationError,
    BadRequestError,
    ConflictError,
    InternalServerError,
    NotFoundError,
    PermissionDeniedError,
    PreconditionFailedError,
    RateLimitError,
    UnprocessableEntityError,
)

__all__ = [
    "APIConnectionError",
    "APIError",
    "AsyncPage",
    "AsyncPager",
    "AsyncPontive",
    "AuthenticationError",
    "BadRequestError",
    "ConflictError",
    "InternalServerError",
    "NotFoundError",
    "PermissionDeniedError",
    "Pontive",
    "PreconditionFailedError",
    "RateLimitError",
    "RequestOptions",
    "SyncPage",
    "UnprocessableEntityError",
    "secret_key_region",
]
