"""
The Pontive platform API client (pontive-spec 48).

:class:`Platform` (sync) and :class:`AsyncPlatform` (asyncio) call
``api.pontive.com`` with a workspace secret key or a personal access token,
generated from its OpenAPI document. Objects are plain dicts, typed in
:mod:`pontive.platform.types`. Errors are :mod:`pontive.management`'s; the
refusals of a project's upgrade to b2b are also here:
:class:`PreviewStaleError` (preview again), :class:`OrganizationLimitExceededError`
(change plan first) and :class:`TenancyModeB2BError` (already b2b).
"""

from ..management._errors import OrganizationLimitExceededError, PreviewStaleError, TenancyModeB2BError
from ._client import PLATFORM_URL, AsyncPlatform, Platform

__all__ = [
    "PLATFORM_URL",
    "AsyncPlatform",
    "OrganizationLimitExceededError",
    "Platform",
    "PreviewStaleError",
    "TenancyModeB2BError",
]
