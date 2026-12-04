"""
The Pontive platform API client (pontive-spec 48).

:class:`Platform` (sync) and :class:`AsyncPlatform` (asyncio) call
``api.pontive.com`` with a workspace secret key or a personal access token,
generated from its OpenAPI document. Objects are plain dicts, typed in
:mod:`pontive.platform.types`. Errors are :mod:`pontive.management`'s.
"""

from ._client import PLATFORM_URL, AsyncPlatform, Platform

__all__ = ["PLATFORM_URL", "AsyncPlatform", "Platform"]
