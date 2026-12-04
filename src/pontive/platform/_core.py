"""The platform client sends its calls through the management client's request engine."""

from ..management._core import AsyncCore, AsyncPager, Request, RequestOptions, SyncCore, SyncPage

__all__ = ["AsyncCore", "AsyncPager", "Request", "RequestOptions", "SyncCore", "SyncPage"]
