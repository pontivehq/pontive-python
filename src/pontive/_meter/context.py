"""
The binding a metered call is billed under (pontive-spec 57 §7.3): a
context variable, so a binding entered for a request is seen by every
provider call it makes, in threads and asyncio tasks alike, and by no other.
"""

from __future__ import annotations

from collections.abc import Awaitable
from contextvars import ContextVar
from typing import TYPE_CHECKING, Any, Protocol

if TYPE_CHECKING:
    from .engine import Attempt, Attempts, Options, Payer


class Bound(Protocol):
    """What a transport needs of a binding: implemented by ``client.ai``'s, sync and async."""

    #: True for an ``AsyncPontive``'s binding, which only the async transport takes.
    asynchronous: bool
    options: Options
    payer: Payer
    attempts: Attempts

    def learn(self, answer: object) -> None:
        """Keeps a hold answer's ``on_unavailable``."""

    def proceeds(self, features: list[str]) -> bool:
        """Whether every feature's last ``on_unavailable`` here was ``allow``."""

    def settle(self, attempt: Attempt, hold_id: str, expires_at: str | None, lines: list[dict[str, Any]]) -> None:
        """Settles a hold off the response path."""

    def release(self, attempt: Attempt, hold_id: str, expires_at: str | None) -> None:
        """Releases a hold off the response path; ``attempt.released()`` once billing took it."""

    def release_transaction(self, attempt: Attempt) -> None:
        """Releases the attempt's transaction's hold, if one landed, off the response path."""

    def write_late(self, attempt: Attempt, held: list[dict[str, Any]], lines: list[dict[str, Any]]) -> None:
        """
        Writes the usage of a call billing did not answer for, off the response
        path: each settle line recorded without deciding, under its held line's
        ``{transaction_id}:{n}``.
        """


class SyncBound(Bound, Protocol):
    def hold(self, body: dict[str, Any]) -> Any: ...

    def sleep(self, seconds: float) -> None: ...


class AsyncBound(Bound, Protocol):
    def hold(self, body: dict[str, Any]) -> Awaitable[Any]: ...

    def sleep(self, seconds: float) -> Awaitable[None]: ...


current: ContextVar[Bound | None] = ContextVar("pontive_ai_binding", default=None)
