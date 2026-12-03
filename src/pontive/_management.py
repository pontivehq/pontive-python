"""How a server gets a management API token, and where the management API is."""

from __future__ import annotations

import inspect
import re
import threading
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from urllib.parse import urlsplit

from ._http import Flow, HttpClients, arun, run
from ._oidc import ClientAuth, Oidc
from ._util import now, trim_slash
from .errors import ConfigurationError


@dataclass(frozen=True)
class ClientCredentials:
    """A service account's client credentials, exchanged at the issuer for a management token."""

    client_id: str
    client_secret: str

    def __repr__(self) -> str:
        return f"ClientCredentials(client_id={self.client_id!r}, client_secret='***')"


#: A token, a function returning one (sync, or async for the async methods), or client credentials.
ManagementCredential = str | Callable[[], str] | Callable[[], Awaitable[str]] | ClientCredentials

_SUFFIX = re.compile(r"/(mgmt(/v1)?|v1)$")


def management_base(management_url: str) -> str:
    """
    The management API's base: origin and any gateway path, without a
    trailing slash and without a ``/v1``, ``/mgmt`` or ``/mgmt/v1`` suffix.
    """
    raw = management_url.strip()
    base = raw
    parts = urlsplit(raw)
    if parts.scheme and parts.netloc:
        base = f"{parts.scheme}://{parts.netloc}{parts.path}"
    return _SUFFIX.sub("", trim_slash(base))


def management_audience(management_url: str) -> str:
    """The management API's audience: its origin, ``https://api.us.pontive.com``, with no path."""
    raw = management_url.strip()
    parts = urlsplit(raw)
    if parts.scheme and parts.netloc:
        return f"{parts.scheme}://{parts.netloc}"
    return trim_slash(raw)


class ManagementTokenSource:
    """
    A management API bearer token for a credential. Client credentials are
    exchanged at ``issuer`` for the management API's audience and the token is
    reused until a minute before it expires.
    """

    def __init__(
        self,
        credential: ManagementCredential,
        *,
        management_url: str,
        issuer: str | None,
        oidc: Oidc,
        http: HttpClients,
    ) -> None:
        self._credential = credential
        self._management_url = management_url
        self._issuer = issuer
        self._oidc = oidc
        self._http = http
        self._lock = threading.Lock()
        self._cached: tuple[str, float] | None = None

    def _exchange(self, credential: ClientCredentials) -> Flow[str]:
        if not self._issuer:
            raise ConfigurationError("pontive: client credentials need the issuer to exchange them at")
        client = ClientAuth(self._issuer, credential.client_id, credential.client_secret)
        res = yield from self._oidc.token(
            client, {"grant_type": "client_credentials", "resource": management_audience(self._management_url)}
        )
        with self._lock:
            self._cached = (res.access_token, now() + (res.expires_in or 300) - 60)
        return res.access_token

    def _cached_token(self) -> str | None:
        with self._lock:
            if self._cached and now() < self._cached[1]:
                return self._cached[0]
        return None

    def invalidate(self) -> bool:
        """
        Drops a cached client-credentials token, so the next call exchanges
        again: for a token the API refused before it expired. True when a new
        token can be had, which only client credentials can give.
        """
        if not isinstance(self._credential, ClientCredentials):
            return False
        with self._lock:
            self._cached = None
        return True

    def get(self) -> str:
        cred = self._credential
        if isinstance(cred, str):
            return cred
        if isinstance(cred, ClientCredentials):
            cached = self._cached_token()
            return cached if cached is not None else run(self._exchange(cred), self._http)
        value = cred()
        if inspect.isawaitable(value):
            if inspect.iscoroutine(value):
                value.close()
            raise ConfigurationError("pontive: an async credential function needs the async methods")
        return value

    async def aget(self) -> str:
        cred = self._credential
        if isinstance(cred, str):
            return cred
        if isinstance(cred, ClientCredentials):
            cached = self._cached_token()
            return cached if cached is not None else await arun(self._exchange(cred), self._http)
        value = cred()
        if inspect.isawaitable(value):
            return await value
        return value
