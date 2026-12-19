"""The management API clients: :class:`Pontive` and :class:`AsyncPontive`."""

from __future__ import annotations

import os
import re
from collections.abc import Awaitable, Callable, Mapping
from types import TracebackType
from urllib.parse import urlsplit

import httpx

from .._http import HttpClients
from .._management import ClientCredentials, ManagementCredential, ManagementTokenSource, management_base
from .._oidc import Oidc
from .._util import trim_slash
from ..errors import ConfigurationError
from ._ai import AI, AsyncAI
from ._authz import AsyncAuthz, Authz
from ._core import DEFAULT_TIMEOUT, AsyncCore, CoreConfig, SyncCore
from ._generated.namespaces import AsyncNamespaces, Namespaces
from ._transactions import AsyncTransactions, SettleErrorHandler, Transactions
from ._usage import (
    AsyncEntitlements,
    AsyncUsage,
    Entitlements,
    OnUnavailable,
    Usage,
    UsageErrorHandler,
    _AsyncPayer,
    _Customers,
    _SyncPayer,
)

_SECRET_KEY = re.compile(r"^pontive_sk_(?:sandbox_)?([a-z]{2})_")
_ISSUER_REGION = re.compile(r"(?:^|\.)auth\.([a-z0-9]+)\.", re.IGNORECASE)


def secret_key_region(key: str) -> str | None:
    """The region a secret key names: ``pontive_sk_us_…`` or ``pontive_sk_sandbox_us_…`` → ``us``."""
    m = _SECRET_KEY.match(key.strip())
    return m.group(1) if m else None


def _issuer_region(issuer: str | None) -> str | None:
    if not issuer:
        return None
    m = _ISSUER_REGION.search(urlsplit(issuer).hostname or "")
    return m.group(1).lower() if m else None


def _sibling(base: str, label: str) -> str:
    """``base`` with its leading ``api.`` label replaced: the authz and ingest hosts beside the management API."""
    parts = urlsplit(base)
    host = parts.netloc
    if not parts.scheme or not host.lower().startswith("api."):
        return base
    return f"{parts.scheme}://{label}.{host[4:]}"


def _origin(url: str | None) -> str:
    parts = urlsplit(url or "")
    return f"{parts.scheme}://{parts.netloc}" if parts.scheme and parts.netloc else ""


def _env(env: Mapping[str, str], name: str) -> str | None:
    value = env.get(name)
    return value.strip() if value and value.strip() else None


def _config(
    *,
    secret_key: str | None,
    token: str | Callable[[], str] | Callable[[], Awaitable[str]] | None,
    client_credentials: ClientCredentials | None,
    issuer: str | None,
    region: str | None,
    management_url: str | None,
    authz_url: str | None,
    ingest_url: str | None,
    instance_id: str | None,
    max_retries: int,
    timeout: float,
    http: HttpClients,
    env: Mapping[str, str] | None,
) -> CoreConfig:
    source: Mapping[str, str] = os.environ if env is None else env
    secret_key = secret_key or _env(source, "PONTIVE_SECRET_KEY")
    issuer = issuer or _env(source, "PONTIVE_ISSUER")
    credential: ManagementCredential | None = token or secret_key or client_credentials
    if credential is None:
        raise ConfigurationError(
            "pontive: no credential: pass secret_key, token or client_credentials, or set PONTIVE_SECRET_KEY"
        )
    if isinstance(credential, ClientCredentials) and not issuer:
        raise ConfigurationError("pontive: client credentials need the issuer to exchange them at")
    management_url = management_url or _env(source, "PONTIVE_MANAGEMENT_URL")
    if not management_url:
        region = (
            region
            or (secret_key_region(secret_key) if secret_key and not token else None)
            or _env(source, "PONTIVE_REGION")
            or _issuer_region(issuer)
        )
        if region:
            management_url = f"https://api.{region}.pontive.com"
        elif not (token and issuer):
            # Only a me token for client.me on a custom auth domain needs no region.
            raise ConfigurationError(
                "pontive: no region: pass region or management_url, or use a secret key, which names its region"
            )
    base = management_base(management_url) if management_url else ""
    hosts = {
        "api": base,
        "authz": trim_slash(authz_url) if authz_url else (_sibling(base, "authz") if base else ""),
        "ingest": trim_slash(ingest_url) if ingest_url else (_sibling(base, "ingest") if base else ""),
        "auth": _origin(issuer),
    }
    tokens = ManagementTokenSource(
        credential, management_url=base, issuer=trim_slash(issuer) if issuer else None, oidc=Oidc(), http=http
    )
    return CoreConfig(
        hosts=hosts,
        tokens=tokens,
        http=http,
        instance_id=instance_id or _env(source, "PONTIVE_INSTANCE_ID"),
        max_retries=max(max_retries, 0),
        timeout=timeout,
    )


class Pontive(Namespaces):
    """
    A client for Pontive's management API, and its authorization and usage
    ingestion hosts. Namespaces follow the API (``client.users``,
    ``client.organizations``, ``client.billing.invoices``, …) and method names
    its operation ids::

        client = pontive.Pontive()  # PONTIVE_SECRET_KEY from the environment
        user = client.users.get("user_…")
        for org in client.organizations.list():
            print(org["name"])

    Every argument is optional and falls back to its environment variable.
    The secret key names its region, which picks ``api.{region}.pontive.com``.
    Results are plain dicts, typed with :mod:`pontive.management.types`.

    ``client.usage`` and ``client.entitlements`` attribute usage, checks and
    consumes to a verified token (``from_token``), and
    ``client.transactions.require_and_consume`` and ``require_and_hold`` decide a
    paid call in one request. ``client.authz.filter`` gives a
    :class:`~pontive.management.ResourceFilter`: which rows of your own copy of
    your resources a subject may see, as SQL. Usage, settles and releases are
    sent in the background: :meth:`close` (or leaving ``with Pontive() as
    client``) sends what is left, as interpreter exit does.
    """

    #: Usage events, batched; ``from_token`` attributes them to a verified token.
    usage: Usage
    #: Checks and consumes for a verified token.
    entitlements: Entitlements
    #: A paid call's authorization and entitlement in one request.
    transactions: Transactions
    #: Authorization on the authz host (pontive-spec 08, 60): the generated AuthZEN decisions and searches,
    #: and ``filter``, a resource filter for your own copy of your organizations and resources, as SQL.
    authz: Authz
    #: Metered LLM calls through the provider's own SDK (``pontive.ai``).
    ai: AI

    def __init__(
        self,
        *,
        secret_key: str | None = None,
        token: str | Callable[[], str] | None = None,
        client_credentials: ClientCredentials | None = None,
        issuer: str | None = None,
        region: str | None = None,
        management_url: str | None = None,
        authz_url: str | None = None,
        ingest_url: str | None = None,
        instance_id: str | None = None,
        max_retries: int = 2,
        timeout: float = DEFAULT_TIMEOUT,
        http_client: httpx.Client | None = None,
        env: Mapping[str, str] | None = None,
        on_usage_error: UsageErrorHandler | None = None,
        on_settle_error: SettleErrorHandler | None = None,
    ) -> None:
        """
        :param secret_key: The instance's secret key, ``pontive_sk_…``. Default: ``PONTIVE_SECRET_KEY``.
        :param token: A bearer token, or a function returning one: a management token, or a user's me
            token for ``client.me``.
        :param client_credentials: A service account's, exchanged at ``issuer`` for a management token.
        :param issuer: The instance's issuer: where client credentials are exchanged, and the auth
            domain that serves ``client.me`` (called with the user's me token). Default: ``PONTIVE_ISSUER``.
        :param region: ``us``, ``eu`` or ``au``. Default: the secret key's, then ``PONTIVE_REGION``, then
            the issuer's.
        :param management_url: Overrides ``https://api.{region}.pontive.com``, for a proxy or
            another Pontive deployment. Default: ``PONTIVE_MANAGEMENT_URL``.
        :param authz_url: Overrides the authorization host.
        :param ingest_url: Overrides the usage ingestion host.
        :param instance_id: Sent as ``X-Pontive-Instance-ID``; a secret key needs none.
        :param max_retries: How many times a 429, a 5xx or a network failure is retried, when the call
            is safe to repeat.
        :param timeout: Seconds each attempt may take.
        :param http_client: The ``httpx.Client`` to send with.
        :param env: The environment to fall back to. Default: ``os.environ``.
        :param on_usage_error: Receives tracked usage events that were not stored, as a
            :class:`~pontive.management.UsageDeliveryError`: ingest rejected them, or their batch still
            failed after its retries. Default: a warning on the ``pontive`` logger.
        :param on_settle_error: Receives a hold's settle or release billing never took, as a
            :class:`~pontive.management.SettleDeliveryError`; the hold then expires at its held amounts.
            Default: a warning on the ``pontive`` logger.
        """
        super().__init__(
            SyncCore(
                _config(
                    secret_key=secret_key,
                    token=token,
                    client_credentials=client_credentials,
                    issuer=issuer,
                    region=region,
                    management_url=management_url,
                    authz_url=authz_url,
                    ingest_url=ingest_url,
                    instance_id=instance_id,
                    max_retries=max_retries,
                    timeout=timeout,
                    http=HttpClients(http_client, None),
                    env=env,
                )
            )
        )
        self.authz = Authz(self._core)
        payer = _SyncPayer(self.billing.entitlements, _Customers())
        on_unavailable = OnUnavailable()
        self.usage = Usage(self.billing.usage, payer, on_usage_error)
        self.entitlements = Entitlements(self.billing.entitlements, payer, on_unavailable)
        self.transactions = Transactions(
            self._core,
            entitlements=self.billing.entitlements,
            on_unavailable=on_unavailable,
            on_settle_error=on_settle_error,
        )
        self.ai = AI(
            self._core,
            entitlements=self.billing.entitlements,
            transactions=self.transactions,
            on_unavailable=on_unavailable,
        )

    def close(self) -> None:
        """
        Sends the settles, releases, consumes and usage still queued, as interpreter exit does. The client stays usable;
        the HTTP client is yours to close, or the SDK's, which closes with the process.
        """
        self.transactions.flush()
        self.usage.flush()

    def __enter__(self) -> Pontive:
        return self

    def __exit__(
        self, exc_type: type[BaseException] | None, exc: BaseException | None, tb: TracebackType | None
    ) -> None:
        self.close()


class AsyncPontive(AsyncNamespaces):
    """
    :class:`Pontive` for asyncio: every method is awaited, and a list is
    awaited for its first page or iterated with ``async for``. Pass
    ``http_client`` (an ``httpx.AsyncClient``) to reuse connections.

    Usage is sent by tasks on the running event loop: ``await client.close()``
    (or ``async with AsyncPontive() as client``) before the loop ends, in a
    FastAPI lifespan for instance, so nothing is left queued.
    """

    #: As :attr:`Pontive.usage`.
    usage: AsyncUsage
    #: As :attr:`Pontive.entitlements`.
    entitlements: AsyncEntitlements
    #: As :attr:`Pontive.transactions`.
    transactions: AsyncTransactions
    #: As :attr:`Pontive.authz`: ``await client.authz.filter(…)``.
    authz: AsyncAuthz
    #: As :attr:`Pontive.ai`: its bindings meter ``AsyncAnthropic`` and ``AsyncOpenAI``.
    ai: AsyncAI

    def __init__(
        self,
        *,
        secret_key: str | None = None,
        token: str | Callable[[], str] | Callable[[], Awaitable[str]] | None = None,
        client_credentials: ClientCredentials | None = None,
        issuer: str | None = None,
        region: str | None = None,
        management_url: str | None = None,
        authz_url: str | None = None,
        ingest_url: str | None = None,
        instance_id: str | None = None,
        max_retries: int = 2,
        timeout: float = DEFAULT_TIMEOUT,
        http_client: httpx.AsyncClient | None = None,
        env: Mapping[str, str] | None = None,
        on_usage_error: UsageErrorHandler | None = None,
        on_settle_error: SettleErrorHandler | None = None,
    ) -> None:
        super().__init__(
            AsyncCore(
                _config(
                    secret_key=secret_key,
                    token=token,
                    client_credentials=client_credentials,
                    issuer=issuer,
                    region=region,
                    management_url=management_url,
                    authz_url=authz_url,
                    ingest_url=ingest_url,
                    instance_id=instance_id,
                    max_retries=max_retries,
                    timeout=timeout,
                    http=HttpClients(None, http_client),
                    env=env,
                )
            )
        )
        self.authz = AsyncAuthz(self._core)
        payer = _AsyncPayer(self.billing.entitlements, _Customers())
        on_unavailable = OnUnavailable()
        self.usage = AsyncUsage(self.billing.usage, payer, on_usage_error)
        self.entitlements = AsyncEntitlements(self.billing.entitlements, payer, on_unavailable)
        self.transactions = AsyncTransactions(
            self._core,
            entitlements=self.billing.entitlements,
            on_unavailable=on_unavailable,
            on_settle_error=on_settle_error,
        )
        self.ai = AsyncAI(
            self._core,
            entitlements=self.billing.entitlements,
            transactions=self.transactions,
            on_unavailable=on_unavailable,
        )

    async def close(self) -> None:
        """As :meth:`Pontive.close`; call it before the event loop ends."""
        await self.transactions.flush()
        await self.usage.flush()

    async def __aenter__(self) -> AsyncPontive:
        return self

    async def __aexit__(
        self, exc_type: type[BaseException] | None, exc: BaseException | None, tb: TracebackType | None
    ) -> None:
        await self.close()
