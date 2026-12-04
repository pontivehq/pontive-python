"""The platform API clients: :class:`Platform` and :class:`AsyncPlatform` (pontive-spec 48)."""

from __future__ import annotations

import os
from collections.abc import Awaitable, Callable, Mapping

import httpx

from .._http import HttpClients
from .._management import ManagementCredential, ManagementTokenSource, management_base
from .._oidc import Oidc
from ..errors import ConfigurationError
from ..management._core import DEFAULT_TIMEOUT, AsyncCore, CoreConfig, SyncCore
from ._generated.namespaces import AsyncNamespaces, Namespaces

PLATFORM_URL = "https://api.pontive.com"


def _env(env: Mapping[str, str], name: str) -> str | None:
    value = env.get(name)
    return value.strip() if value and value.strip() else None


def _config(
    *,
    workspace_key: str | None,
    token: str | Callable[[], str] | Callable[[], Awaitable[str]] | None,
    platform_url: str | None,
    max_retries: int,
    timeout: float,
    http: HttpClients,
    env: Mapping[str, str] | None,
) -> CoreConfig:
    source: Mapping[str, str] = os.environ if env is None else env
    if not workspace_key and not token:
        workspace_key = _env(source, "PONTIVE_WORKSPACE_KEY")
    if not workspace_key and not token:
        token = _env(source, "PONTIVE_ACCESS_TOKEN")
    credential: ManagementCredential | None = workspace_key or token
    if not credential:
        raise ConfigurationError(
            "pontive: no credential: pass workspace_key or token, or set PONTIVE_WORKSPACE_KEY or PONTIVE_ACCESS_TOKEN"
        )
    base = management_base(platform_url or _env(source, "PONTIVE_PLATFORM_URL") or PLATFORM_URL)
    tokens = ManagementTokenSource(credential, management_url=base, issuer=None, oidc=Oidc(), http=http)
    return CoreConfig(
        hosts={"api": base, "authz": "", "ingest": "", "auth": ""},
        tokens=tokens,
        http=http,
        instance_id=None,
        max_retries=max(max_retries, 0),
        timeout=timeout,
    )


class Platform(Namespaces):
    """
    A client for Pontive's platform API, ``api.pontive.com``: the workspace,
    its projects, instances, members, invitations, domains and webhooks, and
    the instances' secret keys (pontive-spec 48)::

        platform = pontive.Platform()  # PONTIVE_WORKSPACE_KEY from the environment
        project = platform.projects.create({"workspace_id": "ws_…", "name": "preview-42", "region": "us"})
        for instance in platform.instances.list(project_id=project["id"]):
            print(instance["name"])

    A workspace secret key (``pontive_wsk_…``) or a personal access token
    (``pontive_pat_…``) reaches one workspace with its role there. Results are
    plain dicts, typed with :mod:`pontive.platform.types`.
    """

    def __init__(
        self,
        *,
        workspace_key: str | None = None,
        token: str | Callable[[], str] | None = None,
        platform_url: str | None = None,
        max_retries: int = 2,
        timeout: float = DEFAULT_TIMEOUT,
        http_client: httpx.Client | None = None,
        env: Mapping[str, str] | None = None,
    ) -> None:
        """
        :param workspace_key: A workspace secret key, ``pontive_wsk_…``. Default: ``PONTIVE_WORKSPACE_KEY``.
        :param token: A personal access token, ``pontive_pat_…``, or any bearer token (a function
            returning one) the caller manages. Default: ``PONTIVE_ACCESS_TOKEN``.
        :param platform_url: Overrides ``https://api.pontive.com``. Default: ``PONTIVE_PLATFORM_URL``.
        :param max_retries: How many times a 429, a 5xx or a network failure is retried, when the call
            is safe to repeat.
        :param timeout: Seconds each attempt may take.
        :param http_client: The ``httpx.Client`` to send with.
        :param env: The environment to fall back to. Default: ``os.environ``.
        """
        super().__init__(
            SyncCore(
                _config(
                    workspace_key=workspace_key,
                    token=token,
                    platform_url=platform_url,
                    max_retries=max_retries,
                    timeout=timeout,
                    http=HttpClients(http_client, None),
                    env=env,
                )
            )
        )


class AsyncPlatform(AsyncNamespaces):
    """:class:`Platform` for asyncio. Pass ``http_client`` (an ``httpx.AsyncClient``) to reuse connections."""

    def __init__(
        self,
        *,
        workspace_key: str | None = None,
        token: str | Callable[[], str] | Callable[[], Awaitable[str]] | None = None,
        platform_url: str | None = None,
        max_retries: int = 2,
        timeout: float = DEFAULT_TIMEOUT,
        http_client: httpx.AsyncClient | None = None,
        env: Mapping[str, str] | None = None,
    ) -> None:
        super().__init__(
            AsyncCore(
                _config(
                    workspace_key=workspace_key,
                    token=token,
                    platform_url=platform_url,
                    max_retries=max_retries,
                    timeout=timeout,
                    http=HttpClients(None, http_client),
                    env=env,
                )
            )
        )
