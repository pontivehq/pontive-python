"""The environment contract (pontive-spec 47 §6.1), shared with every Pontive SDK."""

from __future__ import annotations

import os
from collections.abc import Mapping
from types import MappingProxyType

#: The variables the SDK falls back to when the app does not pass a field.
#: Explicit configuration always wins; a blank value counts as unset.
#:
#: ====================== ======================================================
#: ``PONTIVE_ISSUER``          the instance's issuer (its auth domain origin)
#: ``PONTIVE_CLIENT_ID``       the app's id
#: ``PONTIVE_CLIENT_SECRET``   a confidential (``web``) app's client secret
#: ``PONTIVE_SESSION_SECRET``  32+ random characters, generated locally
#: ``PONTIVE_SECRET_KEY``      the instance's secret key (the management client)
#: ``PONTIVE_INSTANCE_ID``     the instance's id (the management client)
#: ``PONTIVE_PROXY_HOPS``      proxies in front of the app's server (``proxy_hops``)
#: ====================== ======================================================
PONTIVE_ENV: Mapping[str, str] = MappingProxyType(
    {
        "issuer": "PONTIVE_ISSUER",
        "client_id": "PONTIVE_CLIENT_ID",
        "client_secret": "PONTIVE_CLIENT_SECRET",
        "session_secret": "PONTIVE_SESSION_SECRET",
        "secret_key": "PONTIVE_SECRET_KEY",
        "instance_id": "PONTIVE_INSTANCE_ID",
        "proxy_hops": "PONTIVE_PROXY_HOPS",
    }
)


def env_value(field: str, env: Mapping[str, str] | None = None) -> str | None:
    """The environment's value for a config field, trimmed, or None when unset or blank."""
    source = os.environ if env is None else env
    raw = source.get(PONTIVE_ENV[field])
    if raw is None or not raw.strip():
        return None
    return raw.strip()
