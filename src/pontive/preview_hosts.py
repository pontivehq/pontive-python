"""
App builders' preview hosts (pontive-spec 06, *SDK in builder previews*):
Lovable, v0, Replit, Bolt and CodeSandbox show an app's preview inside an
iframe on their own site. The same lists as ``@pontive/server``'s and
``@pontive/oidc-client``'s; keep them together.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from types import MappingProxyType
from urllib.parse import quote, urlsplit

BUILDER_PREVIEW_HOST_SUFFIXES: tuple[str, ...] = (
    "lovable.app",
    "lovableproject.com",
    "lovable.dev",
    "vusercontent.net",
    "v0.dev",
    "v0.app",
    "webcontainer-api.io",
    "webcontainer.io",
    "replit.dev",
    "replit.app",
    "lp.dev",
    "bolt.host",
    "csb.app",
)

#: Each builder preview preset's host patterns, as the app's ``builder_previews``
#: setting names them: a ``*`` is exactly one DNS label.
BUILDER_PREVIEW_PRESETS: Mapping[str, tuple[str, ...]] = MappingProxyType(
    {
        "lovable": ("*.lovableproject.com", "*.lovable.app", "*.lovable.dev"),
        "v0": ("*.vusercontent.net", "*.lite.vusercontent.net", "*.v0.app", "*.v0.dev"),
        "vercel": ("*.vercel.app",),
        "replit": ("*.replit.dev", "*.*.replit.dev", "*.replit.app"),
        "bolt": (
            "*.bolt.host",
            "*.webcontainer-api.io",
            "*.local-credentialless.webcontainer-api.io",
            "*.local-corp.webcontainer-api.io",
        ),
        "codesandbox": ("*.csb.app",),
    }
)

#: The hosted preview callback's path on the auth domain.
PREVIEW_CALLBACK_PATH = "/oauth2/preview-callback"

#: The ``type`` of the message the hosted preview callback posts its opener.
AUTHORIZATION_RESPONSE_MESSAGE_TYPE = "pontive:authorization-response"

_LABEL = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")


def is_builder_preview_host(hostname: str) -> bool:
    """Whether ``hostname`` is a builder preview host or below one."""
    host = hostname.lower().rstrip(".")
    return any(host == s or host.endswith(f".{s}") for s in BUILDER_PREVIEW_HOST_SUFFIXES)


def builder_preview_preset(origin: str) -> str | None:
    """The preset whose hosts ``origin`` is on, or None: an https origin on the default port matching a pattern."""
    parts = urlsplit(origin)
    try:
        port = parts.port
    except ValueError:
        return None
    host = parts.hostname or ""
    if parts.scheme != "https" or port is not None or f"https://{host}" != origin or not host:
        return None
    got = host.split(".")
    for preset, patterns in BUILDER_PREVIEW_PRESETS.items():
        for pattern in patterns:
            want = pattern.split(".")
            if len(want) == len(got) and all(
                (_LABEL.match(g) is not None) if w == "*" else w == g for w, g in zip(want, got, strict=True)
            ):
                return preset
    return None


def preview_callback_redirect_uri(issuer: str, origin: str) -> str:
    """The ``redirect_uri`` of a sign-in on the preview at ``origin``: the hosted preview callback on ``issuer``."""
    return f"{issuer.rstrip('/')}{PREVIEW_CALLBACK_PATH}?origin={quote(origin, safe='-_.!~*()' + chr(39))}"
