"""
The page a failed sign-in lands on when the app has no sign-in page of its
own: it signed in on the hosted page and passed no ``sign_in_path``. Without
it the failure would land on ``/login``, which such an app does not have.

It says what to do, chosen by the error's code, and shows the code; it never
shows the authorization server's description, since anyone can put text in a
callback URL. The SDK logs the description instead, for the developer. The
same page, word for word, is ``@pontive/server``'s and pontive-go's.
"""

from __future__ import annotations

import html
import re

from .http import AuthResponse

#: The SDK's route for the page, under ``base_path``: ``/api/auth/error?error=<code>&returnTo=<path>``.
SIGN_IN_ERROR_ROUTE = "error"

_SIGN_IN_AGAIN = "Sign in again to continue."
_UNAVAILABLE = "Sign-in is unavailable right now. Try again in a few minutes."
_NOT_FINISHED = "Something went wrong while finishing your sign-in. Try again."

_MESSAGES = {
    "access_denied": "Access wasn't granted. Try again, or contact support if it keeps happening.",
    "login_required": _SIGN_IN_AGAIN,
    "interaction_required": _SIGN_IN_AGAIN,
    "consent_required": _SIGN_IN_AGAIN,
    "account_selection_required": _SIGN_IN_AGAIN,
    "invalid_state": "The sign-in expired or was started in another tab. Try again.",
    "server_error": _UNAVAILABLE,
    "temporarily_unavailable": _UNAVAILABLE,
    "exchange_failed": _NOT_FINISHED,
    "invalid_issuer": _NOT_FINISHED,
}

#: Anything else, a misconfigured app's ``invalid_scope`` or ``unauthorized_client`` among them.
_OTHERWISE = "This app can't sign you in right now. Contact support."

_CODE = re.compile(r"[a-z0-9_.-]{1,64}", re.IGNORECASE)

_STYLE = (
    ":root{color-scheme:light dark}"
    "body{font-family:system-ui,sans-serif;margin:0;min-height:100vh;display:grid;place-items:center}"
    "main{max-width:26rem;padding:2rem 1.5rem}h1{font-size:1.25rem;margin:0 0 .75rem}"
    "p{margin:0 0 1.25rem;line-height:1.5}"
    "a{display:inline-block;padding:.5rem 1rem;border-radius:.375rem;background:#18181b;color:#fff;"
    "text-decoration:none}"
    "@media (prefers-color-scheme:dark){a{background:#fafafa;color:#18181b}}small{display:block;opacity:.6}"
)


def sign_in_error_code(code: str | None) -> str:
    """The code as the page shows it: an OAuth error code's characters only."""
    return code if code and _CODE.fullmatch(code) else "unknown"


def sign_in_error_page(code: str | None, login_url: str) -> AuthResponse:
    """The page for ``code``, its Try again going to ``login_url`` (the SDK's login route)."""
    shown = sign_in_error_code(code)
    message = _MESSAGES.get(shown, _OTHERWISE)
    body = (
        '<!doctype html><html lang="en"><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1"><meta name="robots" content="noindex">'
        "<title>We couldn't sign you in</title>"
        f"<style>{_STYLE}</style>"
        f"<main><h1>We couldn't sign you in</h1><p>{message}</p>"
        f'<p><a href="{html.escape(login_url, quote=True)}">Try again</a></p>'
        f"<small>Error code: {shown}</small></main></html>"
    )
    return AuthResponse(
        400,
        [
            ("content-type", "text/html; charset=utf-8"),
            ("cache-control", "no-store"),
            (
                "content-security-policy",
                "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'",
            ),
            ("x-content-type-options", "nosniff"),
            ("referrer-policy", "no-referrer"),
        ],
        body.encode("utf-8"),
    )
