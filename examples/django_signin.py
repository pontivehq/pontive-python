"""
Sign-in for a Django web app, in one file: a confidential app with a server-side session.

    pip install "pontive[django]"
    export PONTIVE_ISSUER=https://<your auth domain>
    export PONTIVE_CLIENT_ID=app_...
    export PONTIVE_CLIENT_SECRET=...
    export PONTIVE_SESSION_SECRET=$(python -c "import secrets; print(secrets.token_urlsafe(32))")
    python examples/django_signin.py runserver 3000

Register http://localhost:3000/api/auth/callback as a redirect URI and
http://localhost:3000/login as a post-logout redirect URI on the app.

In a real project the settings go in settings.py:

    MIDDLEWARE = [..., "pontive.django.PontiveMiddleware"]
    PONTIVE = {"base_url": "https://app.example.com"}
"""

from __future__ import annotations

import sys
from html import escape

from django.conf import settings

settings.configure(
    DEBUG=True,
    SECRET_KEY="example-only",  # noqa: S106
    ALLOWED_HOSTS=["localhost", "127.0.0.1"],
    ROOT_URLCONF=__name__,
    MIDDLEWARE=["pontive.django.PontiveMiddleware"],
    PONTIVE={},  # ServerAuth's options; the rest from PONTIVE_*
)

from django.http import HttpRequest, HttpResponse  # noqa: E402
from django.urls import path  # noqa: E402

from pontive.django import get_auth, get_session, login_required  # noqa: E402


def home(request: HttpRequest) -> HttpResponse:
    session = get_session(request)
    if session is None:
        return HttpResponse(f'<a href="{get_auth().login_path("/dashboard")}">Sign in</a>')
    return HttpResponse(
        f'Signed in as {escape(session.user.email or session.user.id)}. <a href="/dashboard">Dashboard</a>'
    )


def login(request: HttpRequest) -> HttpResponse:
    error = request.GET.get("error")
    note = f"<p>Sign-in failed: {escape(error)}</p>" if error else ""
    return HttpResponse(f'{note}<a href="{get_auth().login_path("/dashboard")}">Sign in with Pontive</a>')


@login_required
def dashboard(request: HttpRequest) -> HttpResponse:
    session = get_session(request)
    assert session is not None
    return HttpResponse(
        f"<h1>Hello {escape(session.user.name or session.user.id)}</h1>"
        f'<form method="post" action="{get_auth().logout_path()}"><button>Sign out</button></form>'
    )


urlpatterns = [path("", home), path("login", login), path("dashboard", dashboard)]

if __name__ == "__main__":
    from django.core.management import execute_from_command_line

    execute_from_command_line(sys.argv)
