"""
Sign-in for a Django web app, in one file: a confidential app with a server-side session,
and the sign-in and sign-up widgets on its own pages (embedded sign-in, pontive-spec 52).

    pip install "pontive[django]"
    export PONTIVE_ISSUER=https://<your auth domain>
    export PONTIVE_CLIENT_ID=app_...
    export PONTIVE_CLIENT_SECRET=...
    export PONTIVE_SESSION_SECRET=$(python -c "import secrets; print(secrets.token_urlsafe(32))")
    python examples/django_signin.py runserver 3000

Register http://localhost:3000/api/auth/callback as a redirect URI and
http://localhost:3000/ as a post-logout redirect URI on the app.

In a real project the settings go in settings.py:

    MIDDLEWARE = [..., "pontive.django.PontiveMiddleware"]
    PONTIVE = {"base_url": "https://app.example.com"}

and a template gives the widget page its props with
``{{ pontive_props|json_script:"pontive-props" }}``, from
``get_auth().provider_props().to_dict()``.

/login and /signup render the widgets. They reach the auth server through
/api/auth/v1/frontend/..., which the middleware forwards, and a completed
sign-in comes back to /api/auth/callback with a code the server redeems: no
token reaches the page. To sign in on the hosted page instead, link to
get_auth().login_path(return_to).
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

from django.http import HttpRequest, HttpResponse, HttpResponseBase  # noqa: E402
from django.shortcuts import redirect  # noqa: E402
from django.urls import path  # noqa: E402
from django.utils.html import json_script  # noqa: E402

from pontive.django import get_auth, get_session, login_required  # noqa: E402

# The widget page's script. The provider takes the server's props (the
# json_script tag) as properties, with the browser SDK, which in server mode
# holds no session: it only runs the flow. Both scripts are pinned; the
# widgets' own release is the one the auth server names.
WIDGET_SCRIPT = """<script type="module">
  import { loadWebComponents } from "https://cdn.jsdelivr.net/npm/@pontive/pontkit-loader@1.33.37/+esm";
  import { Auth } from "https://cdn.jsdelivr.net/npm/@pontive/oidc-client@1.17.5/+esm";

  const props = JSON.parse(document.getElementById("pontive-props").textContent);
  await loadWebComponents({ domain: props.domain });
  Object.assign(document.getElementById("pontive"), props, { sdk: Auth });
</script>"""


def widget_page(request: HttpRequest, widget: str) -> HttpResponseBase:
    if get_session(request) is not None:
        return redirect("/dashboard")
    error = request.GET.get("error")
    note = f"<p>Sign-in failed: {escape(error)}</p>" if error else ""
    tag = "pont-signup" if widget == "signup" else "pont-signin"
    props = json_script(get_auth().provider_props().to_dict(), "pontive-props")
    return HttpResponse(f'{note}<pont-provider id="pontive"><{tag}></{tag}></pont-provider>{props}{WIDGET_SCRIPT}')


def home(request: HttpRequest) -> HttpResponse:
    session = get_session(request)
    if session is None:
        return HttpResponse('<a href="/login">Sign in</a> · <a href="/signup">Sign up</a>')
    return HttpResponse(
        f'Signed in as {escape(session.user.email or session.user.id)}. <a href="/dashboard">Dashboard</a>'
    )


def login(request: HttpRequest) -> HttpResponseBase:
    return widget_page(request, "signin")


def signup(request: HttpRequest) -> HttpResponseBase:
    return widget_page(request, "signup")


@login_required
def dashboard(request: HttpRequest) -> HttpResponse:
    session = get_session(request)
    assert session is not None
    return HttpResponse(
        f"<h1>Hello {escape(session.user.name or session.user.id)}</h1>"
        f'<form method="post" action="{get_auth().logout_path()}"><button>Sign out</button></form>'
    )


urlpatterns = [path("", home), path("login", login), path("signup", signup), path("dashboard", dashboard)]

if __name__ == "__main__":
    from django.core.management import execute_from_command_line

    execute_from_command_line(sys.argv)
