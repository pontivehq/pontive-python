"""
Sign-in for a Flask web app: a confidential app with a server-side session,
and the sign-in and sign-up widgets on its own pages (embedded sign-in,
pontive-spec 52).

    pip install "pontive[flask]"
    export PONTIVE_ISSUER=https://<your auth domain>
    export PONTIVE_CLIENT_ID=app_...
    export PONTIVE_CLIENT_SECRET=...
    export PONTIVE_SESSION_SECRET=$(python -c "import secrets; print(secrets.token_urlsafe(32))")
    flask --app examples.flask_signin run --port 3000

Register http://localhost:3000/api/auth/callback as a redirect URI and
http://localhost:3000/ as a post-logout redirect URI on the app.

/login and /signup render the widgets. They reach the auth server through
/api/auth/v1/frontend/..., which the extension forwards, and a completed
sign-in comes back to /api/auth/callback with a code the server redeems: no
token reaches the page. To sign in on the hosted page instead, link to
auth.login_path(return_to).
"""

from __future__ import annotations

from html import escape

from flask import Flask, redirect, render_template_string, request
from werkzeug.wrappers import Response

from pontive import ServerAuth
from pontive.flask import Pontive, current_session, login_required

app = Flask(__name__)
auth = ServerAuth()  # everything from PONTIVE_*; pass base_url behind a proxy
Pontive(app, auth)

# A page with one of the widgets. The provider takes the server's props as
# properties, with the browser SDK, which in server mode holds no session: it
# only runs the flow. Both scripts are pinned; the widgets' own release is the
# one the auth server names. tojson escapes the props for the page.
WIDGET_PAGE = """<!doctype html>
<meta charset="utf-8"><title>Pontive Flask example</title>
{% if error %}<p>Sign-in failed: {{ error }}</p>{% endif %}
<pont-provider id="pontive">
  {% if widget == "signup" %}<pont-signup></pont-signup>{% else %}<pont-signin></pont-signin>{% endif %}
</pont-provider>
<script type="module">
  import { loadWebComponents } from "https://cdn.jsdelivr.net/npm/@pontive/pontkit-loader@1.33.37/+esm";
  import { Auth } from "https://cdn.jsdelivr.net/npm/@pontive/oidc-client@1.17.5/+esm";

  const props = {{ props | tojson }};
  await loadWebComponents({ domain: props.domain });
  Object.assign(document.getElementById("pontive"), props, { sdk: Auth });
</script>
"""


def widget_page(widget: str) -> str | Response:
    if current_session() is not None:
        return redirect("/dashboard")
    return render_template_string(
        WIDGET_PAGE, widget=widget, props=auth.provider_props().to_dict(), error=request.args.get("error")
    )


@app.get("/")
def home() -> str:
    session = current_session()
    if session is None:
        return '<a href="/login">Sign in</a> · <a href="/signup">Sign up</a>'
    return f'Signed in as {escape(session.user.email or session.user.id)}. <a href="/dashboard">Dashboard</a>'


@app.get("/login")
def login() -> str | Response:
    return widget_page("signin")


@app.get("/signup")
def signup() -> str | Response:
    return widget_page("signup")


@app.get("/dashboard")
@login_required
def dashboard() -> str:
    session = current_session()
    assert session is not None
    org = session.organization
    roles = ", ".join(org.roles) if org else ""
    return (
        f"<h1>Hello {escape(session.user.name or session.user.id)}</h1>"
        f"<p>Organization: {escape(org.id) if org else 'none'}; roles: {escape(roles)}</p>"
        f'<form method="post" action="{auth.logout_path()}"><button>Sign out</button></form>'
    )
