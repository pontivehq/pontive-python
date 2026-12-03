"""
Sign-in for a Flask web app: a confidential app with a server-side session.

    pip install "pontive[flask]"
    export PONTIVE_ISSUER=https://<your auth domain>
    export PONTIVE_CLIENT_ID=app_...
    export PONTIVE_CLIENT_SECRET=...
    export PONTIVE_SESSION_SECRET=$(python -c "import secrets; print(secrets.token_urlsafe(32))")
    flask --app examples.flask_signin run --port 3000

Register http://localhost:3000/api/auth/callback as a redirect URI and
http://localhost:3000/login as a post-logout redirect URI on the app.
"""

from __future__ import annotations

from html import escape

from flask import Flask, request

from pontive import ServerAuth
from pontive.flask import Pontive, current_session, login_required

app = Flask(__name__)
auth = ServerAuth()  # everything from PONTIVE_*; pass base_url behind a proxy
Pontive(app, auth)


@app.get("/")
def home() -> str:
    session = current_session()
    if session is None:
        return f'<a href="{auth.login_path("/dashboard")}">Sign in</a>'
    return f'Signed in as {escape(session.user.email or session.user.id)}. <a href="/dashboard">Dashboard</a>'


@app.get("/login")
def login() -> str:
    error = request.args.get("error")
    note = f"<p>Sign-in failed: {escape(error)}</p>" if error else ""
    return f'{note}<a href="{auth.login_path("/dashboard")}">Sign in with Pontive</a>'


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
