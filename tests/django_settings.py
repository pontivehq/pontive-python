"""Django settings for the adapter tests: a ServerAuth on the mock issuer."""

from __future__ import annotations

from pontive import ResourceServer, ServerAuth
from tests.issuer import CLIENT_ID, CLIENT_SECRET, ISSUER, RESOURCE, SESSION_SECRET, MockIssuer

MOCK_ISSUER = MockIssuer()

SECRET_KEY = "django-tests-only"
DEBUG = False
ALLOWED_HOSTS = ["app.acme.test", "testserver"]
ROOT_URLCONF = "tests.django_urls"
USE_TZ = True
# Django's auth, for the PontiveUser tests (sessions in signed cookies: no database).
INSTALLED_APPS: list[str] = ["django.contrib.auth", "django.contrib.contenttypes"]
SESSION_ENGINE = "django.contrib.sessions.backends.signed_cookies"
MIDDLEWARE = ["django.middleware.csrf.CsrfViewMiddleware", "pontive.django.PontiveMiddleware"]

PONTIVE = ServerAuth(
    issuer=ISSUER,
    client_id=CLIENT_ID,
    client_secret=CLIENT_SECRET,
    session_secret=SESSION_SECRET,
    env={},
    **MOCK_ISSUER.clients(),
)

RS = ResourceServer(issuer=ISSUER, resource=RESOURCE, **MOCK_ISSUER.clients())
