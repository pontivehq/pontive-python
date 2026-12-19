"""
Django settings for the adapter tests: a ServerAuth on the mock issuer, and
the databases the resource filter adapter runs on (SQLite always; Postgres
and MySQL with RESOURCE_FILTERS=1, tests/resource_filter_corpus.py).
"""

from __future__ import annotations

from typing import Any
from urllib.parse import unquote, urlsplit

from pontive import ResourceServer, ServerAuth
from tests.issuer import CLIENT_ID, CLIENT_SECRET, ISSUER, RESOURCE, SESSION_SECRET, MockIssuer
from tests.resource_filter_corpus import MYSQL_URL, POSTGRES_URL

MOCK_ISSUER = MockIssuer()

SECRET_KEY = "django-tests-only"
DEBUG = False
ALLOWED_HOSTS = ["app.acme.test", "testserver"]
ROOT_URLCONF = "tests.django_urls"
USE_TZ = True
# Django's auth, for the PontiveUser tests (sessions in signed cookies: no database).
INSTALLED_APPS: list[str] = ["django.contrib.auth", "django.contrib.contenttypes", "tests.rf_django"]
DEFAULT_AUTO_FIELD = "django.db.models.AutoField"


def _database(url: str, engine: str, **options: Any) -> dict[str, Any]:
    u = urlsplit(url)
    return {
        "ENGINE": engine,
        "NAME": u.path.lstrip("/"),
        "USER": unquote(u.username or ""),
        "PASSWORD": unquote(u.password or ""),
        "HOST": u.hostname or "",
        "PORT": str(u.port or ""),
        "OPTIONS": options,
    }


DATABASES: dict[str, dict[str, Any]] = {"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": ":memory:"}}
if POSTGRES_URL:
    DATABASES["postgres"] = _database(POSTGRES_URL, "django.db.backends.postgresql")
if MYSQL_URL:
    import pymysql  # type: ignore[import-untyped]

    pymysql.install_as_MySQLdb()
    DATABASES["mysql"] = _database(MYSQL_URL, "django.db.backends.mysql", charset="utf8mb4")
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
