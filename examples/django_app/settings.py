"""Minimal Django settings for the Masoon example. Not suitable for production.

The example has no models and keeps everything in Masoon's in-memory stores, so it
needs no installed apps and no database.
"""

import secrets

# A new random key on every start. The example does not use Django's signing, so it does
# not matter that the key changes. A real project reads a fixed key from the environment.
SECRET_KEY = secrets.token_urlsafe(32)

# For local use only. Never run with DEBUG = True in production.
DEBUG = True

# "testserver" is the host name that Django's test client uses.
ALLOWED_HOSTS = ["localhost", "127.0.0.1", "testserver"]

ROOT_URLCONF = "examples.django_app.urls"

INSTALLED_APPS: list[str] = []

DATABASES: dict[str, dict[str, str]] = {}

MIDDLEWARE = [
    # Kept on deliberately: Masoon never turns off Django's CSRF protection.
    "django.middleware.csrf.CsrfViewMiddleware",
    # Turns PermissionDeniedError raised by enforce into 403 {"detail": "Forbidden"}.
    "masoon.contrib.django.MasoonMiddleware",
]

# The URLs have no trailing slash, the same as the FastAPI and Flask examples.
APPEND_SLASH = False

USE_TZ = True
