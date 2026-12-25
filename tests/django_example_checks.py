"""Checks for ``examples/django_app``, run in their own process by ``test_django_examples.py``.

Django's settings can be configured only once per process, and ``test_django.py`` already
configures them for the integration tests. This file uses the example's own settings, so
it runs in a separate process. Its name does not start with ``test_``, so the main test
run does not collect it.
"""

import os
from collections.abc import Callable, Iterator
from functools import partial
from http import HTTPStatus
from pathlib import Path
from typing import TYPE_CHECKING

import django
import pytest

import masoon

if TYPE_CHECKING:
    from django.http import HttpResponse

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "examples.django_app.settings")

# The example hashes the demo passwords when it is imported. Make the hasher cheaper
# first, so the tests do not spend seconds on scrypt. The hasher's strength is tested in
# test_scrypt_hasher.py; these checks test the views.
masoon.ScryptPasswordHasher = partial(masoon.ScryptPasswordHasher, ln=4)  # ty: ignore[invalid-assignment]

django.setup()

from django.test import Client  # noqa: E402

from examples.django_app import auth, settings  # noqa: E402

EXAMPLE = Path(__file__).parent.parent / "examples" / "django_app"
INITIAL_POSTS = dict(auth.POSTS)
PASSWORDS = {"alice": "alice_password", "eve": "eve_password", "bob": "bob_password"}
JSON = "application/json"


@pytest.fixture(autouse=True)
def reset_posts() -> Iterator[None]:
    """Give every check the original demo posts. Django keeps the example imported."""
    auth.POSTS.clear()
    auth.POSTS.update(INITIAL_POSTS)
    yield
    auth.POSTS.clear()
    auth.POSTS.update(INITIAL_POSTS)


@pytest.fixture
def client() -> Client:
    # CSRF checks are on, as in a real deployment. The views must still work.
    return Client(enforce_csrf_checks=True)


def log_in(client: Client, username: str) -> dict[str, str]:
    """Log in as a demo user and return the headers that carry the session token."""
    response = client.post(
        "/login",
        {"username": username, "password": PASSWORDS[username]},
        content_type=JSON,
    )
    assert response.status_code == HTTPStatus.OK
    body = response.json()
    assert body["token_type"] == "bearer"
    return {"Authorization": f"Bearer {body['access_token']}"}


def assert_not_authenticated(status_code: int, body: object, www_authenticate: str | None) -> None:
    """Check the 401 response that every authentication failure returns."""
    assert status_code == HTTPStatus.UNAUTHORIZED
    assert body == {"detail": "Not authenticated"}
    assert www_authenticate == "Bearer"


def check_not_authenticated(client: Client, method: str, path: str, **kwargs: object) -> None:
    """Send a request and check that it gets the standard 401 response."""
    response = getattr(client, method)(path, **kwargs)
    assert_not_authenticated(
        response.status_code,
        response.json(),
        response.headers.get("WWW-Authenticate"),
    )


# Login and logout


def test_login_returns_a_token_for_every_demo_user(client: Client) -> None:
    for username in PASSWORDS:
        log_in(client, username)


@pytest.mark.parametrize(
    ("username", "password"),
    [("alice", "wrong_password"), ("nobody", "alice_password")],
    ids=["wrong password", "unknown user"],
)
def test_failed_login_returns_the_same_401(client: Client, username: str, password: str) -> None:
    response = client.post(
        "/login",
        {"username": username, "password": password},
        content_type=JSON,
    )

    assert response.status_code == HTTPStatus.UNAUTHORIZED
    assert response.json() == {"detail": "Invalid username or password"}


@pytest.mark.parametrize(
    "body",
    [
        b"not json",
        b"[]",
        b'{"username": "alice"}',
        b'{"username": "alice", "password": 1}',
        b"\xff\xfe",
    ],
    ids=["not JSON", "not an object", "missing password", "password not a string", "not UTF-8"],
)
def test_malformed_login_returns_400(client: Client, body: bytes) -> None:
    response = client.post("/login", body, content_type=JSON)

    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert response.json() == {"detail": "username and password must be strings"}


def test_logout_revokes_the_session(client: Client) -> None:
    headers = log_in(client, "alice")

    logout = client.post("/logout", headers=headers)

    assert logout.status_code == HTTPStatus.NO_CONTENT
    assert logout.content == b""
    check_not_authenticated(client, "get", "/me", headers=headers)
    check_not_authenticated(client, "post", "/logout", headers=headers)


# Authentication


def test_me_returns_the_logged_in_user(client: Client) -> None:
    response = client.get("/me", headers=log_in(client, "alice"))

    assert response.status_code == HTTPStatus.OK
    assert response.json() == {"id": "1", "username": "alice"}


@pytest.mark.parametrize(
    "headers",
    [{}, {"Authorization": "Bearer not-a-real-token"}, {"Authorization": "Basic YWxpY2U6eA=="}],
    ids=["no token", "invalid token", "not a bearer token"],
)
def test_requests_without_a_valid_token_return_401(
    client: Client,
    headers: dict[str, str],
) -> None:
    check_not_authenticated(client, "get", "/me", headers=headers)
    check_not_authenticated(client, "get", "/posts/1", headers=headers)


def test_session_cookie_is_ignored(client: Client) -> None:
    token = log_in(client, "alice")["Authorization"].removeprefix("Bearer ")
    client.cookies[auth.masoon.cookie_name] = token

    check_not_authenticated(client, "get", "/me")


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("get", "/login"),
        ("get", "/logout"),
        ("post", "/me"),
        ("patch", "/posts/1"),
        ("post", "/posts/1"),
        ("get", "/posts/1/publish"),
    ],
)
def test_wrong_method_returns_405(client: Client, method: str, path: str) -> None:
    send: Callable[..., HttpResponse] = getattr(client, method)

    response = send(path, headers=log_in(client, "eve"))

    assert response.status_code == HTTPStatus.METHOD_NOT_ALLOWED


# Posts: what each demo user may do


@pytest.mark.parametrize(
    ("method", "path", "body", "expected"),
    [
        ("get", "/posts/1", None, {"alice": 200, "eve": 200, "bob": 200}),
        ("get", "/posts/2", None, {"alice": 200, "eve": 403, "bob": 403}),
        ("put", "/posts/1", {"title": "New"}, {"alice": 200, "eve": 200, "bob": 403}),
        ("put", "/posts/1", {"title": ""}, {"alice": 200, "eve": 200, "bob": 403}),
        ("put", "/posts/1", {}, {"alice": 400, "eve": 400, "bob": 400}),
        ("delete", "/posts/1", None, {"alice": 403, "eve": 403, "bob": 403}),
        ("delete", "/posts/2", None, {"alice": 204, "eve": 403, "bob": 403}),
        ("post", "/posts/2/publish", None, {"alice": 403, "eve": 200, "bob": 403}),
        ("get", "/posts/999", None, {"alice": 404, "eve": 404, "bob": 404}),
        ("put", "/posts/999", {"title": "New"}, {"alice": 404, "eve": 404, "bob": 404}),
        ("delete", "/posts/999", None, {"alice": 404, "eve": 404, "bob": 404}),
        # The permission is checked before the view looks for the post.
        ("post", "/posts/999/publish", None, {"alice": 403, "eve": 404, "bob": 403}),
    ],
    ids=[
        "read published",
        "read draft",
        "edit",
        "edit with empty title",
        "edit without title",
        "delete published",
        "delete draft",
        "publish",
        "read missing",
        "edit missing",
        "delete missing",
        "publish missing",
    ],
)
def test_post_permissions(
    client: Client,
    method: str,
    path: str,
    body: dict[str, str] | None,
    expected: dict[str, int],
) -> None:
    send: Callable[..., HttpResponse] = getattr(client, method)

    for username, status_code in expected.items():
        auth.POSTS.clear()
        auth.POSTS.update(INITIAL_POSTS)
        if body is None:
            response = send(path, headers=log_in(client, username))
        else:
            response = send(path, body, content_type=JSON, headers=log_in(client, username))

        assert response.status_code == status_code, username


def test_forbidden_and_not_found_bodies(client: Client) -> None:
    headers = log_in(client, "bob")

    assert client.get("/posts/2", headers=headers).json() == {"detail": "Forbidden"}
    assert client.get("/posts/999", headers=headers).json() == {"detail": "Post not found"}


# Posts: the changes are kept


def test_read_returns_the_post(client: Client) -> None:
    response = client.get("/posts/1", headers=log_in(client, "bob"))

    assert response.json() == {
        "id": "1",
        "author_id": "1",
        "title": "Hello, Masoon",
        "published": True,
    }


def test_edit_changes_the_title(client: Client) -> None:
    response = client.put(
        "/posts/1",
        {"title": "Edited by Eve"},
        content_type=JSON,
        headers=log_in(client, "eve"),
    )

    assert response.json()["title"] == "Edited by Eve"
    assert client.get("/posts/1", headers=log_in(client, "bob")).json()["title"] == "Edited by Eve"


def test_delete_removes_the_post(client: Client) -> None:
    headers = log_in(client, "alice")

    response = client.delete("/posts/2", headers=headers)

    assert response.status_code == HTTPStatus.NO_CONTENT
    assert response.content == b""
    assert "2" not in auth.POSTS
    assert client.get("/posts/2", headers=headers).status_code == HTTPStatus.NOT_FOUND


def test_publish_makes_the_draft_readable(client: Client) -> None:
    bob = log_in(client, "bob")
    assert client.get("/posts/2", headers=bob).status_code == HTTPStatus.FORBIDDEN

    response = client.post("/posts/2/publish", headers=log_in(client, "eve"))

    assert response.json()["published"] is True
    assert client.get("/posts/2", headers=bob).status_code == HTTPStatus.OK


def test_publishing_twice_returns_the_post_unchanged(client: Client) -> None:
    headers = log_in(client, "eve")

    first = client.post("/posts/2/publish", headers=headers)
    second = client.post("/posts/2/publish", headers=headers)

    assert first.json() == second.json()


# Setup


def test_settings_keep_csrf_and_add_masoon_middleware() -> None:
    assert "django.middleware.csrf.CsrfViewMiddleware" in settings.MIDDLEWARE
    assert "masoon.contrib.django.MasoonMiddleware" in settings.MIDDLEWARE


def test_example_uses_the_default_hasher_outside_tests() -> None:
    source = (EXAMPLE / "auth.py").read_text(encoding="utf-8")

    assert "hasher = ScryptPasswordHasher()" in source
