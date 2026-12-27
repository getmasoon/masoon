"""Test the Flask example app in ``examples/flask_app``.

The Flask app must behave exactly like the FastAPI example apps, so these tests check
the same scenarios as ``test_fastapi_examples.py``.
"""

import importlib
import sys
from functools import partial
from http import HTTPStatus
from pathlib import Path
from types import ModuleType

import pytest
from flask.testing import FlaskClient

import masoon

MODULE_NAME = "examples.flask_app.app"

EXAMPLE = Path(__file__).parent.parent / "examples" / "flask_app" / "app.py"

PASSWORDS = {"alice": "alice_password", "eve": "eve_password", "bob": "bob_password"}


def fresh_import(monkeypatch: pytest.MonkeyPatch) -> ModuleType:
    """Import a new copy of the example, so every test starts with the demo data.

    The example keeps its posts and stores at module level, so a post edited in one test
    would otherwise stay edited in the next.

    The example's password hasher is made cheaper while it is imported. Every test
    imports the example again and logs in several times, and the default scrypt cost
    would make these tests slow. The hasher's strength is tested in
    ``test_scrypt_hasher.py``; these tests check the routes.
    """
    monkeypatch.setattr(masoon, "ScryptPasswordHasher", partial(masoon.ScryptPasswordHasher, ln=4))
    if MODULE_NAME in sys.modules:
        monkeypatch.delitem(sys.modules, MODULE_NAME)
    return importlib.import_module(MODULE_NAME)


@pytest.fixture
def example(monkeypatch: pytest.MonkeyPatch) -> ModuleType:
    return fresh_import(monkeypatch)


@pytest.fixture
def client(example: ModuleType) -> FlaskClient:
    return example.app.test_client()


def log_in(client: FlaskClient, username: str) -> dict[str, str]:
    """Log in as a demo user and return the headers that carry the session token."""
    response = client.post(
        "/login",
        json={"username": username, "password": PASSWORDS[username]},
    )
    assert response.status_code == HTTPStatus.OK
    body = response.get_json()
    assert body["token_type"] == "bearer"
    return {"Authorization": f"Bearer {body['access_token']}"}


# Login and logout


def test_login_returns_a_token_for_every_demo_user(client: FlaskClient) -> None:
    for username in PASSWORDS:
        log_in(client, username)


@pytest.mark.parametrize(
    ("username", "password"),
    [("alice", "wrong_password"), ("mallory", "alice_password")],
    ids=["wrong-password", "unknown-user"],
)
def test_failed_logins_look_the_same(client: FlaskClient, username: str, password: str) -> None:
    response = client.post("/login", json={"username": username, "password": password})

    assert response.status_code == HTTPStatus.UNAUTHORIZED
    assert response.get_json() == {"detail": "Invalid username or password"}


@pytest.mark.parametrize(
    "body",
    [None, "not json", {"username": "alice"}, {"username": "alice", "password": 1}, ["alice"]],
    ids=["no-body", "not-json", "missing-password", "password-not-a-string", "not-an-object"],
)
def test_login_with_a_bad_body_returns_400(client: FlaskClient, body: object) -> None:
    if isinstance(body, str):
        response = client.post("/login", data=body, content_type="application/json")
    else:
        response = client.post("/login", json=body)

    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert response.get_json() == {"detail": "username and password must be strings"}


def test_me_returns_the_logged_in_user(client: FlaskClient) -> None:
    response = client.get("/me", headers=log_in(client, "alice"))

    assert response.status_code == HTTPStatus.OK
    assert response.get_json() == {"id": "1", "username": "alice"}


def test_me_without_a_token_returns_401(client: FlaskClient) -> None:
    response = client.get("/me")

    assert response.status_code == HTTPStatus.UNAUTHORIZED
    assert response.get_json() == {"detail": "Not authenticated"}
    assert response.headers["WWW-Authenticate"] == "Bearer"


def test_session_cookie_is_ignored(client: FlaskClient) -> None:
    token = log_in(client, "alice")["Authorization"].removeprefix("Bearer ")
    client.set_cookie("masoon_session", token)

    response = client.get("/me")

    assert response.status_code == HTTPStatus.UNAUTHORIZED


def test_logout_revokes_the_token(client: FlaskClient) -> None:
    headers = log_in(client, "alice")

    response = client.post("/logout", headers=headers)

    assert response.status_code == HTTPStatus.NO_CONTENT
    assert response.get_data() == b""
    assert client.get("/me", headers=headers).status_code == HTTPStatus.UNAUTHORIZED
    assert client.post("/logout", headers=headers).status_code == HTTPStatus.UNAUTHORIZED


# Every protected route needs a valid session token


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("post", "/logout"),
        ("get", "/me"),
        ("get", "/posts/1"),
        ("put", "/posts/1"),
        ("delete", "/posts/2"),
        ("post", "/posts/2/publish"),
    ],
)
def test_protected_routes_need_a_token(client: FlaskClient, method: str, path: str) -> None:
    response = getattr(client, method)(path, json={"title": "New title"})

    assert response.status_code == HTTPStatus.UNAUTHORIZED
    assert response.get_json() == {"detail": "Not authenticated"}


# Reading posts


@pytest.mark.parametrize(
    ("username", "post_id", "expected_status"),
    [
        ("bob", "1", HTTPStatus.OK),
        ("bob", "2", HTTPStatus.FORBIDDEN),
        ("alice", "2", HTTPStatus.OK),
        ("eve", "2", HTTPStatus.FORBIDDEN),
    ],
    ids=["published", "someone-elses-draft", "own-draft", "editor-cannot-read-drafts"],
)
def test_read_post(
    client: FlaskClient,
    username: str,
    post_id: str,
    expected_status: HTTPStatus,
) -> None:
    response = client.get(f"/posts/{post_id}", headers=log_in(client, username))

    assert response.status_code == expected_status


def test_read_post_returns_the_post(client: FlaskClient) -> None:
    response = client.get("/posts/1", headers=log_in(client, "bob"))

    assert response.get_json() == {
        "id": "1",
        "author_id": "1",
        "title": "Hello, Masoon",
        "published": True,
    }


def test_read_missing_post_returns_404(client: FlaskClient) -> None:
    response = client.get("/posts/999", headers=log_in(client, "alice"))

    assert response.status_code == HTTPStatus.NOT_FOUND
    assert response.get_json() == {"detail": "Post not found"}


def test_forbidden_response_does_not_explain_why(client: FlaskClient) -> None:
    response = client.get("/posts/2", headers=log_in(client, "bob"))

    assert response.get_json() == {"detail": "Forbidden"}


# Editing posts


@pytest.mark.parametrize("username", ["alice", "eve"], ids=["author", "editor"])
def test_author_and_editor_can_edit(client: FlaskClient, username: str) -> None:
    headers = log_in(client, username)

    response = client.put("/posts/1", json={"title": "New title"}, headers=headers)

    assert response.status_code == HTTPStatus.OK
    assert response.get_json()["title"] == "New title"
    assert client.get("/posts/1", headers=headers).get_json()["title"] == "New title"


def test_reader_cannot_edit(client: FlaskClient) -> None:
    headers = log_in(client, "bob")

    response = client.put("/posts/1", json={"title": "Hacked"}, headers=headers)

    assert response.status_code == HTTPStatus.FORBIDDEN
    assert client.get("/posts/1", headers=headers).get_json()["title"] == "Hello, Masoon"


def test_edit_missing_post_returns_404(client: FlaskClient) -> None:
    response = client.put("/posts/999", json={"title": "New title"}, headers=log_in(client, "eve"))

    assert response.status_code == HTTPStatus.NOT_FOUND


@pytest.mark.parametrize(
    "body",
    [None, {}, {"title": 1}],
    ids=["no-body", "missing-title", "title-not-a-string"],
)
def test_edit_with_a_bad_body_returns_400(client: FlaskClient, body: object) -> None:
    response = client.put("/posts/1", json=body, headers=log_in(client, "alice"))

    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert response.get_json() == {"detail": "title must be a string"}


# Deleting posts


def test_author_can_delete_own_draft(client: FlaskClient) -> None:
    headers = log_in(client, "alice")

    response = client.delete("/posts/2", headers=headers)

    assert response.status_code == HTTPStatus.NO_CONTENT
    assert response.get_data() == b""
    assert client.get("/posts/2", headers=headers).status_code == HTTPStatus.NOT_FOUND


@pytest.mark.parametrize(
    ("username", "post_id"),
    [("alice", "1"), ("bob", "2"), ("eve", "2")],
    ids=["published-post", "someone-elses-draft", "editor"],
)
def test_delete_is_forbidden(client: FlaskClient, username: str, post_id: str) -> None:
    response = client.delete(f"/posts/{post_id}", headers=log_in(client, username))

    assert response.status_code == HTTPStatus.FORBIDDEN


def test_delete_missing_post_returns_404(client: FlaskClient) -> None:
    response = client.delete("/posts/999", headers=log_in(client, "alice"))

    assert response.status_code == HTTPStatus.NOT_FOUND


# Publishing posts


def test_editor_can_publish(client: FlaskClient) -> None:
    response = client.post("/posts/2/publish", headers=log_in(client, "eve"))

    assert response.status_code == HTTPStatus.OK
    assert response.get_json()["published"] is True
    assert client.get("/posts/2", headers=log_in(client, "bob")).status_code == HTTPStatus.OK


@pytest.mark.parametrize("username", ["alice", "bob"], ids=["author", "reader"])
def test_publish_needs_the_permission(client: FlaskClient, username: str) -> None:
    response = client.post("/posts/2/publish", headers=log_in(client, username))

    assert response.status_code == HTTPStatus.FORBIDDEN
    assert response.get_json() == {"detail": "Forbidden"}


def test_publish_missing_post_returns_404(client: FlaskClient) -> None:
    response = client.post("/posts/999/publish", headers=log_in(client, "eve"))

    assert response.status_code == HTTPStatus.NOT_FOUND


# Test isolation


def test_each_test_starts_with_the_demo_posts(example: ModuleType) -> None:
    assert example.POSTS["1"].title == "Hello, Masoon"
    assert example.POSTS["2"].published is False


def test_example_uses_the_default_hasher_outside_tests() -> None:
    source = EXAMPLE.read_text(encoding="utf-8")

    assert "hasher = ScryptPasswordHasher()" in source
