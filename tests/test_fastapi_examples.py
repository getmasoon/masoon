"""Test the FastAPI example apps in ``examples/fastapi_app``.

Both apps must behave exactly the same, so every test runs against each of them.
"""

import importlib
import sys
from collections.abc import Iterator
from functools import partial
from pathlib import Path
from types import ModuleType

import pytest
from fastapi import status
from fastapi.testclient import TestClient

import masoon

APPS = ["examples.fastapi_app.app", "examples.fastapi_app.async_app"]

EXAMPLES = Path(__file__).parent.parent / "examples" / "fastapi_app"

PASSWORDS = {"alice": "alice_password", "eve": "eve_password", "bob": "bob_password"}


def fresh_import(module_name: str, monkeypatch: pytest.MonkeyPatch) -> ModuleType:
    """Import a new copy of the example, so every test starts with the demo data.

    The examples keep their posts and stores at module level, so a post edited in one
    test would otherwise stay edited in the next.

    The example's password hasher is made cheaper while it is imported. Every test
    imports the example again and logs in several times, and the default scrypt cost
    would make these tests take minutes. The hasher's strength is tested in
    ``test_scrypt_hasher.py``; these tests check the routes.
    """
    monkeypatch.setattr(masoon, "ScryptPasswordHasher", partial(masoon.ScryptPasswordHasher, ln=4))
    if module_name in sys.modules:
        monkeypatch.delitem(sys.modules, module_name)
    return importlib.import_module(module_name)


@pytest.fixture(params=APPS, ids=["sync", "async"])
def example(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> ModuleType:
    return fresh_import(request.param, monkeypatch)


@pytest.fixture
def client(example: ModuleType) -> Iterator[TestClient]:
    # The with block runs the app's lifespan, which adds the demo data to the async app.
    with TestClient(example.app) as test_client:
        yield test_client


def log_in(client: TestClient, username: str) -> dict[str, str]:
    """Log in as a demo user and return the headers that carry the session token."""
    response = client.post(
        "/login",
        json={"username": username, "password": PASSWORDS[username]},
    )
    assert response.status_code == status.HTTP_200_OK
    body = response.json()
    assert body["token_type"] == "bearer"
    return {"Authorization": f"Bearer {body['access_token']}"}


# Login and logout


def test_login_returns_a_token_for_every_demo_user(client: TestClient) -> None:
    for username in PASSWORDS:
        log_in(client, username)


@pytest.mark.parametrize(
    ("username", "password"),
    [("alice", "wrong_password"), ("mallory", "alice_password")],
    ids=["wrong-password", "unknown-user"],
)
def test_failed_logins_look_the_same(client: TestClient, username: str, password: str) -> None:
    response = client.post("/login", json={"username": username, "password": password})

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Invalid username or password"}


def test_me_returns_the_logged_in_user(client: TestClient) -> None:
    response = client.get("/me", headers=log_in(client, "alice"))

    assert response.status_code == status.HTTP_200_OK
    assert response.json() == {"id": "1", "username": "alice"}


def test_me_without_a_token_returns_401(client: TestClient) -> None:
    response = client.get("/me")

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Not authenticated"}
    assert response.headers["WWW-Authenticate"] == "Bearer"


def test_session_cookie_is_ignored(client: TestClient) -> None:
    token = log_in(client, "alice")["Authorization"].removeprefix("Bearer ")
    client.cookies.set("masoon_session", token)

    response = client.get("/me")

    assert response.status_code == status.HTTP_401_UNAUTHORIZED


def test_logout_revokes_the_token(client: TestClient) -> None:
    headers = log_in(client, "alice")

    assert client.post("/logout", headers=headers).status_code == status.HTTP_204_NO_CONTENT
    assert client.get("/me", headers=headers).status_code == status.HTTP_401_UNAUTHORIZED
    assert client.post("/logout", headers=headers).status_code == status.HTTP_401_UNAUTHORIZED


# Reading posts


@pytest.mark.parametrize(
    ("username", "post_id", "expected_status"),
    [
        ("bob", "1", status.HTTP_200_OK),
        ("bob", "2", status.HTTP_403_FORBIDDEN),
        ("alice", "2", status.HTTP_200_OK),
        ("eve", "2", status.HTTP_403_FORBIDDEN),
    ],
    ids=["published", "someone-elses-draft", "own-draft", "editor-cannot-read-drafts"],
)
def test_read_post(client: TestClient, username: str, post_id: str, expected_status: int) -> None:
    response = client.get(f"/posts/{post_id}", headers=log_in(client, username))

    assert response.status_code == expected_status


def test_read_missing_post_returns_404(client: TestClient) -> None:
    response = client.get("/posts/999", headers=log_in(client, "alice"))

    assert response.status_code == status.HTTP_404_NOT_FOUND
    assert response.json() == {"detail": "Post not found"}


def test_read_post_without_a_token_returns_401(client: TestClient) -> None:
    assert client.get("/posts/1").status_code == status.HTTP_401_UNAUTHORIZED


def test_forbidden_response_does_not_explain_why(client: TestClient) -> None:
    response = client.get("/posts/2", headers=log_in(client, "bob"))

    assert response.json() == {"detail": "Forbidden"}


# Editing posts


@pytest.mark.parametrize("username", ["alice", "eve"], ids=["author", "editor"])
def test_author_and_editor_can_edit(client: TestClient, username: str) -> None:
    headers = log_in(client, username)

    response = client.put("/posts/1", json={"title": "New title"}, headers=headers)

    assert response.status_code == status.HTTP_200_OK
    assert response.json()["title"] == "New title"
    assert client.get("/posts/1", headers=headers).json()["title"] == "New title"


def test_reader_cannot_edit(client: TestClient) -> None:
    headers = log_in(client, "bob")

    response = client.put("/posts/1", json={"title": "Hacked"}, headers=headers)

    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert client.get("/posts/1", headers=headers).json()["title"] == "Hello, Masoon"


# Deleting posts


def test_author_can_delete_own_draft(client: TestClient) -> None:
    headers = log_in(client, "alice")

    assert client.delete("/posts/2", headers=headers).status_code == status.HTTP_204_NO_CONTENT
    assert client.get("/posts/2", headers=headers).status_code == status.HTTP_404_NOT_FOUND


@pytest.mark.parametrize(
    ("username", "post_id"),
    [("alice", "1"), ("bob", "2"), ("eve", "2")],
    ids=["published-post", "someone-elses-draft", "editor"],
)
def test_delete_is_forbidden(client: TestClient, username: str, post_id: str) -> None:
    response = client.delete(f"/posts/{post_id}", headers=log_in(client, username))

    assert response.status_code == status.HTTP_403_FORBIDDEN


# Publishing posts


def test_editor_can_publish(client: TestClient) -> None:
    response = client.post("/posts/2/publish", headers=log_in(client, "eve"))

    assert response.status_code == status.HTTP_200_OK
    assert response.json()["published"] is True
    assert client.get("/posts/2", headers=log_in(client, "bob")).status_code == status.HTTP_200_OK


@pytest.mark.parametrize("username", ["alice", "bob"], ids=["author", "reader"])
def test_publish_needs_the_permission(client: TestClient, username: str) -> None:
    response = client.post("/posts/2/publish", headers=log_in(client, username))

    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert response.json() == {"detail": "Forbidden"}


def test_publish_missing_post_returns_404(client: TestClient) -> None:
    response = client.post("/posts/999/publish", headers=log_in(client, "eve"))

    assert response.status_code == status.HTTP_404_NOT_FOUND


# Test isolation and restarts


def test_each_test_starts_with_the_demo_posts(example: ModuleType) -> None:
    assert example.POSTS["1"].title == "Hello, Masoon"
    assert example.POSTS["2"].published is False


def test_examples_use_the_default_hasher_outside_tests() -> None:
    source = (EXAMPLES / "app.py").read_text(encoding="utf-8")
    async_source = (EXAMPLES / "async_app.py").read_text(encoding="utf-8")

    assert "hasher = ScryptPasswordHasher()" in source
    assert "hasher = ScryptPasswordHasher()" in async_source


@pytest.mark.parametrize("module_name", APPS, ids=["sync", "async"])
def test_app_can_start_twice_in_one_process(
    module_name: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = fresh_import(module_name, monkeypatch)

    for _ in range(2):
        with TestClient(module.app) as client:
            log_in(client, "alice")
