"""Tests for the input checks in masoon._text and where the managers use them.

Bad types are a programming error and raise TypeError. Text that cannot be encoded as
UTF-8 is treated like any other wrong input: a failed login, an invalid session, or a
revoke that does nothing.
"""

import inspect
from collections.abc import Awaitable
from datetime import datetime, timedelta

import pytest
from fastapi import FastAPI, HTTPException, status
from fastapi.testclient import TestClient
from pydantic import BaseModel

from masoon._text import is_valid_text, require_string
from masoon.authn.authenticator import AsyncAuthenticator, Authenticator
from masoon.authn.scrypt_hasher import ScryptPasswordHasher
from masoon.authn.sessions import AsyncSessionManager, SessionManager
from masoon.errors import InvalidCredentialsError, InvalidSessionError
from masoon.storage.memory import (
    AsyncInMemorySessionStore,
    AsyncInMemoryUserStore,
    InMemorySessionStore,
    InMemoryUserStore,
    StoredUser,
)
from masoon.storage.protocols import SessionRecord
from masoon.types import Identity

LONE_SURROGATE = "\ud800"
PASSWORD = "password_1"
IDENTITY = Identity(id="1", username="apple")
VALIDITY = timedelta(hours=1)

MODES = ["sync", "async"]
NOT_STRINGS = [
    pytest.param(None, "NoneType", id="None"),
    pytest.param(1, "int", id="int"),
    pytest.param(b"apple", "bytes", id="bytes"),
]


async def _run[T](result: T | Awaitable[T]) -> T:
    """Return the result of a sync call, or await the result of an async one."""
    if inspect.isawaitable(result):
        return await result
    return result


# The text helpers


@pytest.mark.parametrize(
    "values",
    [
        pytest.param(("apple",), id="ascii"),
        pytest.param(("",), id="empty"),
        pytest.param(("пароль", "密码", "🔑"), id="non-ascii"),
        pytest.param((), id="no-values"),
    ],
)
def test_text_that_can_be_encoded_is_valid(values: tuple[str, ...]) -> None:
    assert is_valid_text(*values)


@pytest.mark.parametrize(
    "values",
    [
        pytest.param((LONE_SURROGATE,), id="alone"),
        pytest.param((f"to{LONE_SURROGATE}ken",), id="in-the-middle"),
        pytest.param(("apple", LONE_SURROGATE), id="one-of-several"),
    ],
)
def test_text_with_a_lone_surrogate_is_invalid(values: tuple[str, ...]) -> None:
    assert not is_valid_text(*values)


@pytest.mark.parametrize("value", ["apple", ""])
def test_require_string_accepts_strings(value: str) -> None:
    require_string(value, "value")


@pytest.mark.parametrize(("value", "type_name"), NOT_STRINGS)
def test_require_string_names_the_parameter_and_the_type(value: object, type_name: str) -> None:
    with pytest.raises(TypeError, match=f"^token must be a string, not {type_name}\\.$"):
        require_string(value, "token")


# Authenticators


class CountingHasher:
    """Wrap a fast scrypt hasher and count how often passwords are verified."""

    def __init__(self) -> None:
        self._hasher = ScryptPasswordHasher(ln=4)
        self.verify_calls = 0

    def hash_password(self, password: str) -> str:
        return self._hasher.hash_password(password=password)

    def verify_password(self, password: str, hashed_password: str) -> bool:
        self.verify_calls += 1
        return self._hasher.verify_password(password=password, hashed_password=hashed_password)

    def needs_rehash(self, hashed_password: str) -> bool:
        return self._hasher.needs_rehash(hashed_password=hashed_password)


async def _authenticator(mode: str, hasher: CountingHasher) -> Authenticator | AsyncAuthenticator:
    user = StoredUser(id="1", username="apple", hashed_password=hasher.hash_password(PASSWORD))
    if mode == "sync":
        store = InMemoryUserStore()
        store.add(user)
        return Authenticator(store=store, hasher=hasher)
    async_store = AsyncInMemoryUserStore()
    await async_store.add(user)
    return AsyncAuthenticator(store=async_store, hasher=hasher)


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize(("value", "type_name"), NOT_STRINGS)
@pytest.mark.parametrize("field", ["username", "password"])
async def test_authenticate_rejects_credentials_that_are_not_strings(
    mode: str, field: str, value: object, type_name: str
) -> None:
    hasher = CountingHasher()
    authenticator = await _authenticator(mode, hasher)
    credentials: dict[str, object] = {"username": "apple", "password": PASSWORD, field: value}

    with pytest.raises(TypeError, match=f"^{field} must be a string, not {type_name}\\.$"):
        await _run(authenticator.authenticate(**credentials))

    # A wrong type is a programming error, so no password is verified.
    assert hasher.verify_calls == 0


@pytest.mark.parametrize("mode", MODES)
async def test_authenticate_still_works_with_valid_credentials(mode: str) -> None:
    authenticator = await _authenticator(mode, CountingHasher())

    identity = await _run(authenticator.authenticate(username="apple", password=PASSWORD))

    assert identity == IDENTITY


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize(
    ("username", "password"),
    [
        pytest.param("apple", LONE_SURROGATE, id="password"),
        pytest.param(LONE_SURROGATE, PASSWORD, id="username"),
    ],
)
async def test_authenticate_treats_unencodable_text_as_wrong_credentials(
    mode: str, username: str, password: str
) -> None:
    hasher = CountingHasher()
    authenticator = await _authenticator(mode, hasher)

    with pytest.raises(InvalidCredentialsError):
        await _run(authenticator.authenticate(username=username, password=password))

    # The dummy hash is still verified, so the response takes as long as a wrong password.
    assert hasher.verify_calls == 1


# Session managers


class RecordingSessionStore:
    """An in-memory session store that records which methods were called."""

    def __init__(self) -> None:
        self._store = InMemorySessionStore()
        self.calls: list[str] = []

    def add(self, session: SessionRecord) -> None:
        self._store.add(session)

    def get_by_token_hash(self, token_hash: str) -> SessionRecord | None:
        self.calls.append("get_by_token_hash")
        return self._store.get_by_token_hash(token_hash)

    def delete(self, token_hash: str) -> None:
        self.calls.append("delete")
        self._store.delete(token_hash)

    def delete_for_user(self, user_id: str) -> None:
        self.calls.append("delete_for_user")
        self._store.delete_for_user(user_id)

    def delete_expired(self, now: datetime) -> int:
        self.calls.append("delete_expired")
        return self._store.delete_expired(now)


class AsyncRecordingSessionStore:
    """An async in-memory session store that records which methods were called."""

    def __init__(self) -> None:
        self._store = AsyncInMemorySessionStore()
        self.calls: list[str] = []

    async def add(self, session: SessionRecord) -> None:
        await self._store.add(session)

    async def get_by_token_hash(self, token_hash: str) -> SessionRecord | None:
        self.calls.append("get_by_token_hash")
        return await self._store.get_by_token_hash(token_hash)

    async def delete(self, token_hash: str) -> None:
        self.calls.append("delete")
        await self._store.delete(token_hash)

    async def delete_for_user(self, user_id: str) -> None:
        self.calls.append("delete_for_user")
        await self._store.delete_for_user(user_id)

    async def delete_expired(self, now: datetime) -> int:
        self.calls.append("delete_expired")
        return await self._store.delete_expired(now)


type AnyStore = RecordingSessionStore | AsyncRecordingSessionStore
type AnyManager = SessionManager | AsyncSessionManager


def _session_manager(mode: str) -> tuple[AnyManager, AnyStore]:
    if mode == "sync":
        store = RecordingSessionStore()
        return SessionManager(store=store, validity=VALIDITY), store
    async_store = AsyncRecordingSessionStore()
    return AsyncSessionManager(store=async_store, validity=VALIDITY), async_store


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize(("value", "type_name"), NOT_STRINGS)
@pytest.mark.parametrize("method", ["validate", "revoke"])
async def test_token_that_is_not_a_string_is_rejected(
    mode: str, method: str, value: object, type_name: str
) -> None:
    manager, store = _session_manager(mode)

    with pytest.raises(TypeError, match=f"^token must be a string, not {type_name}\\.$"):
        await _run(getattr(manager, method)(value))

    assert store.calls == []


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("token", [LONE_SURROGATE, f"to{LONE_SURROGATE}ken"])
async def test_validate_rejects_a_token_that_cannot_be_encoded(mode: str, token: str) -> None:
    manager, store = _session_manager(mode)

    with pytest.raises(InvalidSessionError):
        await _run(manager.validate(token))

    # Such a token can never be stored, so the store is not asked.
    assert store.calls == []


@pytest.mark.parametrize("mode", MODES)
async def test_revoke_ignores_a_token_that_cannot_be_encoded(mode: str) -> None:
    manager, store = _session_manager(mode)
    token = await _run(manager.create(IDENTITY))

    assert await _run(manager.revoke(LONE_SURROGATE)) is None

    assert store.calls == []
    assert await _run(manager.validate(token)) == IDENTITY


@pytest.mark.parametrize("mode", MODES)
async def test_revoke_still_revokes_a_valid_token(mode: str) -> None:
    manager, _ = _session_manager(mode)
    token = await _run(manager.create(IDENTITY))

    await _run(manager.revoke(token))

    with pytest.raises(InvalidSessionError):
        await _run(manager.validate(token))


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("user_id", [LONE_SURROGATE, f"user{LONE_SURROGATE}"])
async def test_revoke_all_rejects_a_user_id_that_cannot_be_encoded(mode: str, user_id: str) -> None:
    manager, store = _session_manager(mode)

    with pytest.raises(ValueError, match="user_id must be valid text"):
        await _run(manager.revoke_all(user_id))

    assert store.calls == []


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize(("value", "type_name"), NOT_STRINGS)
async def test_revoke_all_names_the_type_of_a_user_id_that_is_not_a_string(
    mode: str, value: object, type_name: str
) -> None:
    manager, store = _session_manager(mode)

    with pytest.raises(TypeError, match=f"^user_id must be a string, not {type_name}\\.$"):
        await _run(manager.revoke_all(value))  # ty: ignore[invalid-argument-type]

    assert store.calls == []


# The original bug: a lone surrogate in a JSON body crashed a custom route with a 500.


class RefreshRequest(BaseModel):
    token: str


def test_custom_route_returns_401_for_a_token_that_cannot_be_encoded() -> None:
    sessions = SessionManager(store=InMemorySessionStore(), validity=VALIDITY)
    valid_token = sessions.create(IDENTITY)
    app = FastAPI()

    @app.post("/refresh")
    def refresh(body: RefreshRequest) -> dict[str, str]:
        try:
            identity = sessions.validate(body.token)
        except InvalidSessionError:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED) from None
        return {"id": identity.id}

    client = TestClient(app, raise_server_exceptions=False)
    headers = {"content-type": "application/json"}

    response = client.post("/refresh", content='{"token": "\\ud800"}', headers=headers)
    assert response.status_code == status.HTTP_401_UNAUTHORIZED

    response = client.post("/refresh", json={"token": valid_token})
    assert response.json() == {"id": "1"}
