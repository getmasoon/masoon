"""Tests for logins of users whose stored password hash cannot be used.

A corrupted hash is a problem with stored data, not with the request. The login fails
like any other failed login, takes about as long, and a warning names the user ID so the
operator can fix the account.
"""

import inspect
import logging
from collections.abc import Awaitable, Callable
from contextlib import suppress

import pytest
from fastapi import FastAPI, HTTPException, status
from fastapi.testclient import TestClient
from pydantic import BaseModel

from masoon.authn.argon2_hasher import Argon2PasswordHasher
from masoon.authn.authenticator import AsyncAuthenticator, Authenticator
from masoon.authn.passwords import PasswordHasher
from masoon.authn.scrypt_hasher import ScryptPasswordHasher
from masoon.errors import InvalidCredentialsError
from masoon.storage.memory import AsyncInMemoryUserStore, InMemoryUserStore, StoredUser
from masoon.types import Identity

PASSWORD = "password_1"
MODES = ["sync", "async"]

HASHERS: dict[str, Callable[[], PasswordHasher]] = {
    "argon2": Argon2PasswordHasher,
    "scrypt": lambda: ScryptPasswordHasher(ln=4),
}

# A broken hash of each kind, for each hasher.
BROKEN_HASHES: dict[str, Callable[["CountingHasher"], str]] = {
    "garbage": lambda _hasher: "not-a-hash",
    "empty": lambda _hasher: "",
    "truncated": lambda hasher: hasher.hash_password(password=PASSWORD)[:-10],
    # A valid hash of the right password, made by the other algorithm.
    "other-algorithm": lambda hasher: HASHERS[
        "scrypt" if hasher.algorithm == "argon2" else "argon2"
    ]().hash_password(password=PASSWORD),
}


class CountingHasher:
    """Wrap a real hasher and count how often passwords are verified."""

    def __init__(self, algorithm: str) -> None:
        self.algorithm = algorithm
        self._hasher = HASHERS[algorithm]()
        self.verify_calls = 0

    def hash_password(self, password: str) -> str:
        return self._hasher.hash_password(password=password)

    def verify_password(self, password: str, hashed_password: str) -> bool:
        self.verify_calls += 1
        return self._hasher.verify_password(password=password, hashed_password=hashed_password)

    def needs_rehash(self, hashed_password: str) -> bool:
        return self._hasher.needs_rehash(hashed_password=hashed_password)


async def _run[T](result: T | Awaitable[T]) -> T:
    """Return the result of a sync call, or await the result of an async one."""
    if inspect.isawaitable(result):
        return await result
    return result


async def _authenticator(
    mode: str, hasher: PasswordHasher, users: list[StoredUser]
) -> Authenticator | AsyncAuthenticator:
    if mode == "sync":
        store = InMemoryUserStore()
        for user in users:
            store.add(user)
        return Authenticator(store=store, hasher=hasher)
    async_store = AsyncInMemoryUserStore()
    for user in users:
        await async_store.add(user)
    return AsyncAuthenticator(store=async_store, hasher=hasher)


def _users(hasher: PasswordHasher, broken_hash: str) -> list[StoredUser]:
    return [
        StoredUser(
            id="1", username="apple", hashed_password=hasher.hash_password(password=PASSWORD)
        ),
        StoredUser(id="7", username="carol", hashed_password=broken_hash),
    ]


@pytest.fixture(params=list(HASHERS))
def hasher(request: pytest.FixtureRequest) -> CountingHasher:
    return CountingHasher(request.param)


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("kind", list(BROKEN_HASHES))
async def test_broken_hash_fails_like_a_wrong_password(
    mode: str, kind: str, hasher: CountingHasher
) -> None:
    broken_hash = BROKEN_HASHES[kind](hasher)
    authenticator = await _authenticator(mode, hasher, _users(hasher, broken_hash))

    with pytest.raises(InvalidCredentialsError) as broken:
        await _run(authenticator.authenticate(username="carol", password=PASSWORD))
    with pytest.raises(InvalidCredentialsError) as wrong:
        await _run(authenticator.authenticate(username="apple", password="wrong"))

    assert str(broken.value) == str(wrong.value)
    # Raised "from None", so the hash error does not appear in the traceback.
    assert broken.value.__cause__ is None
    assert broken.value.__suppress_context__ is True


@pytest.mark.parametrize("mode", MODES)
async def test_broken_hash_still_verifies_the_dummy_hash(mode: str, hasher: CountingHasher) -> None:
    authenticator = await _authenticator(mode, hasher, _users(hasher, "not-a-hash"))
    hasher.verify_calls = 0

    with pytest.raises(InvalidCredentialsError):
        await _run(authenticator.authenticate(username="carol", password=PASSWORD))

    # The failed check of the real hash, then the dummy hash, so the login takes as long
    # as a login with a wrong password.
    assert hasher.verify_calls == 2


@pytest.mark.parametrize("mode", MODES)
async def test_broken_hash_logs_one_warning_with_only_the_user_id(
    mode: str, hasher: CountingHasher, caplog: pytest.LogCaptureFixture
) -> None:
    broken_hash = BROKEN_HASHES["truncated"](hasher)
    authenticator = await _authenticator(mode, hasher, _users(hasher, broken_hash))

    with caplog.at_level(logging.WARNING, logger="masoon"), pytest.raises(InvalidCredentialsError):
        await _run(authenticator.authenticate(username="carol", password=PASSWORD))

    assert len(caplog.records) == 1
    record = caplog.records[0]
    assert record.levelno == logging.WARNING
    assert record.name.startswith("masoon.")
    message = record.getMessage()
    assert "user 7" in message
    assert broken_hash not in message
    assert PASSWORD not in message
    assert "carol" not in message


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize(
    ("username", "password"),
    [
        pytest.param("apple", "wrong", id="wrong-password"),
        pytest.param("nobody", PASSWORD, id="unknown-user"),
        pytest.param("apple", PASSWORD, id="correct-password"),
    ],
)
async def test_ordinary_logins_log_nothing(
    mode: str,
    username: str,
    password: str,
    hasher: CountingHasher,
    caplog: pytest.LogCaptureFixture,
) -> None:
    authenticator = await _authenticator(mode, hasher, _users(hasher, "not-a-hash"))

    with caplog.at_level(logging.DEBUG, logger="masoon"), suppress(InvalidCredentialsError):
        await _run(authenticator.authenticate(username=username, password=password))

    assert caplog.records == []


@pytest.mark.parametrize("mode", MODES)
async def test_other_users_can_still_log_in(mode: str, hasher: CountingHasher) -> None:
    authenticator = await _authenticator(mode, hasher, _users(hasher, "not-a-hash"))

    with pytest.raises(InvalidCredentialsError):
        await _run(authenticator.authenticate(username="carol", password=PASSWORD))

    identity = await _run(authenticator.authenticate(username="apple", password=PASSWORD))
    assert identity == Identity(id="1", username="apple")


# The original bug: the login route returned 500 for the user with the broken hash.


class LoginRequest(BaseModel):
    username: str
    password: str


def test_login_route_returns_401_for_a_broken_hash() -> None:
    hasher = ScryptPasswordHasher(ln=4)
    store = InMemoryUserStore()
    for user in _users(hasher, "$scrypt$garbage"):
        store.add(user)
    authenticator = Authenticator(store=store, hasher=hasher)
    app = FastAPI()

    @app.post("/login")
    def login(credentials: LoginRequest) -> dict[str, str]:
        try:
            identity = authenticator.authenticate(
                username=credentials.username, password=credentials.password
            )
        except InvalidCredentialsError:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED) from None
        return {"id": identity.id}

    client = TestClient(app, raise_server_exceptions=False)

    carol = client.post("/login", json={"username": "carol", "password": PASSWORD})
    wrong = client.post("/login", json={"username": "apple", "password": "wrong"})
    apple = client.post("/login", json={"username": "apple", "password": PASSWORD})

    assert carol.status_code == status.HTTP_401_UNAUTHORIZED
    assert carol.json() == wrong.json()
    assert apple.json() == {"id": "1"}
