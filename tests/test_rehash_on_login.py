import asyncio
import logging
from collections.abc import Awaitable, Callable

import pytest

from masoon import (
    AsyncAuthenticator,
    AsyncInMemoryUserStore,
    Authenticator,
    Identity,
    InMemoryUserStore,
    InvalidCredentialsError,
    MultiHasher,
    ScryptPasswordHasher,
    StoredUser,
)
from masoon.authn.argon2_hasher import Argon2PasswordHasher
from masoon.authn.passwords import PasswordHasher

PASSWORD = "secure-password"
ALICE = Identity(id="1", username="alice")


def _old() -> ScryptPasswordHasher:
    """Return the hasher of the stored hashes: cheaper settings than the current ones."""
    return ScryptPasswordHasher(ln=4)


def _current() -> ScryptPasswordHasher:
    return ScryptPasswordHasher(ln=5)


class Recorder:
    """Record every call of ``on_rehash``."""

    def __init__(self) -> None:
        self.calls: list[tuple[Identity, str]] = []

    def __call__(self, identity: Identity, new_hash: str) -> None:
        self.calls.append((identity, new_hash))


class FailingNeedsRehash:
    """Wrap a real hasher whose ``needs_rehash`` raises, like a broken custom hasher."""

    def __init__(self, hasher: PasswordHasher) -> None:
        self._hasher = hasher

    def hash_password(self, password: str) -> str:
        return self._hasher.hash_password(password=password)

    def verify_password(self, password: str, hashed_password: str) -> bool:
        return self._hasher.verify_password(password=password, hashed_password=hashed_password)

    def needs_rehash(self, hashed_password: str) -> bool:
        msg = f"boom {hashed_password}"
        raise RuntimeError(msg)


class UpdatableUserStore:
    """A user store that can replace a user's hash, like an UPDATE in a real database."""

    def __init__(self, hashed_password: str) -> None:
        self.users = {
            "alice": StoredUser(id="1", username="alice", hashed_password=hashed_password)
        }

    def get_by_username(self, username: str) -> StoredUser | None:
        return self.users.get(username)

    def save_hash(self, identity: Identity, new_hash: str) -> None:
        self.users[identity.username] = StoredUser(
            id=identity.id,
            username=identity.username,
            hashed_password=new_hash,
        )


class AsyncUpdatableUserStore:
    """The async version of ``UpdatableUserStore``."""

    def __init__(self, hashed_password: str) -> None:
        self._store = UpdatableUserStore(hashed_password)
        self.users = self._store.users

    async def get_by_username(self, username: str) -> StoredUser | None:
        return self._store.get_by_username(username)

    async def save_hash(self, identity: Identity, new_hash: str) -> None:
        await asyncio.sleep(0)
        self._store.save_hash(identity, new_hash)


def _store(hashed_password: str) -> InMemoryUserStore:
    store = InMemoryUserStore()
    store.add(StoredUser(id="1", username="alice", hashed_password=hashed_password))
    return store


async def _async_store(hashed_password: str) -> AsyncInMemoryUserStore:
    store = AsyncInMemoryUserStore()
    await store.add(StoredUser(id="1", username="alice", hashed_password=hashed_password))
    return store


def _cost(hashed_password: str) -> str:
    return hashed_password.split("$")[2]


# Setup


@pytest.mark.parametrize("on_rehash", ["save", 1, object()])
def test_on_rehash_that_is_not_callable_raises_type_error(on_rehash: object) -> None:
    with pytest.raises(TypeError, match="on_rehash must be a function or None"):
        Authenticator(
            store=InMemoryUserStore(),
            hasher=_current(),
            on_rehash=on_rehash,  # ty: ignore[invalid-argument-type]
        )
    with pytest.raises(TypeError, match="on_rehash must be a function or None"):
        AsyncAuthenticator(
            store=AsyncInMemoryUserStore(),
            hasher=_current(),
            on_rehash=on_rehash,  # ty: ignore[invalid-argument-type]
        )


def test_on_rehash_is_keyword_only() -> None:
    with pytest.raises(TypeError):
        Authenticator(InMemoryUserStore(), _current(), Recorder())  # ty: ignore[too-many-positional-arguments]


def test_login_without_on_rehash_returns_the_identity() -> None:
    authenticator = Authenticator(store=_store(_old().hash_password(PASSWORD)), hasher=_current())

    assert authenticator.authenticate(username="alice", password=PASSWORD) == ALICE


# Sync: when it re-hashes


def test_outdated_hash_is_rehashed_once_with_a_working_new_hash() -> None:
    recorder = Recorder()
    authenticator = Authenticator(
        store=_store(_old().hash_password(PASSWORD)),
        hasher=_current(),
        on_rehash=recorder,
    )

    assert authenticator.authenticate(username="alice", password=PASSWORD) == ALICE

    assert len(recorder.calls) == 1
    identity, new_hash = recorder.calls[0]
    assert identity == ALICE
    assert _cost(new_hash) == "ln=5,r=8,p=2"
    assert _current().verify_password(PASSWORD, new_hash)


def test_scrypt_users_move_to_argon2_after_one_login() -> None:
    store = UpdatableUserStore(_old().hash_password(PASSWORD))
    recorder = Recorder()

    def save(identity: Identity, new_hash: str) -> None:
        recorder(identity, new_hash)
        store.save_hash(identity, new_hash)

    authenticator = Authenticator(
        store=store,
        hasher=MultiHasher(Argon2PasswordHasher(), _old()),
        on_rehash=save,
    )

    assert authenticator.authenticate(username="alice", password=PASSWORD) == ALICE
    assert authenticator.authenticate(username="alice", password=PASSWORD) == ALICE

    assert len(recorder.calls) == 1
    assert recorder.calls[0][1].startswith("$argon2id$")
    stored = store.get_by_username("alice")
    assert stored is not None
    assert stored.hashed_password.startswith("$argon2id$")


# Sync: when it does not re-hash


def test_current_hash_is_not_rehashed() -> None:
    recorder = Recorder()
    authenticator = Authenticator(
        store=_store(_current().hash_password(PASSWORD)),
        hasher=_current(),
        on_rehash=recorder,
    )

    assert authenticator.authenticate(username="alice", password=PASSWORD) == ALICE
    assert recorder.calls == []


@pytest.mark.parametrize(
    ("hashed_password", "username", "password"),
    [
        pytest.param(None, "alice", "wrong-password", id="wrong-password"),
        pytest.param(None, "bob", PASSWORD, id="unknown-user"),
        pytest.param("not-a-hash", "alice", PASSWORD, id="broken-hash"),
        pytest.param(None, "alice", "\ud800", id="unencodable-password"),
    ],
)
def test_failed_login_is_not_rehashed(
    hashed_password: str | None,
    username: str,
    password: str,
) -> None:
    recorder = Recorder()
    authenticator = Authenticator(
        store=_store(hashed_password or _old().hash_password(PASSWORD)),
        hasher=_current(),
        on_rehash=recorder,
    )

    with pytest.raises(InvalidCredentialsError):
        authenticator.authenticate(username=username, password=password)
    assert recorder.calls == []


# Sync: when saving fails


def test_failing_on_rehash_still_logs_in_and_logs_a_warning(
    caplog: pytest.LogCaptureFixture,
) -> None:
    stored_hash = _old().hash_password(PASSWORD)
    new_hashes: list[str] = []

    def save(identity: Identity, new_hash: str) -> None:
        new_hashes.append(new_hash)
        msg = f"database is down, could not save {new_hash} for {identity.username}"
        raise ConnectionError(msg)

    authenticator = Authenticator(store=_store(stored_hash), hasher=_current(), on_rehash=save)

    with caplog.at_level(logging.WARNING, logger="masoon"):
        assert authenticator.authenticate(username="alice", password=PASSWORD) == ALICE

    assert len(caplog.records) == 1
    record = caplog.records[0]
    assert record.levelno == logging.WARNING
    assert "user 1" in record.getMessage()
    assert "ConnectionError" in record.getMessage()
    # Neither the hashes, the password, the username, nor the error message are logged.
    for secret in (*new_hashes, stored_hash, PASSWORD, "alice", "database is down"):
        assert secret not in caplog.text
    assert record.exc_info is None


def test_failing_needs_rehash_still_logs_in(caplog: pytest.LogCaptureFixture) -> None:
    recorder = Recorder()
    authenticator = Authenticator(
        store=_store(_old().hash_password(PASSWORD)),
        hasher=FailingNeedsRehash(_current()),
        on_rehash=recorder,
    )

    with caplog.at_level(logging.WARNING, logger="masoon"):
        assert authenticator.authenticate(username="alice", password=PASSWORD) == ALICE

    assert recorder.calls == []
    assert "RuntimeError" in caplog.text
    assert "boom" not in caplog.text


def test_login_after_a_failed_save_tries_again() -> None:
    attempts: list[str] = []

    def save(_identity: Identity, new_hash: str) -> None:
        attempts.append(new_hash)
        if len(attempts) == 1:
            raise ConnectionError

    authenticator = Authenticator(
        store=_store(_old().hash_password(PASSWORD)),
        hasher=_current(),
        on_rehash=save,
    )

    authenticator.authenticate(username="alice", password=PASSWORD)
    authenticator.authenticate(username="alice", password=PASSWORD)

    assert len(attempts) == 2


# Async


def _sync_recorder() -> tuple[Recorder, Callable[[Identity, str], None]]:
    recorder = Recorder()
    return recorder, recorder


def _async_recorder() -> tuple[Recorder, Callable[[Identity, str], Awaitable[None]]]:
    recorder = Recorder()

    async def on_rehash(identity: Identity, new_hash: str) -> None:
        await asyncio.sleep(0)
        recorder(identity, new_hash)

    return recorder, on_rehash


RECORDERS = [
    pytest.param(_sync_recorder, id="sync-callback"),
    pytest.param(_async_recorder, id="async-callback"),
]


@pytest.mark.parametrize("make_recorder", RECORDERS)
async def test_async_outdated_hash_is_rehashed_once(
    make_recorder: Callable[[], tuple[Recorder, Callable[[Identity, str], object]]],
) -> None:
    recorder, on_rehash = make_recorder()
    authenticator = AsyncAuthenticator(
        store=await _async_store(_old().hash_password(PASSWORD)),
        hasher=_current(),
        on_rehash=on_rehash,  # ty: ignore[invalid-argument-type]
    )

    assert await authenticator.authenticate(username="alice", password=PASSWORD) == ALICE

    assert len(recorder.calls) == 1
    identity, new_hash = recorder.calls[0]
    assert identity == ALICE
    assert _current().verify_password(PASSWORD, new_hash)


@pytest.mark.parametrize("make_recorder", RECORDERS)
async def test_async_current_hash_and_failed_logins_are_not_rehashed(
    make_recorder: Callable[[], tuple[Recorder, Callable[[Identity, str], object]]],
) -> None:
    recorder, on_rehash = make_recorder()
    authenticator = AsyncAuthenticator(
        store=await _async_store(_current().hash_password(PASSWORD)),
        hasher=_current(),
        on_rehash=on_rehash,  # ty: ignore[invalid-argument-type]
    )

    assert await authenticator.authenticate(username="alice", password=PASSWORD) == ALICE
    for username, password in (("alice", "wrong-password"), ("bob", PASSWORD)):
        with pytest.raises(InvalidCredentialsError):
            await authenticator.authenticate(username=username, password=password)

    assert recorder.calls == []


async def test_async_scrypt_users_move_to_argon2_after_one_login() -> None:
    store = AsyncUpdatableUserStore(_old().hash_password(PASSWORD))
    saved: list[str] = []

    async def save(identity: Identity, new_hash: str) -> None:
        saved.append(new_hash)
        await store.save_hash(identity, new_hash)

    authenticator = AsyncAuthenticator(
        store=store,
        hasher=MultiHasher(Argon2PasswordHasher(), _old()),
        on_rehash=save,
    )

    await authenticator.authenticate(username="alice", password=PASSWORD)
    await authenticator.authenticate(username="alice", password=PASSWORD)

    assert len(saved) == 1
    assert saved[0].startswith("$argon2id$")
    assert store.users["alice"].hashed_password == saved[0]


@pytest.mark.parametrize("fails_after_await", [False, True])
async def test_async_failing_on_rehash_still_logs_in(
    caplog: pytest.LogCaptureFixture,
    *,
    fails_after_await: bool,
) -> None:
    async def save(_identity: Identity, new_hash: str) -> None:
        if fails_after_await:
            await asyncio.sleep(0)
        msg = f"could not save {new_hash}"
        raise ConnectionError(msg)

    authenticator = AsyncAuthenticator(
        store=await _async_store(_old().hash_password(PASSWORD)),
        hasher=_current(),
        on_rehash=save,
    )

    with caplog.at_level(logging.WARNING, logger="masoon"):
        assert await authenticator.authenticate(username="alice", password=PASSWORD) == ALICE

    assert "ConnectionError" in caplog.text
    assert "could not save" not in caplog.text


async def test_async_new_hash_is_created_in_a_worker_thread() -> None:
    threads: list[bool] = []

    class RecordingHasher(ScryptPasswordHasher):
        def hash_password(self, password: str) -> str:
            try:
                asyncio.get_running_loop()
            except RuntimeError:
                threads.append(False)
            else:
                threads.append(True)
            return super().hash_password(password)

    hasher = RecordingHasher(ln=5)
    authenticator = AsyncAuthenticator(
        store=await _async_store(_old().hash_password(PASSWORD)),
        hasher=hasher,
        on_rehash=Recorder(),
    )
    threads.clear()  # Ignore the dummy hash created in __init__.

    await authenticator.authenticate(username="alice", password=PASSWORD)

    # Created once, outside the event loop's thread.
    assert threads == [False]
