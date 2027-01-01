import asyncio
import contextlib
import threading

import pytest

from masoon.authn.argon2_hasher import Argon2PasswordHasher
from masoon.authn.authenticator import AsyncAuthenticator
from masoon.errors import InvalidCredentialsError
from masoon.storage.memory import AsyncInMemoryUserStore, StoredUser
from masoon.types import Identity


class RecordingHasher:
    """Wrap a real hasher and record each verification and where it ran."""

    def __init__(self) -> None:
        self._hasher = Argon2PasswordHasher()
        self.verify_calls = 0
        self.ran_in_event_loop_thread: list[bool] = []

    def hash_password(self, password: str) -> str:
        return self._hasher.hash_password(password=password)

    def verify_password(self, password: str, hashed_password: str) -> bool:
        self.verify_calls += 1
        self.ran_in_event_loop_thread.append(_event_loop_is_running())
        return self._hasher.verify_password(password=password, hashed_password=hashed_password)

    def needs_rehash(self, hashed_password: str) -> bool:
        return self._hasher.needs_rehash(hashed_password=hashed_password)


def _event_loop_is_running() -> bool:
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return False
    return True


async def _authenticator(hasher: RecordingHasher | Argon2PasswordHasher) -> AsyncAuthenticator:
    store = AsyncInMemoryUserStore()
    await store.add(
        StoredUser(
            id="1",
            username="apple",
            hashed_password=hasher.hash_password(password="password_1"),
        ),
    )
    return AsyncAuthenticator(store=store, hasher=hasher)


@pytest.fixture
async def authenticator() -> AsyncAuthenticator:
    return await _authenticator(Argon2PasswordHasher())


async def test_correct_password(authenticator: AsyncAuthenticator) -> None:
    identity = await authenticator.authenticate(username="apple", password="password_1")

    assert identity == Identity(id="1", username="apple")


async def test_wrong_password(authenticator: AsyncAuthenticator) -> None:
    with pytest.raises(InvalidCredentialsError):
        await authenticator.authenticate(username="apple", password="password_2")


async def test_unknown_user(authenticator: AsyncAuthenticator) -> None:
    with pytest.raises(InvalidCredentialsError):
        await authenticator.authenticate(username="unknown", password="password_1")


async def test_wrong_password_and_unknown_user_have_same_error(
    authenticator: AsyncAuthenticator,
) -> None:
    with pytest.raises(InvalidCredentialsError) as wrong_password:
        await authenticator.authenticate(username="apple", password="wrong_password")

    with pytest.raises(InvalidCredentialsError) as unknown_user:
        await authenticator.authenticate(username="unknown", password="password_1")

    assert str(wrong_password.value) == str(unknown_user.value)


async def test_unknown_user_still_verifies_a_password() -> None:
    hasher = RecordingHasher()
    authenticator = AsyncAuthenticator(store=AsyncInMemoryUserStore(), hasher=hasher)

    with pytest.raises(InvalidCredentialsError):
        await authenticator.authenticate(username="unknown", password="password_1")

    assert hasher.verify_calls == 1


async def test_password_is_verified_once_per_login() -> None:
    hasher = RecordingHasher()
    authenticator = await _authenticator(hasher)

    await authenticator.authenticate(username="apple", password="password_1")

    assert hasher.verify_calls == 1


@pytest.mark.parametrize(
    ("username", "password"),
    [("apple", "password_1"), ("apple", "wrong_password"), ("unknown", "password_1")],
)
async def test_password_verification_does_not_block_the_event_loop(
    username: str,
    password: str,
) -> None:
    hasher = RecordingHasher()
    authenticator = await _authenticator(hasher)

    with contextlib.suppress(InvalidCredentialsError):
        await authenticator.authenticate(username=username, password=password)

    assert hasher.ran_in_event_loop_thread == [False]


async def test_other_tasks_run_during_a_login() -> None:
    authenticator = await _authenticator(Argon2PasswordHasher())
    ticks = 0
    login_done = threading.Event()

    async def heartbeat() -> None:
        nonlocal ticks
        while not login_done.is_set():
            ticks += 1
            await asyncio.sleep(0.001)

    task = asyncio.create_task(heartbeat())
    await authenticator.authenticate(username="apple", password="password_1")
    login_done.set()
    await task

    assert ticks > 1
