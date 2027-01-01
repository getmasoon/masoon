import asyncio
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from masoon import (
    AsyncAuthenticator,
    AsyncInMemoryUserStore,
    Authenticator,
    Identity,
    InMemoryUserStore,
    InvalidCredentialsError,
    ScryptPasswordHasher,
    StoredUser,
)

PASSWORD = "secure-password"
LOGINS = 8
LIMIT = 2


class SlowHasher:
    """Wrap a fast scrypt hasher, make every call slow, and track how many overlap."""

    def __init__(self, ln: int = 4, delay: float = 0.05) -> None:
        self._hasher = ScryptPasswordHasher(ln=ln)
        self._delay = delay
        self._lock = threading.Lock()
        self.active = 0
        self.most_active = 0
        self.calls = 0

    def reset(self) -> None:
        """Forget the calls made so far, such as the dummy hash created at startup."""
        self.active = self.most_active = self.calls = 0

    def _enter(self) -> None:
        with self._lock:
            self.active += 1
            self.calls += 1
            self.most_active = max(self.most_active, self.active)

    def _leave(self) -> None:
        with self._lock:
            self.active -= 1

    def hash_password(self, password: str) -> str:
        self._enter()
        try:
            time.sleep(self._delay)
            return self._hasher.hash_password(password=password)
        finally:
            self._leave()

    def verify_password(self, password: str, hashed_password: str) -> bool:
        self._enter()
        try:
            time.sleep(self._delay)
            return self._hasher.verify_password(password=password, hashed_password=hashed_password)
        finally:
            self._leave()

    def needs_rehash(self, hashed_password: str) -> bool:
        return self._hasher.needs_rehash(hashed_password=hashed_password)


def _users(hashed_password: str) -> list[StoredUser]:
    return [
        StoredUser(id=str(number), username=f"user{number}", hashed_password=hashed_password)
        for number in range(LOGINS)
    ]


def _authenticator(
    hasher: SlowHasher,
    *,
    hashed_password: str | None = None,
    limit: int | None = LIMIT,
    on_rehash: object = None,
) -> Authenticator:
    store = InMemoryUserStore()
    for user in _users(hashed_password or hasher.hash_password(PASSWORD)):
        store.add(user)
    authenticator = Authenticator(
        store=store,
        hasher=hasher,
        max_concurrent_hashes=limit,
        on_rehash=on_rehash,  # ty: ignore[invalid-argument-type]
    )
    hasher.reset()
    return authenticator


async def _async_authenticator(
    hasher: SlowHasher,
    *,
    hashed_password: str | None = None,
    limit: int | None = LIMIT,
    on_rehash: object = None,
) -> AsyncAuthenticator:
    store = AsyncInMemoryUserStore()
    for user in _users(hashed_password or hasher.hash_password(PASSWORD)):
        await store.add(user)
    authenticator = AsyncAuthenticator(
        store=store,
        hasher=hasher,
        max_concurrent_hashes=limit,
        on_rehash=on_rehash,  # ty: ignore[invalid-argument-type]
    )
    hasher.reset()
    return authenticator


def _login_all(authenticator: Authenticator, credentials: list[tuple[str, str]]) -> list[object]:
    """Log in with every pair of credentials at the same time, from separate threads."""

    def login(pair: tuple[str, str]) -> object:
        try:
            return authenticator.authenticate(username=pair[0], password=pair[1])
        except InvalidCredentialsError as error:
            return error

    with ThreadPoolExecutor(max_workers=len(credentials)) as pool:
        return list(pool.map(login, credentials))


async def _async_login_all(
    authenticator: AsyncAuthenticator,
    credentials: list[tuple[str, str]],
) -> list[object]:
    """Log in with every pair of credentials at the same time."""

    async def login(pair: tuple[str, str]) -> object:
        try:
            return await authenticator.authenticate(username=pair[0], password=pair[1])
        except InvalidCredentialsError as error:
            return error

    return list(await asyncio.gather(*(login(pair) for pair in credentials)))


CORRECT = [(f"user{number}", PASSWORD) for number in range(LOGINS)]
UNKNOWN = [(f"nobody{number}", PASSWORD) for number in range(LOGINS)]
MIXED = [
    ("user0", PASSWORD),
    ("user1", "wrong-password"),
    ("nobody", PASSWORD),
    ("user2", "\ud800"),
    ("user3", PASSWORD),
    ("user4", "wrong-password"),
    ("nobody2", PASSWORD),
    ("user5", PASSWORD),
]


# Sync


def test_logins_at_once_run_at_most_the_limit_of_hashes() -> None:
    hasher = SlowHasher()
    authenticator = _authenticator(hasher)

    results = _login_all(authenticator, CORRECT)

    assert results == [Identity(id=str(n), username=f"user{n}") for n in range(LOGINS)]
    # Exactly the limit, not fewer: the hashes really ran in parallel up to it.
    assert hasher.most_active == LIMIT
    assert hasher.calls == LOGINS


def test_limit_of_one_runs_hashes_one_at_a_time() -> None:
    hasher = SlowHasher()
    authenticator = _authenticator(hasher, limit=1)

    _login_all(authenticator, CORRECT)

    assert hasher.most_active == 1


@pytest.mark.parametrize("credentials", [UNKNOWN, MIXED], ids=["unknown-users", "mixed"])
def test_failed_logins_count_toward_the_limit(credentials: list[tuple[str, str]]) -> None:
    hasher = SlowHasher()
    authenticator = _authenticator(hasher)

    _login_all(authenticator, credentials)

    assert hasher.most_active == LIMIT
    assert hasher.calls == LOGINS


def test_rehashing_counts_toward_the_limit() -> None:
    hasher = SlowHasher(ln=5)
    saved: list[str] = []
    authenticator = _authenticator(
        hasher,
        hashed_password=ScryptPasswordHasher(ln=4).hash_password(PASSWORD),
        on_rehash=lambda _identity, new_hash: saved.append(new_hash),
    )

    _login_all(authenticator, CORRECT)

    assert len(saved) == LOGINS
    assert hasher.calls == 2 * LOGINS  # One verification and one new hash per login.
    assert hasher.most_active == LIMIT


def test_slot_is_given_back_after_an_error() -> None:
    hasher = SlowHasher(delay=0)
    store = InMemoryUserStore()
    store.add(StoredUser(id="1", username="broken", hashed_password="not-a-hash"))
    store.add(StoredUser(id="2", username="alice", hashed_password=hasher.hash_password(PASSWORD)))
    authenticator = Authenticator(store=store, hasher=hasher, max_concurrent_hashes=1)

    for _ in range(3):
        with pytest.raises(InvalidCredentialsError):
            authenticator.authenticate(username="broken", password=PASSWORD)

    # With a lost slot, this would wait forever.
    assert authenticator.authenticate(username="alice", password=PASSWORD).id == "2"


# Async


async def test_async_logins_at_once_run_at_most_the_limit_of_hashes() -> None:
    hasher = SlowHasher()
    authenticator = await _async_authenticator(hasher)

    results = await _async_login_all(authenticator, CORRECT)

    assert results == [Identity(id=str(n), username=f"user{n}") for n in range(LOGINS)]
    assert hasher.most_active == LIMIT
    assert hasher.calls == LOGINS


async def test_async_limit_of_one_runs_hashes_one_at_a_time() -> None:
    hasher = SlowHasher()
    authenticator = await _async_authenticator(hasher, limit=1)

    await _async_login_all(authenticator, CORRECT)

    assert hasher.most_active == 1


@pytest.mark.parametrize("credentials", [UNKNOWN, MIXED], ids=["unknown-users", "mixed"])
async def test_async_failed_logins_count_toward_the_limit(
    credentials: list[tuple[str, str]],
) -> None:
    hasher = SlowHasher()
    authenticator = await _async_authenticator(hasher)

    await _async_login_all(authenticator, credentials)

    assert hasher.most_active == LIMIT
    assert hasher.calls == LOGINS


async def test_async_rehashing_counts_toward_the_limit() -> None:
    hasher = SlowHasher(ln=5)
    saved: list[str] = []
    authenticator = await _async_authenticator(
        hasher,
        hashed_password=ScryptPasswordHasher(ln=4).hash_password(PASSWORD),
        on_rehash=lambda _identity, new_hash: saved.append(new_hash),
    )

    await _async_login_all(authenticator, CORRECT)

    assert len(saved) == LOGINS
    assert hasher.calls == 2 * LOGINS
    assert hasher.most_active == LIMIT


async def test_async_slot_is_given_back_after_an_error() -> None:
    hasher = SlowHasher(delay=0)
    store = AsyncInMemoryUserStore()
    await store.add(StoredUser(id="1", username="broken", hashed_password="not-a-hash"))
    await store.add(
        StoredUser(id="2", username="alice", hashed_password=hasher.hash_password(PASSWORD)),
    )
    authenticator = AsyncAuthenticator(store=store, hasher=hasher, max_concurrent_hashes=1)

    for _ in range(3):
        with pytest.raises(InvalidCredentialsError):
            await authenticator.authenticate(username="broken", password=PASSWORD)

    result = await asyncio.wait_for(
        authenticator.authenticate(username="alice", password=PASSWORD),
        timeout=5,
    )
    assert result.id == "2"


async def test_async_waiting_logins_do_not_block_the_event_loop() -> None:
    hasher = SlowHasher(delay=0.1)
    authenticator = await _async_authenticator(hasher, limit=1)
    ticks = 0

    async def tick() -> None:
        nonlocal ticks
        while True:
            await asyncio.sleep(0.01)
            ticks += 1

    ticker = asyncio.create_task(tick())
    try:
        await _async_login_all(authenticator, CORRECT[:4])
    finally:
        ticker.cancel()

    # Four hashes of 0.1 s run one after another; the loop kept running meanwhile.
    assert ticks >= 10


# The setting


@pytest.mark.parametrize("authenticator_class", [Authenticator, AsyncAuthenticator])
def test_default_limit_is_the_number_of_cpu_cores(authenticator_class: type) -> None:
    store = (
        InMemoryUserStore() if authenticator_class is Authenticator else AsyncInMemoryUserStore()
    )
    authenticator = authenticator_class(store=store, hasher=ScryptPasswordHasher(ln=4))

    assert authenticator.max_concurrent_hashes == os.cpu_count()


@pytest.mark.parametrize("authenticator_class", [Authenticator, AsyncAuthenticator])
def test_default_limit_is_one_when_the_cpu_count_is_unknown(
    authenticator_class: type,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(os, "cpu_count", lambda: None)
    store = (
        InMemoryUserStore() if authenticator_class is Authenticator else AsyncInMemoryUserStore()
    )
    authenticator = authenticator_class(store=store, hasher=ScryptPasswordHasher(ln=4))

    assert authenticator.max_concurrent_hashes == 1


@pytest.mark.parametrize("authenticator_class", [Authenticator, AsyncAuthenticator])
def test_explicit_limit_is_used(authenticator_class: type) -> None:
    store = (
        InMemoryUserStore() if authenticator_class is Authenticator else AsyncInMemoryUserStore()
    )
    authenticator = authenticator_class(
        store=store,
        hasher=ScryptPasswordHasher(ln=4),
        max_concurrent_hashes=3,
    )

    assert authenticator.max_concurrent_hashes == 3


@pytest.mark.parametrize("authenticator_class", [Authenticator, AsyncAuthenticator])
@pytest.mark.parametrize("limit", [0, -1])
def test_limit_below_one_raises_value_error(authenticator_class: type, limit: int) -> None:
    with pytest.raises(ValueError, match="max_concurrent_hashes must be at least 1"):
        authenticator_class(
            store=InMemoryUserStore(),
            hasher=ScryptPasswordHasher(ln=4),
            max_concurrent_hashes=limit,
        )


@pytest.mark.parametrize("authenticator_class", [Authenticator, AsyncAuthenticator])
@pytest.mark.parametrize("limit", [1.5, "2", True, False])
def test_limit_that_is_not_an_int_raises_type_error(
    authenticator_class: type,
    limit: object,
) -> None:
    with pytest.raises(TypeError, match="max_concurrent_hashes must be an int or None"):
        authenticator_class(
            store=InMemoryUserStore(),
            hasher=ScryptPasswordHasher(ln=4),
            max_concurrent_hashes=limit,
        )


@pytest.mark.parametrize("authenticator_class", [Authenticator, AsyncAuthenticator])
def test_limit_is_keyword_only(authenticator_class: type) -> None:
    with pytest.raises(TypeError):
        authenticator_class(InMemoryUserStore(), ScryptPasswordHasher(ln=4), None, 2)
