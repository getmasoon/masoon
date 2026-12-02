import hashlib
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import pytest

from masoon.authn.sessions import AsyncSessionManager
from masoon.errors import InvalidSessionError
from masoon.storage.memory import AsyncInMemorySessionStore
from masoon.types import Identity


class FakeTime:
    def __init__(self) -> None:
        self.now = datetime(2026, 11, 11, tzinfo=UTC)

    def __call__(self) -> datetime:
        return self.now


@dataclass(frozen=True)
class SessionFixture:
    manager: AsyncSessionManager
    clock: FakeTime
    store: AsyncInMemorySessionStore
    token: str
    identity: Identity


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


@pytest.fixture
async def create_session() -> SessionFixture:
    clock = FakeTime()
    store = AsyncInMemorySessionStore()
    manager = AsyncSessionManager(store=store, validity=timedelta(days=1), clock=clock)
    identity = Identity(id="1", username="apple")
    token = await manager.create(identity)

    return SessionFixture(
        manager=manager,
        clock=clock,
        store=store,
        token=token,
        identity=identity,
    )


async def test_create_and_validate_session(create_session: SessionFixture) -> None:
    identity = await create_session.manager.validate(create_session.token)

    assert identity == create_session.identity


async def test_session_is_stored(create_session: SessionFixture) -> None:
    session = await create_session.store.get_by_token_hash(_hash(create_session.token))

    assert session is not None
    assert session.user_id == "1"
    assert session.username == "apple"
    assert session.created_at == create_session.clock.now
    assert session.expires_at == create_session.clock.now + timedelta(days=1)


async def test_unknown_token(create_session: SessionFixture) -> None:
    with pytest.raises(InvalidSessionError):
        await create_session.manager.validate("unknown-token")


async def test_expired_session(create_session: SessionFixture) -> None:
    create_session.clock.now += timedelta(days=2)

    with pytest.raises(InvalidSessionError):
        await create_session.manager.validate(create_session.token)


async def test_expires_now(create_session: SessionFixture) -> None:
    create_session.clock.now += timedelta(days=1)

    with pytest.raises(InvalidSessionError):
        await create_session.manager.validate(create_session.token)


async def test_valid_before_expiry(create_session: SessionFixture) -> None:
    create_session.clock.now += timedelta(days=1) - timedelta(microseconds=1)

    assert await create_session.manager.validate(create_session.token) == create_session.identity


async def test_remove_expired_session(create_session: SessionFixture) -> None:
    create_session.clock.now += timedelta(days=2)

    with pytest.raises(InvalidSessionError):
        await create_session.manager.validate(create_session.token)

    assert await create_session.store.get_by_token_hash(_hash(create_session.token)) is None


async def test_revoked_token_raises(create_session: SessionFixture) -> None:
    await create_session.manager.revoke(create_session.token)

    with pytest.raises(InvalidSessionError):
        await create_session.manager.validate(create_session.token)


async def test_revoke_removes_session_from_store(create_session: SessionFixture) -> None:
    await create_session.manager.revoke(create_session.token)

    assert await create_session.store.get_by_token_hash(_hash(create_session.token)) is None


async def test_revoking_an_unknown_token(create_session: SessionFixture) -> None:
    await create_session.manager.revoke("unknown-token")

    assert await create_session.manager.validate(create_session.token) == create_session.identity


async def test_two_create_calls_give_different_tokens(create_session: SessionFixture) -> None:
    other_token = await create_session.manager.create(create_session.identity)

    assert other_token != create_session.token


async def test_only_hashed_token_is_stored(create_session: SessionFixture) -> None:
    assert await create_session.store.get_by_token_hash(create_session.token) is None
    assert await create_session.store.get_by_token_hash(_hash(create_session.token)) is not None


@pytest.mark.parametrize("validity", [timedelta(0), timedelta(seconds=-1)])
def test_invalid_validity(validity: timedelta) -> None:
    with pytest.raises(ValueError, match="must be positive"):
        AsyncSessionManager(store=AsyncInMemorySessionStore(), validity=validity)
