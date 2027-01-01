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


# Logging a user out everywhere


async def test_revoke_all_revokes_every_session_of_the_user(create_session: SessionFixture) -> None:
    manager = create_session.manager
    second_token = await manager.create(create_session.identity)
    other = Identity(id="2", username="banana")
    other_token = await manager.create(other)

    await manager.revoke_all(create_session.identity.id)

    for token in (create_session.token, second_token):
        with pytest.raises(InvalidSessionError):
            await manager.validate(token)
    assert await manager.validate(other_token) == other


async def test_revoke_all_for_a_user_without_sessions_does_nothing(
    create_session: SessionFixture,
) -> None:
    await create_session.manager.revoke_all("2")

    assert await create_session.manager.validate(create_session.token) == create_session.identity


async def test_user_can_log_in_again_after_revoke_all(create_session: SessionFixture) -> None:
    manager = create_session.manager
    await manager.revoke_all(create_session.identity.id)

    new_token = await manager.create(create_session.identity)

    assert await manager.validate(new_token) == create_session.identity


@pytest.mark.parametrize(
    ("user_id", "error"), [(1, TypeError), (None, TypeError), ("", ValueError)]
)
async def test_revoke_all_rejects_invalid_user_ids(
    create_session: SessionFixture, user_id: object, error: type[Exception]
) -> None:
    with pytest.raises(error, match="user_id"):
        await create_session.manager.revoke_all(user_id)  # ty: ignore[invalid-argument-type]

    assert await create_session.manager.validate(create_session.token) == create_session.identity


# Deleting expired sessions


async def test_purge_expired_deletes_expired_sessions(create_session: SessionFixture) -> None:
    manager = create_session.manager
    create_session.clock.now += timedelta(hours=12)
    later_token = await manager.create(create_session.identity)

    create_session.clock.now += timedelta(hours=12)  # The first session expires now.

    assert await manager.purge_expired() == 1
    assert await create_session.store.get_by_token_hash(_hash(create_session.token)) is None
    assert await manager.validate(later_token) == create_session.identity


async def test_purge_expired_keeps_sessions_that_have_not_expired(
    create_session: SessionFixture,
) -> None:
    create_session.clock.now += timedelta(days=1) - timedelta(seconds=1)

    assert await create_session.manager.purge_expired() == 0
    assert await create_session.manager.validate(create_session.token) == create_session.identity


async def test_purge_expired_on_an_empty_store_returns_zero() -> None:
    manager = AsyncSessionManager(
        store=AsyncInMemorySessionStore(),
        validity=timedelta(days=1),
    )

    assert await manager.purge_expired() == 0
