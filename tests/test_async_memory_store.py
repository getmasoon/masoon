from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING

import pytest

from masoon.errors import UserAlreadyExistsError
from masoon.storage.memory import (
    AsyncInMemoryRoleAssignmentStore,
    AsyncInMemorySessionStore,
    AsyncInMemoryUserStore,
    StoredSession,
    StoredUser,
)

if TYPE_CHECKING:
    from masoon.storage.protocols import (
        AsyncRoleAssignmentStore,
        AsyncSessionStore,
        AsyncUserStore,
    )


@pytest.fixture
def session() -> StoredSession:
    created_at = datetime(2026, 1, 1, tzinfo=UTC)
    return StoredSession(
        token_hash="token-hash",
        user_id="1",
        username="apple",
        created_at=created_at,
        expires_at=created_at + timedelta(days=1),
    )


async def test_add_and_get_user() -> None:
    user = StoredUser(id="1", username="apple", hashed_password="fake-hash")
    store = AsyncInMemoryUserStore()
    await store.add(user)

    assert await store.get_by_username("apple") == user


async def test_unknown_user_returns_none() -> None:
    store = AsyncInMemoryUserStore()

    assert await store.get_by_username("apple") is None


async def test_add_duplicate_username_raises() -> None:
    store = AsyncInMemoryUserStore()
    await store.add(StoredUser(id="1", username="apple", hashed_password="fake-hash"))

    with pytest.raises(UserAlreadyExistsError):
        await store.add(StoredUser(id="2", username="apple", hashed_password="other-hash"))


async def test_user_stores_are_independent() -> None:
    first = AsyncInMemoryUserStore()
    second = AsyncInMemoryUserStore()
    await first.add(StoredUser(id="1", username="apple", hashed_password="fake-hash"))

    assert await second.get_by_username("apple") is None


async def test_async_user_store_implements_protocol() -> None:
    store: AsyncUserStore = AsyncInMemoryUserStore()

    assert await store.get_by_username("apple") is None


async def test_add_and_get_session(session: StoredSession) -> None:
    store = AsyncInMemorySessionStore()
    await store.add(session)

    assert await store.get_by_token_hash("token-hash") == session


async def test_unknown_session_returns_none() -> None:
    store = AsyncInMemorySessionStore()

    assert await store.get_by_token_hash("token-hash") is None


async def test_delete_session(session: StoredSession) -> None:
    store = AsyncInMemorySessionStore()
    await store.add(session)

    await store.delete("token-hash")

    assert await store.get_by_token_hash("token-hash") is None


async def test_delete_unknown_session_does_not_raise() -> None:
    store = AsyncInMemorySessionStore()

    await store.delete("token-hash")


async def test_async_session_store_implements_protocol() -> None:
    store: AsyncSessionStore = AsyncInMemorySessionStore()

    assert await store.get_by_token_hash("token-hash") is None


async def test_user_without_roles_has_empty_roles() -> None:
    store = AsyncInMemoryRoleAssignmentStore()

    assert await store.get_roles("1") == frozenset()


async def test_assign_roles() -> None:
    store = AsyncInMemoryRoleAssignmentStore()
    await store.assign(user_id="1", role_name="editor")
    await store.assign(user_id="1", role_name="viewer")

    assert await store.get_roles("1") == frozenset({"editor", "viewer"})


async def test_assign_same_role_twice() -> None:
    store = AsyncInMemoryRoleAssignmentStore()
    await store.assign(user_id="1", role_name="editor")
    await store.assign(user_id="1", role_name="editor")

    assert await store.get_roles("1") == frozenset({"editor"})


async def test_roles_are_per_user() -> None:
    store = AsyncInMemoryRoleAssignmentStore()
    await store.assign(user_id="1", role_name="editor")

    assert await store.get_roles("2") == frozenset()


async def test_unassign_role() -> None:
    store = AsyncInMemoryRoleAssignmentStore()
    await store.assign(user_id="1", role_name="editor")
    await store.assign(user_id="1", role_name="viewer")

    await store.unassign(user_id="1", role_name="editor")

    assert await store.get_roles("1") == frozenset({"viewer"})


async def test_unassign_missing_role_does_not_raise() -> None:
    store = AsyncInMemoryRoleAssignmentStore()

    await store.unassign(user_id="1", role_name="editor")

    assert await store.get_roles("1") == frozenset()


async def test_async_role_store_implements_protocol() -> None:
    store: AsyncRoleAssignmentStore = AsyncInMemoryRoleAssignmentStore()

    assert await store.get_roles("1") == frozenset()


# Deleting a user's sessions and expired sessions

EXPIRY = datetime(2026, 1, 2, tzinfo=UTC)


def _session(token_hash: str, user_id: str = "1", expires_at: datetime = EXPIRY) -> StoredSession:
    return StoredSession(
        token_hash=token_hash,
        user_id=user_id,
        username=f"user-{user_id}",
        created_at=expires_at - timedelta(days=1),
        expires_at=expires_at,
    )


async def _store_with(*sessions: StoredSession) -> AsyncInMemorySessionStore:
    store = AsyncInMemorySessionStore()
    for session in sessions:
        await store.add(session)
    return store


async def test_delete_for_user_deletes_only_that_users_sessions() -> None:
    store = await _store_with(_session("a1"), _session("a2"), _session("b1", user_id="2"))

    await store.delete_for_user("1")

    assert await store.get_by_token_hash("a1") is None
    assert await store.get_by_token_hash("a2") is None
    assert await store.get_by_token_hash("b1") is not None


async def test_delete_for_unknown_user_does_nothing() -> None:
    store = await _store_with(_session("a1"))

    await store.delete_for_user("2")

    assert await store.get_by_token_hash("a1") is not None


async def test_delete_expired_deletes_sessions_at_or_before_now() -> None:
    store = await _store_with(
        _session("past", expires_at=EXPIRY - timedelta(seconds=1)),
        _session("now", expires_at=EXPIRY),
        _session("future", expires_at=EXPIRY + timedelta(seconds=1)),
    )

    assert await store.delete_expired(EXPIRY) == 2
    assert await store.get_by_token_hash("past") is None
    assert await store.get_by_token_hash("now") is None
    assert await store.get_by_token_hash("future") is not None


async def test_delete_expired_on_an_empty_store_returns_zero() -> None:
    assert await AsyncInMemorySessionStore().delete_expired(EXPIRY) == 0
