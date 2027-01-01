from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING

import pytest

from masoon.errors import UserAlreadyExistsError
from masoon.storage.memory import (
    InMemoryRoleAssignmentStore,
    InMemorySessionStore,
    InMemoryUserStore,
    StoredSession,
    StoredUser,
)

if TYPE_CHECKING:
    from masoon.storage.protocols import (
        RoleAssignmentStore,
        SessionRecord,
        SessionStore,
        UserStore,
    )


@pytest.fixture
def session() -> StoredSession:
    return StoredSession(
        token_hash="fake-token-hash",
        user_id="1",
        username="apple",
        created_at=datetime(2026, 11, 10, tzinfo=UTC),
        expires_at=datetime(2026, 11, 12, tzinfo=UTC),
    )


def test_add_and_get_user() -> None:
    user = StoredUser(
        id="1",
        username="apple",
        hashed_password="fake-hash",
    )

    store = InMemoryUserStore()
    store.add(user)

    assert store.get_by_username("apple") == user


def test_unknown_user_returns_none() -> None:
    store = InMemoryUserStore()

    assert store.get_by_username("apple") is None


def test_add_duplicate_username_raises() -> None:
    user_1 = StoredUser(
        id="1",
        username="apple",
        hashed_password="fake-hash",
    )
    user_2 = StoredUser(
        id="2",
        username="apple",
        hashed_password="another-fake-hash",
    )

    store = InMemoryUserStore()
    store.add(user_1)

    with pytest.raises(UserAlreadyExistsError):
        store.add(user_2)


def test_in_memory_store_implements_user_store_protocol() -> None:
    store: UserStore = InMemoryUserStore()

    assert store.get_by_username("apple") is None


def test_add_and_get_session(session: StoredSession) -> None:
    store = InMemorySessionStore()
    store.add(session)

    assert store.get_by_token_hash(session.token_hash) == session


def test_unknown_session_returns_none() -> None:
    store = InMemorySessionStore()

    assert store.get_by_token_hash("unknown-hash") is None


def test_delete_session(session: StoredSession) -> None:
    store = InMemorySessionStore()
    store.add(session)

    store.delete(session.token_hash)

    assert store.get_by_token_hash(session.token_hash) is None


def test_delete_unknown_session_does_not_raise() -> None:
    store = InMemorySessionStore()

    store.delete("unknown-hash")


def test_in_memory_session_store_implements_session_store_protocol() -> None:
    store: SessionStore = InMemorySessionStore()

    assert store.get_by_token_hash("unknown-hash") is None


def test_stored_session_implements_session_record_protocol(
    session: StoredSession,
) -> None:
    record: SessionRecord = session

    assert record.username == "apple"


def test_user_without_roles_has_empty_roles() -> None:
    store = InMemoryRoleAssignmentStore()

    assert store.get_roles("1") == frozenset()


def test_assign_roles() -> None:
    store = InMemoryRoleAssignmentStore()
    store.assign("1", "editor")
    store.assign("1", "viewer")

    assert store.get_roles("1") == frozenset({"editor", "viewer"})


def test_assign_same_role_twice() -> None:
    store = InMemoryRoleAssignmentStore()
    store.assign("1", "editor")
    store.assign("1", "editor")

    assert store.get_roles("1") == frozenset({"editor"})


def test_roles_are_per_user() -> None:
    store = InMemoryRoleAssignmentStore()
    store.assign("1", "editor")

    assert store.get_roles("2") == frozenset()


def test_unassign_role() -> None:
    store = InMemoryRoleAssignmentStore()
    store.assign("1", "editor")
    store.unassign("1", "editor")

    assert store.get_roles("1") == frozenset()


def test_unassign_missing_role_does_not_raise() -> None:
    store = InMemoryRoleAssignmentStore()

    store.unassign("1", "editor")

    assert store.get_roles("1") == frozenset()


def test_in_memory_role_store_implements_role_assignment_store_protocol() -> None:
    store: RoleAssignmentStore = InMemoryRoleAssignmentStore()

    assert store.get_roles("1") == frozenset()


# Deleting a user's sessions and expired sessions

EXPIRY = datetime(2026, 11, 12, tzinfo=UTC)


def _session(token_hash: str, user_id: str = "1", expires_at: datetime = EXPIRY) -> StoredSession:
    return StoredSession(
        token_hash=token_hash,
        user_id=user_id,
        username=f"user-{user_id}",
        created_at=expires_at - timedelta(days=1),
        expires_at=expires_at,
    )


def _store_with(*sessions: StoredSession) -> InMemorySessionStore:
    store = InMemorySessionStore()
    for session in sessions:
        store.add(session)
    return store


def _index(store: InMemorySessionStore) -> dict[str, set[str]]:
    return store._token_hashes_by_user  # noqa: SLF001


def test_delete_for_user_deletes_only_that_users_sessions() -> None:
    store = _store_with(_session("a1"), _session("a2"), _session("b1", user_id="2"))

    store.delete_for_user("1")

    assert store.get_by_token_hash("a1") is None
    assert store.get_by_token_hash("a2") is None
    assert store.get_by_token_hash("b1") is not None
    assert _index(store) == {"2": {"b1"}}


def test_delete_for_unknown_user_does_nothing() -> None:
    store = _store_with(_session("a1"))

    store.delete_for_user("2")

    assert store.get_by_token_hash("a1") is not None


def test_delete_expired_deletes_sessions_at_or_before_now() -> None:
    store = _store_with(
        _session("past", expires_at=EXPIRY - timedelta(seconds=1)),
        _session("now", expires_at=EXPIRY),
        _session("future", user_id="2", expires_at=EXPIRY + timedelta(seconds=1)),
    )

    assert store.delete_expired(EXPIRY) == 2
    assert store.get_by_token_hash("past") is None
    assert store.get_by_token_hash("now") is None
    assert store.get_by_token_hash("future") is not None
    assert _index(store) == {"2": {"future"}}


def test_delete_expired_on_an_empty_store_returns_zero() -> None:
    assert InMemorySessionStore().delete_expired(EXPIRY) == 0


def test_delete_expired_twice_counts_each_session_once() -> None:
    store = _store_with(_session("a1"))

    assert store.delete_expired(EXPIRY) == 1
    assert store.delete_expired(EXPIRY) == 0


@pytest.mark.parametrize(
    "remove",
    [
        lambda store: store.delete("a1"),
        lambda store: store.delete_for_user("1"),
        lambda store: store.delete_expired(EXPIRY),
    ],
    ids=["delete", "delete_for_user", "delete_expired"],
)
def test_user_index_is_empty_after_the_last_session_is_removed(
    remove: Callable[[InMemorySessionStore], object],
) -> None:
    store = _store_with(_session("a1"))

    remove(store)

    assert _index(store) == {}


def test_adding_a_session_again_under_another_user_moves_it() -> None:
    store = _store_with(_session("a1"))

    store.add(_session("a1", user_id="2"))
    store.delete_for_user("1")

    assert store.get_by_token_hash("a1") is not None
    assert _index(store) == {"2": {"a1"}}


def test_store_stays_consistent_when_used_from_several_threads() -> None:
    store = InMemorySessionStore()

    def work(worker: int) -> None:
        for number in range(200):
            token_hash = f"{worker}-{number}"
            store.add(_session(token_hash, user_id=str(number % 3)))
            if number % 2:
                store.delete(token_hash)

    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(work, range(8)))

    for user_id in ("0", "1", "2"):
        store.delete_for_user(user_id)

    assert store.delete_expired(EXPIRY) == 0
    assert _index(store) == {}
