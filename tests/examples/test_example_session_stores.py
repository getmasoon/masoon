import sqlite3
from collections.abc import Iterator
from contextlib import closing
from datetime import UTC, datetime, timedelta, timezone

import pytest

from examples.storage.sqlite_stores import SQLiteSessionStore, create_tables
from masoon.storage.memory import StoredSession

NOW = datetime(2026, 12, 28, 12, 0, tzinfo=UTC)
INDIA = timezone(timedelta(hours=5, minutes=30))


def _session(token_hash: str, expires_at: datetime, user_id: str = "1") -> StoredSession:
    return StoredSession(
        token_hash=token_hash,
        user_id=user_id,
        username=f"user-{user_id}",
        created_at=expires_at - timedelta(days=1),
        expires_at=expires_at,
    )


SESSIONS = [
    _session("past", NOW - timedelta(microseconds=1)),
    _session("now", NOW),
    # The same moment as NOW, written with another UTC offset.
    _session("now-in-india", NOW.astimezone(INDIA)),
    _session("future", NOW + timedelta(microseconds=1), user_id="2"),
    _session("much-later", NOW + timedelta(days=30), user_id="2"),
]


@pytest.fixture
def store() -> Iterator[SQLiteSessionStore]:
    with closing(sqlite3.connect(":memory:")) as connection:
        create_tables(connection)
        store = SQLiteSessionStore(connection)
        for session in SESSIONS:
            store.add(session)
        yield store


def test_sqlite_delete_expired_deletes_sessions_at_or_before_now(
    store: SQLiteSessionStore,
) -> None:
    assert store.delete_expired(NOW) == 3

    assert store.get_by_token_hash("now") is None
    assert store.get_by_token_hash("now-in-india") is None
    assert store.get_by_token_hash("future") is not None
    assert store.delete_expired(NOW) == 0


def test_sqlite_delete_expired_accepts_now_in_another_time_zone(
    store: SQLiteSessionStore,
) -> None:
    assert store.delete_expired(NOW.astimezone(INDIA)) == 3


def test_sqlite_delete_for_user_deletes_only_that_users_sessions(
    store: SQLiteSessionStore,
) -> None:
    store.delete_for_user("2")

    assert store.get_by_token_hash("future") is None
    assert store.get_by_token_hash("much-later") is None
    assert store.get_by_token_hash("now") is not None
    store.delete_for_user("unknown")


async def test_aiosqlite_store_behaves_the_same() -> None:
    aiosqlite = pytest.importorskip("aiosqlite")
    from examples.async_examples.aiosqlite_stores import (  # noqa: PLC0415
        AsyncSQLiteSessionStore,
    )
    from examples.async_examples.aiosqlite_stores import (  # noqa: PLC0415
        create_tables as create_async_tables,
    )

    async with aiosqlite.connect(":memory:") as connection:
        await create_async_tables(connection)
        store = AsyncSQLiteSessionStore(connection)
        for session in SESSIONS:
            await store.add(session)

        await store.delete_for_user("2")
        assert await store.get_by_token_hash("future") is None
        assert await store.delete_expired(NOW.astimezone(INDIA)) == 3
        assert await store.delete_expired(NOW) == 0
