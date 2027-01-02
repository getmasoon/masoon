"""Tests for datetimes without a timezone from the clock or the session store.

Python cannot compare a naive datetime with an aware one, and many databases drop the
timezone when they store a datetime. The session managers raise a TypeError that says
which side is wrong, instead of Python's comparison error.
"""

import inspect
from collections.abc import Awaitable, Callable
from dataclasses import replace
from datetime import UTC, datetime, timedelta, timezone, tzinfo

import pytest

from masoon.authn.sessions import AsyncSessionManager, SessionManager
from masoon.errors import InvalidSessionError
from masoon.storage.memory import AsyncInMemorySessionStore, InMemorySessionStore
from masoon.storage.protocols import SessionRecord
from masoon.types import Identity

ALICE = Identity(id="1", username="alice")
VALIDITY = timedelta(hours=1)
START = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)
INDIA = timezone(timedelta(hours=5, minutes=30))

MODES = ["sync", "async"]

CLOCK_NOT_AWARE = r"^The clock's time must be timezone-aware\. "
STORE_NOT_AWARE = r"^expires_at from the session store must be timezone-aware\. "


class NoOffset(tzinfo):
    """A tzinfo whose utcoffset() is None, which makes a datetime naive."""

    def utcoffset(self, dt: datetime | None) -> None:  # noqa: ARG002
        return None

    def dst(self, dt: datetime | None) -> None:  # noqa: ARG002
        return None

    def tzname(self, dt: datetime | None) -> str:  # noqa: ARG002
        return "none"


# Not the shared FakeTime from tests.fakes: this clock must also return naive datetimes
# and values that are not datetimes at all, to imitate a broken clock.
class FakeClock:
    """A clock that returns a fixed time, which a test can move forward."""

    def __init__(self, now: object = START) -> None:
        self.now = now

    def __call__(self) -> datetime:
        return self.now  # ty: ignore[invalid-explicit-return]


def _changed(session: SessionRecord | None, expires_at: object) -> SessionRecord | None:
    """Return the session with expires_at replaced, as a broken store would return it."""
    if session is None:
        return None
    return replace(session, expires_at=expires_at)  # ty: ignore[invalid-argument-type]


class BrokenSessionStore(InMemorySessionStore):
    """A session store that returns expires_at changed by a function."""

    def __init__(self, change: Callable[[datetime], object]) -> None:
        super().__init__()
        self._change = change

    def get_by_token_hash(self, token_hash: str) -> SessionRecord | None:
        session = super().get_by_token_hash(token_hash)
        return _changed(session, session and self._change(session.expires_at))


class AsyncBrokenSessionStore(AsyncInMemorySessionStore):
    """An async session store that returns expires_at changed by a function."""

    def __init__(self, change: Callable[[datetime], object]) -> None:
        super().__init__()
        self._change = change

    async def get_by_token_hash(self, token_hash: str) -> SessionRecord | None:
        session = await super().get_by_token_hash(token_hash)
        return _changed(session, session and self._change(session.expires_at))


type AnyManager = SessionManager | AsyncSessionManager


def _manager(
    mode: str,
    clock: Callable[[], datetime],
    change: Callable[[datetime], object] | None = None,
) -> tuple[AnyManager, object]:
    if mode == "sync":
        store = InMemorySessionStore() if change is None else BrokenSessionStore(change)
        return SessionManager(store=store, validity=VALIDITY, clock=clock), store
    async_store = AsyncInMemorySessionStore() if change is None else AsyncBrokenSessionStore(change)
    return AsyncSessionManager(store=async_store, validity=VALIDITY, clock=clock), async_store


async def _run[T](result: T | Awaitable[T]) -> T:
    """Return the result of a sync call, or await the result of an async one."""
    if inspect.isawaitable(result):
        return await result
    return result


# The session store


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize(
    "change",
    [
        pytest.param(lambda expires_at: expires_at.replace(tzinfo=None), id="no-tzinfo"),
        pytest.param(lambda expires_at: expires_at.replace(tzinfo=NoOffset()), id="no-offset"),
    ],
)
async def test_naive_expires_at_from_the_store_raises(
    mode: str, change: Callable[[datetime], object]
) -> None:
    manager, _ = _manager(mode, FakeClock(), change)
    token = await _run(manager.create(ALICE))

    with pytest.raises(TypeError, match=STORE_NOT_AWARE):
        await _run(manager.validate(token))


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize(
    ("change", "type_name"),
    [
        pytest.param(lambda expires_at: expires_at.isoformat(), "str", id="text"),
        pytest.param(lambda expires_at: expires_at.timestamp(), "float", id="timestamp"),
        pytest.param(lambda _expires_at: None, "NoneType", id="None"),
    ],
)
async def test_expires_at_that_is_not_a_datetime_raises(
    mode: str, change: Callable[[datetime], object], type_name: str
) -> None:
    manager, _ = _manager(mode, FakeClock(), change)
    token = await _run(manager.create(ALICE))

    message = f"^expires_at from the session store must be a datetime, not {type_name}\\.$"
    with pytest.raises(TypeError, match=message):
        await _run(manager.validate(token))


@pytest.mark.parametrize("mode", MODES)
async def test_naive_expires_at_does_not_delete_the_session(mode: str) -> None:
    manager, _ = _manager(mode, FakeClock(), lambda expires_at: expires_at.replace(tzinfo=None))
    token = await _run(manager.create(ALICE))

    with pytest.raises(TypeError, match=STORE_NOT_AWARE):
        await _run(manager.validate(token))

    # The record is still there for the developer to inspect: a deleted session would
    # raise InvalidSessionError now, instead of the same TypeError.
    with pytest.raises(TypeError, match=STORE_NOT_AWARE):
        await _run(manager.validate(token))


@pytest.mark.parametrize("mode", MODES)
async def test_expires_at_in_another_timezone_works(mode: str) -> None:
    clock = FakeClock()
    manager, _ = _manager(mode, clock, lambda expires_at: expires_at.astimezone(INDIA))
    token = await _run(manager.create(ALICE))

    assert await _run(manager.validate(token)) == ALICE

    clock.now = START + VALIDITY
    with pytest.raises(InvalidSessionError):
        await _run(manager.validate(token))


# The clock


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("method", ["create", "validate", "purge_expired"])
async def test_naive_clock_raises(mode: str, method: str) -> None:
    clock = FakeClock()
    manager, _ = _manager(mode, clock)
    token = await _run(manager.create(ALICE))
    clock.now = START.replace(tzinfo=None)

    calls = {
        "create": lambda: manager.create(ALICE),
        "validate": lambda: manager.validate(token),
        "purge_expired": manager.purge_expired,
    }

    with pytest.raises(TypeError, match=CLOCK_NOT_AWARE):
        await _run(calls[method]())


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize(
    ("now", "type_name"),
    [
        pytest.param(None, "NoneType", id="None"),
        pytest.param("2026-01-01T12:00:00+00:00", "str", id="text"),
        pytest.param(START.date(), "date", id="date"),
    ],
)
async def test_clock_that_does_not_return_a_datetime_raises(
    mode: str, now: object, type_name: str
) -> None:
    manager, _ = _manager(mode, FakeClock(now))

    with pytest.raises(
        TypeError, match=f"^The clock's time must be a datetime, not {type_name}\\.$"
    ):
        await _run(manager.create(ALICE))


@pytest.mark.parametrize("mode", MODES)
async def test_clock_with_a_tzinfo_but_no_offset_raises(mode: str) -> None:
    manager, _ = _manager(mode, FakeClock(START.replace(tzinfo=NoOffset())))

    with pytest.raises(TypeError, match=CLOCK_NOT_AWARE):
        await _run(manager.create(ALICE))


@pytest.mark.parametrize("mode", MODES)
async def test_naive_clock_never_reaches_the_store(mode: str) -> None:
    clock = FakeClock(START.replace(tzinfo=None))
    manager, _ = _manager(mode, clock)

    with pytest.raises(TypeError):
        await _run(manager.create(ALICE))

    # Nothing was stored: a later purge, with a working clock, finds no sessions.
    clock.now = START + 10 * VALIDITY
    assert await _run(manager.purge_expired()) == 0


@pytest.mark.parametrize("mode", MODES)
async def test_clock_in_another_timezone_works(mode: str) -> None:
    clock = FakeClock(START.astimezone(INDIA))
    manager, _ = _manager(mode, clock)
    token = await _run(manager.create(ALICE))

    assert await _run(manager.validate(token)) == ALICE

    clock.now = (START + VALIDITY).astimezone(INDIA)
    with pytest.raises(InvalidSessionError):
        await _run(manager.validate(token))


@pytest.mark.parametrize("mode", MODES)
async def test_purge_expired_with_a_clock_in_another_timezone(mode: str) -> None:
    # The sessions are stored in UTC, and the purge runs with a clock in India's time, so
    # the comparison has to take the offsets into account.
    clock = FakeClock(START)
    manager, _ = _manager(mode, clock)
    await _run(manager.create(ALICE))
    await _run(manager.create(ALICE))
    clock.now = START + VALIDITY
    live = await _run(manager.create(ALICE))

    # Exactly when the first two expire, in India's time. Read without their offsets, the
    # live session's 14:00 UTC would look earlier than 18:30 in India and be deleted too.
    clock.now = (START + VALIDITY).astimezone(INDIA)

    assert await _run(manager.purge_expired()) == 2
    assert await _run(manager.validate(live)) == ALICE


@pytest.mark.parametrize("mode", MODES)
async def test_default_clock_still_works(mode: str) -> None:
    manager = (
        SessionManager(store=InMemorySessionStore(), validity=VALIDITY)
        if mode == "sync"
        else AsyncSessionManager(store=AsyncInMemorySessionStore(), validity=VALIDITY)
    )
    token = await _run(manager.create(ALICE))

    assert await _run(manager.validate(token)) == ALICE
