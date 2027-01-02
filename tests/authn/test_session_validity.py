"""Test the checks of the session validity when a session manager is created."""

from collections.abc import Callable
from datetime import UTC, datetime, timedelta

import pytest

from masoon.authn.sessions import MAX_SESSION_VALIDITY, AsyncSessionManager, SessionManager
from masoon.storage.memory import AsyncInMemorySessionStore, InMemorySessionStore
from masoon.types import Identity

ALICE = Identity(id="1", username="alice")
TOO_LONG = r"^Session validity must be at most 3650 days\.$"
NOT_POSITIVE = r"^Session validity must be positive\.$"

Make = Callable[[object], object]


def _sync(validity: object) -> SessionManager:
    return SessionManager(store=InMemorySessionStore(), validity=validity)  # ty: ignore[invalid-argument-type]


def _async(validity: object) -> AsyncSessionManager:
    return AsyncSessionManager(store=AsyncInMemorySessionStore(), validity=validity)  # ty: ignore[invalid-argument-type]


MANAGERS = [pytest.param(_sync, id="sync"), pytest.param(_async, id="async")]


def test_the_limit_is_3650_days() -> None:
    assert timedelta(days=3650) == MAX_SESSION_VALIDITY


@pytest.mark.parametrize("make", MANAGERS)
def test_timedelta_max_is_rejected_when_the_manager_is_created(make: Make) -> None:
    # Only the manager is created. Before, this passed, and the first create() raised
    # OverflowError during a user's login.
    with pytest.raises(ValueError, match=TOO_LONG):
        make(timedelta.max)


@pytest.mark.parametrize("make", MANAGERS)
@pytest.mark.parametrize(
    "validity",
    [
        pytest.param(MAX_SESSION_VALIDITY + timedelta(microseconds=1), id="just-over"),
        pytest.param(timedelta(days=3000 * 365), id="3000-years"),
    ],
)
def test_validity_over_the_limit_is_rejected(make: Make, validity: timedelta) -> None:
    with pytest.raises(ValueError, match=TOO_LONG):
        make(validity)


@pytest.mark.parametrize("make", MANAGERS)
@pytest.mark.parametrize(
    "validity",
    [
        pytest.param(timedelta(0), id="zero"),
        pytest.param(timedelta(days=-1), id="negative"),
        pytest.param(timedelta.min, id="most-negative"),
    ],
)
def test_validity_that_is_not_positive_is_rejected(make: Make, validity: timedelta) -> None:
    with pytest.raises(ValueError, match=NOT_POSITIVE):
        make(validity)


@pytest.mark.parametrize("make", MANAGERS)
@pytest.mark.parametrize(
    ("validity", "type_name"),
    [
        pytest.param(3600, "int", id="int"),
        pytest.param(3600.0, "float", id="float"),
        pytest.param(None, "NoneType", id="None"),
        pytest.param("1h", "str", id="str"),
        pytest.param(datetime(2026, 1, 1, tzinfo=UTC), "datetime", id="datetime"),
    ],
)
def test_validity_that_is_not_a_timedelta_is_rejected(
    make: Make, validity: object, type_name: str
) -> None:
    expected = (
        rf"^validity must be a timedelta, not {type_name}\. "
        r"For example, use timedelta\(hours=1\)\.$"
    )

    with pytest.raises(TypeError, match=expected):
        make(validity)


def test_the_limit_itself_works_sync() -> None:
    manager = _sync(MAX_SESSION_VALIDITY)

    token = manager.create(ALICE)

    assert manager.validate(token) == ALICE


async def test_the_limit_itself_works_async() -> None:
    manager = _async(MAX_SESSION_VALIDITY)

    token = await manager.create(ALICE)

    assert await manager.validate(token) == ALICE


@pytest.mark.parametrize(
    "validity",
    [
        pytest.param(timedelta(microseconds=1), id="tiny"),
        pytest.param(timedelta(hours=1), id="hour"),
        pytest.param(timedelta(days=365), id="year"),
    ],
)
async def test_ordinary_validity_works(validity: timedelta) -> None:
    sync_manager = _sync(validity)
    async_manager = _async(validity)

    assert sync_manager.create(ALICE)
    assert await async_manager.create(ALICE)
