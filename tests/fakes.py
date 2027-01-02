"""Fakes shared by the tests."""

from datetime import UTC, datetime

START = datetime(2027, 1, 1, tzinfo=UTC)


class FakeTime:
    """A clock that returns a fixed time, which a test can move forward.

    Pass it as the ``clock`` of a session manager and change ``now`` to move time.
    """

    def __init__(self, start: datetime = START) -> None:
        self.now = start

    def __call__(self) -> datetime:
        return self.now
