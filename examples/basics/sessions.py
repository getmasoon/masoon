"""Keep users logged in with session tokens, and log them out.

Run it with:

    uv run python examples/basics/sessions.py
"""

from datetime import UTC, datetime, timedelta

from masoon import Identity, InMemorySessionStore, InvalidSessionError, SessionManager


class FakeClock:
    """A clock that only moves when told to, so the example can show expiry without waiting.

    In a real application, leave out the clock: ``SessionManager`` uses the current time.
    """

    def __init__(self) -> None:
        """Start the clock at a fixed time."""
        self.now = datetime(2026, 1, 1, tzinfo=UTC)

    def __call__(self) -> datetime:
        """Return the current time of the clock."""
        return self.now


clock = FakeClock()
sessions = SessionManager(
    store=InMemorySessionStore(),
    validity=timedelta(days=1),
    clock=clock,
)

alice = Identity(id="1", username="alice")

# After a successful login, create a session. Send the token to the client, for example
# in a cookie. The token is returned only here: Masoon stores only a hash of it.
token = sessions.create(alice)

# On later requests, validate the token sent by the client to get the identity back.
print(sessions.validate(token))  # Identity(id='1', username='alice')

# The session is still valid just before it expires...
clock.now += timedelta(hours=23)
print(sessions.validate(token))  # Identity(id='1', username='alice')

# ...but not after. Expired sessions raise InvalidSessionError and are deleted.
clock.now += timedelta(hours=2)
try:
    sessions.validate(token)
except InvalidSessionError as error:
    print(error)  # Invalid session.

# Logging out revokes the session, so its token stops working immediately.
token = sessions.create(alice)
sessions.revoke(token)
try:
    sessions.validate(token)
except InvalidSessionError as error:
    print(error)  # Invalid session.

# Revoking a token that no longer exists does nothing, so logging out twice is safe.
sessions.revoke(token)
print("Logged out twice without an error.")  # Logged out twice without an error.
