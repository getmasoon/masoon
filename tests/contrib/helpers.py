"""Helpers shared by the FastAPI, Flask, and Django integration tests.

The tests of each framework build their apps in their own way, but they use the same
users, roles, cookie names, and expected responses, and the same helpers to run session
managers and authorizers in sync or async mode.
"""

from datetime import timedelta

from asgiref.sync import async_to_sync

from masoon import (
    AsyncAuthorizer,
    AsyncInMemoryRoleAssignmentStore,
    AsyncInMemorySessionStore,
    AsyncSessionManager,
    Authorizer,
    Identity,
    InMemoryRoleAssignmentStore,
    InMemorySessionStore,
    Role,
    SessionManager,
)
from tests.fakes import FakeTime

COOKIE_NAME = "sid"
DEFAULT_COOKIE_NAME = "masoon_session"
NOT_AUTHENTICATED = {"detail": "Not authenticated"}
FORBIDDEN = {"detail": "Forbidden"}
ROLES = [Role(name="editor", permissions=frozenset({"posts:edit"}))]
MODES = ["sync", "async"]

type Sessions = SessionManager | AsyncSessionManager
type AnyAuthorizer = Authorizer | AsyncAuthorizer


def bearer(token: str) -> dict[str, str]:
    """Return the headers that send the token as a bearer token."""
    return {"Authorization": f"Bearer {token}"}


def build_session_manager(mode: str, clock: FakeTime) -> Sessions:
    """Return a sync or async session manager whose sessions are valid for one hour."""
    if mode == "async":
        return AsyncSessionManager(
            store=AsyncInMemorySessionStore(),
            validity=timedelta(hours=1),
            clock=clock,
        )
    return SessionManager(store=InMemorySessionStore(), validity=timedelta(hours=1), clock=clock)


def build_authorizer(mode: str) -> AnyAuthorizer:
    """Return a sync or async authorizer in which user 1 is an editor."""
    if mode == "async":
        async_assignments = AsyncInMemoryRoleAssignmentStore()
        async_to_sync(async_assignments.assign)(user_id="1", role_name="editor")
        return AsyncAuthorizer(roles=ROLES, assignments=async_assignments)
    assignments = InMemoryRoleAssignmentStore()
    assignments.assign(user_id="1", role_name="editor")
    return Authorizer(roles=ROLES, assignments=assignments)


def create_session(sessions: Sessions, identity: Identity) -> str:
    """Create a session with a sync or async session manager and return its token."""
    if isinstance(sessions, AsyncSessionManager):
        return async_to_sync(sessions.create)(identity)
    return sessions.create(identity)


def revoke_session(sessions: Sessions, token: str) -> None:
    """Revoke a session with a sync or async session manager."""
    if isinstance(sessions, AsyncSessionManager):
        async_to_sync(sessions.revoke)(token)
    else:
        sessions.revoke(token)
