"""Provide in-memory user, session, and role assignment stores."""

import threading
from dataclasses import dataclass
from datetime import datetime

from masoon.errors import UserAlreadyExistsError
from masoon.storage.protocols import SessionRecord


@dataclass(frozen=True, slots=True)
class StoredUser:
    """Represent a user stored by an in-memory user store."""

    id: str
    username: str
    hashed_password: str


class InMemoryUserStore:
    """Store users in memory, indexed by username."""

    def __init__(self) -> None:
        """Initialize an empty user store."""
        self._users: dict[str, StoredUser] = {}

    def get_by_username(self, username: str) -> StoredUser | None:
        """Return the user with the given username, or None if not found."""
        return self._users.get(username)

    def add(self, user: StoredUser) -> None:
        """Add a user, raising an error if the username already exists."""
        if user.username in self._users:
            raise UserAlreadyExistsError(user.username)

        self._users[user.username] = user


@dataclass(frozen=True, slots=True)
class StoredSession:
    """Represent a stored session record."""

    token_hash: str
    user_id: str
    username: str
    created_at: datetime
    expires_at: datetime


class InMemorySessionStore:
    """Store sessions in memory, indexed by token hash and by user ID.

    The index by user ID lets ``delete_for_user`` find a user's sessions without looking
    at every session. The store is safe to use from several threads, but its sessions live
    only as long as the process, so use it for tests and single-process development.
    """

    def __init__(self) -> None:
        """Initialize an empty session store."""
        self._sessions: dict[str, SessionRecord] = {}
        self._token_hashes_by_user: dict[str, set[str]] = {}
        self._lock = threading.Lock()

    def add(self, session: SessionRecord) -> None:
        """Store a session, indexed by its token hash and its user ID."""
        with self._lock:
            self._remove(session.token_hash)
            self._sessions[session.token_hash] = session
            self._token_hashes_by_user.setdefault(session.user_id, set()).add(session.token_hash)

    def get_by_token_hash(self, token_hash: str) -> SessionRecord | None:
        """Return the session with the given token hash, or None if not found."""
        return self._sessions.get(token_hash)

    def delete(self, token_hash: str) -> None:
        """Delete a session if it exists."""
        with self._lock:
            self._remove(token_hash)

    def delete_for_user(self, user_id: str) -> None:
        """Delete every session of the user. Do nothing if the user has none."""
        with self._lock:
            for token_hash in self._token_hashes_by_user.pop(user_id, set()):
                self._sessions.pop(token_hash, None)

    def delete_expired(self, now: datetime) -> int:
        """Delete sessions that expire at or before ``now`` and return how many there were."""
        with self._lock:
            expired = [
                token_hash
                for token_hash, session in self._sessions.items()
                if session.expires_at <= now
            ]
            for token_hash in expired:
                self._remove(token_hash)
            return len(expired)

    def _remove(self, token_hash: str) -> None:
        """Remove a session from both indexes. The caller must hold the lock."""
        session = self._sessions.pop(token_hash, None)
        if session is None:
            return

        token_hashes = self._token_hashes_by_user.get(session.user_id)
        if token_hashes is not None:
            token_hashes.discard(token_hash)
            if not token_hashes:
                del self._token_hashes_by_user[session.user_id]


class InMemoryRoleAssignmentStore:
    """Store role assignments in memory, indexed by user ID."""

    def __init__(self) -> None:
        """Initialize an empty role assignment store."""
        self._roles: dict[str, set[str]] = {}

    def assign(self, user_id: str, role_name: str) -> None:
        """Assign a role to a user. Assigning a role twice has no effect."""
        self._roles.setdefault(user_id, set()).add(role_name)

    def unassign(self, user_id: str, role_name: str) -> None:
        """Remove a role from a user. Removing a missing role does nothing."""
        self._roles.get(user_id, set()).discard(role_name)

    def get_roles(self, user_id: str) -> frozenset[str]:
        """Return the names of the roles assigned to the user."""
        return frozenset(self._roles.get(user_id, set()))


class AsyncInMemoryUserStore:
    """Store users in memory, indexed by username, with an async interface."""

    def __init__(self) -> None:
        """Initialize an empty user store."""
        self._users: dict[str, StoredUser] = {}

    async def get_by_username(self, username: str) -> StoredUser | None:
        """Return the user with the given username, or None if not found."""
        return self._users.get(username)

    async def add(self, user: StoredUser) -> None:
        """Add a user, raising an error if the username already exists."""
        if user.username in self._users:
            raise UserAlreadyExistsError(user.username)

        self._users[user.username] = user


class AsyncInMemorySessionStore:
    """Store sessions in memory, indexed by token hash and by user ID, with an async interface.

    It keeps its sessions in an ``InMemorySessionStore``, so both stores behave the same.
    """

    def __init__(self) -> None:
        """Initialize an empty session store."""
        self._store = InMemorySessionStore()

    async def add(self, session: SessionRecord) -> None:
        """Store a session, indexed by its token hash and its user ID."""
        self._store.add(session)

    async def get_by_token_hash(self, token_hash: str) -> SessionRecord | None:
        """Return the session with the given token hash, or None if not found."""
        return self._store.get_by_token_hash(token_hash)

    async def delete(self, token_hash: str) -> None:
        """Delete a session if it exists."""
        self._store.delete(token_hash)

    async def delete_for_user(self, user_id: str) -> None:
        """Delete every session of the user. Do nothing if the user has none."""
        self._store.delete_for_user(user_id)

    async def delete_expired(self, now: datetime) -> int:
        """Delete sessions that expire at or before ``now`` and return how many there were."""
        return self._store.delete_expired(now)


class AsyncInMemoryRoleAssignmentStore:
    """Store role assignments in memory, indexed by user ID, with an async interface."""

    def __init__(self) -> None:
        """Initialize an empty role assignment store."""
        self._roles: dict[str, set[str]] = {}

    async def assign(self, user_id: str, role_name: str) -> None:
        """Assign a role to a user. Assigning a role twice has no effect."""
        self._roles.setdefault(user_id, set()).add(role_name)

    async def unassign(self, user_id: str, role_name: str) -> None:
        """Remove a role from a user. Removing a missing role does nothing."""
        self._roles.get(user_id, set()).discard(role_name)

    async def get_roles(self, user_id: str) -> frozenset[str]:
        """Return the names of the roles assigned to the user."""
        return frozenset(self._roles.get(user_id, set()))
