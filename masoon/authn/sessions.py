"""Create, validate, and revoke session tokens."""

import hashlib
import secrets
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Final

from masoon._text import is_valid_text, require_string
from masoon.errors import InvalidSessionError
from masoon.storage.memory import StoredSession
from masoon.storage.protocols import AsyncSessionStore, SessionRecord, SessionStore
from masoon.types import Identity

MAX_SESSION_VALIDITY: Final = timedelta(days=3650)
"""The longest validity a session manager accepts: 3650 days, about 10 years.

A longer validity is almost always a mistake, such as a number of seconds written as
days. The limit also keeps ``now + validity`` far from the largest date Python can
represent, so creating a session cannot overflow with the system clock.
"""

_CLOCK_TIME: Final = "The clock's time"
_STORE_EXPIRES_AT: Final = "expires_at from the session store"


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _generate_token() -> str:
    return secrets.token_urlsafe(32)


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _new_session(
    identity: Identity, now: datetime, validity: timedelta
) -> tuple[str, StoredSession]:
    """Return a new random token and the session record to store for it."""
    token = _generate_token()
    session = StoredSession(
        token_hash=_hash_token(token),
        user_id=identity.id,
        username=identity.username,
        created_at=now,
        expires_at=now + validity,
    )
    return token, session


def _is_expired(session: SessionRecord, now: datetime) -> bool:
    """Return whether the session has expired. A session is invalid at its expiry time."""
    return now >= session.expires_at


def _check_validity(validity: object) -> None:
    """Check the session validity when a session manager is created.

    Checking it here, and not when a session is created, means a wrong validity fails
    when the application starts instead of during a user's login.

    Raises:
        TypeError: If the validity is not a timedelta.
        ValueError: If the validity is zero, negative, or longer than
            ``MAX_SESSION_VALIDITY``.

    """
    if not isinstance(validity, timedelta):
        msg = (
            f"validity must be a timedelta, not {type(validity).__name__}. "
            "For example, use timedelta(hours=1)."
        )
        raise TypeError(msg)

    if validity <= timedelta(0):
        msg = "Session validity must be positive."
        raise ValueError(msg)

    if validity > MAX_SESSION_VALIDITY:
        msg = f"Session validity must be at most {MAX_SESSION_VALIDITY.days} days."
        raise ValueError(msg)


def _check_aware(value: object, description: str) -> None:
    """Check that a datetime from the clock or the session store has a timezone.

    Python cannot compare a datetime without a timezone (a naive datetime) with one that
    has a timezone, and many databases drop the timezone when they store a datetime.

    Args:
        value: The value to check.
        description: What the value is, used at the start of the error message.

    Raises:
        TypeError: If the value is not a datetime, or is a naive datetime.

    """
    if not isinstance(value, datetime):
        msg = f"{description} must be a datetime, not {type(value).__name__}."
        raise TypeError(msg)

    # A datetime is naive when utcoffset() is None, even if it has a tzinfo object.
    if value.utcoffset() is None:
        msg = (
            f"{description} must be timezone-aware. Return a datetime with a timezone, "
            "such as datetime.now(UTC)."
        )
        raise TypeError(msg)


def _check_user_id(user_id: str) -> None:
    """Check a user ID before it is passed to the session store.

    Raises:
        TypeError: If the user ID is not a string.
        ValueError: If the user ID is empty or cannot be encoded as UTF-8.

    """
    require_string(user_id, "user_id")

    if not user_id:
        msg = "user_id must not be empty."
        raise ValueError(msg)

    if not is_valid_text(user_id):
        msg = "user_id must be valid text that can be encoded as UTF-8."
        raise ValueError(msg)


def _identity_from_session(session: SessionRecord) -> Identity:
    """Return the identity stored in a session record."""
    return Identity(id=session.user_id, username=session.username)


class SessionManager:
    """Manage session tokens for authenticated users.

    Tokens are random and returned only once, when the session is created.
    Only a SHA-256 hash of each token is stored.
    """

    def __init__(
        self,
        store: SessionStore,
        validity: timedelta,
        *,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        """Initialize the session manager.

        Args:
            store: The session store that keeps session records.
            validity: How long a session stays valid after it is created. It must be
                positive and at most ``MAX_SESSION_VALIDITY``, 3650 days.
            clock: A function that returns the current time as a timezone-aware
                datetime. Defaults to the system clock, in UTC. Pass a custom clock in
                tests to control time.

        Raises:
            TypeError: If the validity is not a timedelta.
            ValueError: If the validity is zero, negative, or longer than
                ``MAX_SESSION_VALIDITY``.

        """
        _check_validity(validity)
        self._store = store
        self._validity = validity
        self._clock = clock if clock is not None else _utc_now

    def create(self, identity: Identity) -> str:
        """Create a session for the identity and return its token.

        The token is returned only here. Store it on the client, for example in a
        cookie, because it cannot be recovered later.

        Raises:
            TypeError: If the clock returns a naive datetime or a value that is not a
                datetime.

        """
        token, session = _new_session(identity, self._now(), self._validity)
        self._store.add(session)
        return token

    def validate(self, token: str) -> Identity:
        """Return the identity for a valid session token.

        Expired sessions are deleted from the store.

        Raises:
            InvalidSessionError: If the token is unknown, expired, or revoked, or
                cannot be encoded as UTF-8.
            TypeError: If the token is not a string, or if the clock or the session
                store returns a naive datetime or a value that is not a datetime.

        """
        require_string(token, "token")

        if not is_valid_text(token):
            raise InvalidSessionError

        token_hash = _hash_token(token)
        session = self._store.get_by_token_hash(token_hash)

        if session is None:
            raise InvalidSessionError

        _check_aware(session.expires_at, _STORE_EXPIRES_AT)
        if _is_expired(session, self._now()):
            self._store.delete(token_hash)
            raise InvalidSessionError

        return _identity_from_session(session)

    def revoke(self, token: str) -> None:
        """Revoke a session token.

        Revoking an unknown token does nothing. A token that cannot be encoded as UTF-8
        can never be a stored session, so it is ignored in the same way.

        Raises:
            TypeError: If the token is not a string.

        """
        require_string(token, "token")

        if not is_valid_text(token):
            return

        self._store.delete(_hash_token(token))

    def revoke_all(self, user_id: str) -> None:
        """Revoke every session of the user, logging them out everywhere.

        Call it when a user changes their password, or is deleted or disabled. It also
        revokes the session of the current request. Revoking the sessions of a user who
        has none does nothing.

        Raises:
            TypeError: If the user ID is not a string.
            ValueError: If the user ID is empty or cannot be encoded as UTF-8.

        """
        _check_user_id(user_id)
        self._store.delete_for_user(user_id)

    def purge_expired(self) -> int:
        """Delete every expired session from the store and return how many were deleted.

        Expired sessions are already rejected by ``validate``, but they stay in the store
        until they are used again, so run this on a schedule to keep the store small.

        Raises:
            TypeError: If the clock returns a naive datetime or a value that is not a
                datetime.

        """
        return self._store.delete_expired(self._now())

    def _now(self) -> datetime:
        """Return the current time from the clock, after checking it has a timezone."""
        now = self._clock()
        _check_aware(now, _CLOCK_TIME)
        return now


class AsyncSessionManager:
    """Manage session tokens for authenticated users with an async session store.

    Tokens are random and returned only once, when the session is created.
    Only a SHA-256 hash of each token is stored.
    """

    def __init__(
        self,
        store: AsyncSessionStore,
        validity: timedelta,
        *,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        """Initialize the session manager.

        Args:
            store: The async session store that keeps session records.
            validity: How long a session stays valid after it is created. It must be
                positive and at most ``MAX_SESSION_VALIDITY``, 3650 days.
            clock: A function that returns the current time as a timezone-aware
                datetime. Defaults to the system clock, in UTC. Pass a custom clock in
                tests to control time.

        Raises:
            TypeError: If the validity is not a timedelta.
            ValueError: If the validity is zero, negative, or longer than
                ``MAX_SESSION_VALIDITY``.

        """
        _check_validity(validity)
        self._store = store
        self._validity = validity
        self._clock = clock if clock is not None else _utc_now

    async def create(self, identity: Identity) -> str:
        """Create a session for the identity and return its token.

        The token is returned only here. Store it on the client, for example in a
        cookie, because it cannot be recovered later.

        Raises:
            TypeError: If the clock returns a naive datetime or a value that is not a
                datetime.

        """
        token, session = _new_session(identity, self._now(), self._validity)
        await self._store.add(session)
        return token

    async def validate(self, token: str) -> Identity:
        """Return the identity for a valid session token.

        Expired sessions are deleted from the store.

        Raises:
            InvalidSessionError: If the token is unknown, expired, or revoked, or
                cannot be encoded as UTF-8.
            TypeError: If the token is not a string, or if the clock or the session
                store returns a naive datetime or a value that is not a datetime.

        """
        require_string(token, "token")

        if not is_valid_text(token):
            raise InvalidSessionError

        token_hash = _hash_token(token)
        session = await self._store.get_by_token_hash(token_hash)

        if session is None:
            raise InvalidSessionError

        _check_aware(session.expires_at, _STORE_EXPIRES_AT)
        if _is_expired(session, self._now()):
            await self._store.delete(token_hash)
            raise InvalidSessionError

        return _identity_from_session(session)

    async def revoke(self, token: str) -> None:
        """Revoke a session token.

        Revoking an unknown token does nothing. A token that cannot be encoded as UTF-8
        can never be a stored session, so it is ignored in the same way.

        Raises:
            TypeError: If the token is not a string.

        """
        require_string(token, "token")

        if not is_valid_text(token):
            return

        await self._store.delete(_hash_token(token))

    async def revoke_all(self, user_id: str) -> None:
        """Revoke every session of the user, logging them out everywhere.

        Call it when a user changes their password, or is deleted or disabled. It also
        revokes the session of the current request. Revoking the sessions of a user who
        has none does nothing.

        Raises:
            TypeError: If the user ID is not a string.
            ValueError: If the user ID is empty or cannot be encoded as UTF-8.

        """
        _check_user_id(user_id)
        await self._store.delete_for_user(user_id)

    async def purge_expired(self) -> int:
        """Delete every expired session from the store and return how many were deleted.

        Expired sessions are already rejected by ``validate``, but they stay in the store
        until they are used again, so run this on a schedule to keep the store small.

        Raises:
            TypeError: If the clock returns a naive datetime or a value that is not a
                datetime.

        """
        return await self._store.delete_expired(self._now())

    def _now(self) -> datetime:
        """Return the current time from the clock, after checking it has a timezone."""
        now = self._clock()
        _check_aware(now, _CLOCK_TIME)
        return now
