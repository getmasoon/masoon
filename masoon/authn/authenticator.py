"""Authenticate users with a username and password."""

import asyncio
import logging
import secrets
from typing import Final

from masoon._text import is_valid_text, require_string
from masoon.authn.passwords import PasswordHasher
from masoon.errors import InvalidCredentialsError, InvalidHashError
from masoon.storage.protocols import AsyncUserStore, UserStore
from masoon.types import Identity

_logger = logging.getLogger(__name__)

_PLACEHOLDER_PASSWORD: Final = secrets.token_urlsafe(32)
"""Verified against the dummy hash when the submitted credentials cannot be used."""


def _create_dummy_hash(hasher: PasswordHasher) -> str:
    """Return a hash of a random value, used to verify passwords for unknown users."""
    return hasher.hash_password(password=secrets.token_urlsafe(32))


def _log_invalid_hash(user_id: str) -> None:
    """Warn that the stored password hash of a user cannot be used.

    Only the user ID is logged: never the hash, the password, or the username.
    """
    _logger.warning(
        "The stored password hash of user %s is invalid, so the login was rejected. "
        "Reset the user's password to fix it.",
        user_id,
    )


class Authenticator:
    """Verify a username and password against a user store."""

    def __init__(self, store: UserStore, hasher: PasswordHasher) -> None:
        """Initialize the authenticator with a user store and a password hasher.

        A dummy hash of a random value is created once, so that logins for
        unknown usernames take about as long as logins with a wrong password.
        """
        self._store = store
        self._hasher = hasher
        self._dummy_hash = _create_dummy_hash(hasher)

    def authenticate(self, username: str, password: str) -> Identity:
        """Return the identity of the user if the credentials are valid.

        Raises:
            InvalidCredentialsError: If the username does not exist, the password is
                wrong, or either cannot be encoded as UTF-8. All cases raise the same
                error. It is also raised when the stored password hash of the user is
                corrupted or cannot be used; that case is logged as a warning to the
                ``masoon`` logger, with the user ID.
            TypeError: If the username or the password is not a string.

        """
        require_string(username, "username")
        require_string(password, "password")

        if not is_valid_text(username, password):
            self._hasher.verify_password(
                password=_PLACEHOLDER_PASSWORD,
                hashed_password=self._dummy_hash,
            )
            raise InvalidCredentialsError

        user = self._store.get_by_username(username)

        if user is None:
            self._hasher.verify_password(password=password, hashed_password=self._dummy_hash)
            raise InvalidCredentialsError

        try:
            is_valid = self._hasher.verify_password(
                password=password,
                hashed_password=user.hashed_password,
            )
        except InvalidHashError:
            # Verify the dummy hash too, so this login takes as long as any other.
            self._hasher.verify_password(password=password, hashed_password=self._dummy_hash)
            _log_invalid_hash(user.id)
            raise InvalidCredentialsError from None

        if not is_valid:
            raise InvalidCredentialsError

        return Identity(id=user.id, username=user.username)


class AsyncAuthenticator:
    """Verify a username and password against an async user store.

    Password hashing is CPU-intensive, so it runs in a worker thread and does not
    block the event loop.
    """

    def __init__(self, store: AsyncUserStore, hasher: PasswordHasher) -> None:
        """Initialize the authenticator with an async user store and a password hasher.

        A dummy hash of a random value is created once, so that logins for
        unknown usernames take about as long as logins with a wrong password.
        """
        self._store = store
        self._hasher = hasher
        self._dummy_hash = _create_dummy_hash(hasher)

    async def _verify(self, password: str, hashed_password: str) -> bool:
        """Verify a password in a worker thread so the event loop is not blocked."""
        return await asyncio.to_thread(
            self._hasher.verify_password,
            password=password,
            hashed_password=hashed_password,
        )

    async def authenticate(self, username: str, password: str) -> Identity:
        """Return the identity of the user if the credentials are valid.

        Raises:
            InvalidCredentialsError: If the username does not exist, the password is
                wrong, or either cannot be encoded as UTF-8. All cases raise the same
                error. It is also raised when the stored password hash of the user is
                corrupted or cannot be used; that case is logged as a warning to the
                ``masoon`` logger, with the user ID.
            TypeError: If the username or the password is not a string.

        """
        require_string(username, "username")
        require_string(password, "password")

        if not is_valid_text(username, password):
            await self._verify(password=_PLACEHOLDER_PASSWORD, hashed_password=self._dummy_hash)
            raise InvalidCredentialsError

        user = await self._store.get_by_username(username)

        if user is None:
            await self._verify(password=password, hashed_password=self._dummy_hash)
            raise InvalidCredentialsError

        try:
            is_valid = await self._verify(password=password, hashed_password=user.hashed_password)
        except InvalidHashError:
            # Verify the dummy hash too, so this login takes as long as any other.
            await self._verify(password=password, hashed_password=self._dummy_hash)
            _log_invalid_hash(user.id)
            raise InvalidCredentialsError from None

        if not is_valid:
            raise InvalidCredentialsError

        return Identity(id=user.id, username=user.username)
