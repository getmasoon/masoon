"""Authenticate users with a username and password."""

import asyncio
import secrets
from typing import Final

from masoon.authn.passwords import PasswordHasher
from masoon.errors import InvalidCredentialsError
from masoon.storage.protocols import AsyncUserStore, UserStore
from masoon.types import Identity

_PLACEHOLDER_PASSWORD: Final = secrets.token_urlsafe(32)
"""Verified against the dummy hash when the submitted credentials cannot be used."""


def _create_dummy_hash(hasher: PasswordHasher) -> str:
    """Return a hash of a random value, used to verify passwords for unknown users."""
    return hasher.hash_password(password=secrets.token_urlsafe(32))


def _is_valid_text(*values: str) -> bool:
    """Return whether every value can be encoded as UTF-8.

    A string can contain lone surrogates, such as U+D800, for example when a JSON
    request escapes one. They cannot be encoded as UTF-8, so password hashers and
    databases fail on them. Such credentials can never match a stored user and are
    treated as invalid.
    """
    try:
        for value in values:
            value.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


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
                error.

        """
        if not _is_valid_text(username, password):
            self._hasher.verify_password(
                password=_PLACEHOLDER_PASSWORD,
                hashed_password=self._dummy_hash,
            )
            raise InvalidCredentialsError

        user = self._store.get_by_username(username)

        if user is None:
            self._hasher.verify_password(password=password, hashed_password=self._dummy_hash)
            raise InvalidCredentialsError

        is_valid = self._hasher.verify_password(
            password=password,
            hashed_password=user.hashed_password,
        )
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
                error.

        """
        if not _is_valid_text(username, password):
            await self._verify(password=_PLACEHOLDER_PASSWORD, hashed_password=self._dummy_hash)
            raise InvalidCredentialsError

        user = await self._store.get_by_username(username)

        if user is None:
            await self._verify(password=password, hashed_password=self._dummy_hash)
            raise InvalidCredentialsError

        is_valid = await self._verify(password=password, hashed_password=user.hashed_password)
        if not is_valid:
            raise InvalidCredentialsError

        return Identity(id=user.id, username=user.username)
