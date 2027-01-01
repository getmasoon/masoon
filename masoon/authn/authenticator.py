"""Authenticate users with a username and password."""

import asyncio
import inspect
import logging
import os
import secrets
import threading
from collections.abc import Awaitable, Callable
from typing import Final

from masoon._text import is_valid_text, require_string
from masoon.authn.passwords import PasswordHasher
from masoon.errors import InvalidCredentialsError, InvalidHashError
from masoon.storage.protocols import AsyncUserStore, UserStore
from masoon.types import Identity

_logger = logging.getLogger(__name__)

type RehashCallback = Callable[[Identity, str], None]
"""Save a new password hash for a user: called with the user's identity and the hash."""

type AsyncRehashCallback = Callable[[Identity, str], Awaitable[None] | None]
"""Like ``RehashCallback``, but it may also be an ``async`` function."""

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


def _log_rehash_failed(user_id: str, error: Exception) -> None:
    """Warn that the new password hash of a user could not be created or saved.

    Only the user ID and the type of the error are logged: never the error message,
    which can contain the values a store tried to save, the hash, or the password.
    """
    _logger.warning(
        "Could not save the new password hash of user %s (%s). The login succeeded, "
        "the old hash still works, and the next login will try again.",
        user_id,
        type(error).__name__,
    )


def _hash_limit(max_concurrent_hashes: object) -> int:
    """Return the number of hashes an authenticator may run at the same time.

    ``None`` means the number of CPU cores: hashing is CPU work, so running more hashes
    at once than there are cores is not faster, it only needs more memory.

    Raises:
        TypeError: If the limit is not an int or ``None``.
        ValueError: If the limit is less than 1.

    """
    if max_concurrent_hashes is None:
        return os.cpu_count() or 1
    if isinstance(max_concurrent_hashes, bool) or not isinstance(max_concurrent_hashes, int):
        msg = (
            "max_concurrent_hashes must be an int or None, "
            f"not {type(max_concurrent_hashes).__name__}."
        )
        raise TypeError(msg)
    if max_concurrent_hashes < 1:
        msg = "max_concurrent_hashes must be at least 1."
        raise ValueError(msg)
    return max_concurrent_hashes


def _check_on_rehash(on_rehash: object) -> None:
    """Raise TypeError unless ``on_rehash`` is ``None`` or callable."""
    if on_rehash is not None and not callable(on_rehash):
        msg = f"on_rehash must be a function or None, not {type(on_rehash).__name__}."
        raise TypeError(msg)


class Authenticator:
    """Verify a username and password against a user store."""

    def __init__(
        self,
        store: UserStore,
        hasher: PasswordHasher,
        *,
        on_rehash: RehashCallback | None = None,
        max_concurrent_hashes: int | None = None,
    ) -> None:
        """Initialize the authenticator with a user store and a password hasher.

        A dummy hash of a random value is created once, so that logins for
        unknown usernames take about as long as logins with a wrong password.

        Args:
            store: The store to look users up in.
            hasher: The hasher that verifies passwords and creates new hashes.
            on_rehash: Called after a successful login whose stored hash needs
                rehashing, for example because it was created with older settings or
                by a legacy hasher of a ``MultiHasher``. It receives the user's
                identity and a new hash of the password, and should save the hash in
                the store. If it raises, the login still succeeds and a warning is
                logged to the ``masoon`` logger. It can be called twice for the same
                user when two logins happen at the same time.
            max_concurrent_hashes: How many passwords this authenticator verifies or
                hashes at the same time. Each hash needs a lot of memory on purpose, so
                further logins wait for a free slot instead of running at once; they are
                not rejected. Defaults to the number of CPU cores. The limit applies to
                this authenticator, so create one and share it.

        Raises:
            TypeError: If ``on_rehash`` is not callable, or ``max_concurrent_hashes`` is
                not an int.
            ValueError: If ``max_concurrent_hashes`` is less than 1.

        """
        _check_on_rehash(on_rehash)
        limit = _hash_limit(max_concurrent_hashes)
        self._store = store
        self._hasher = hasher
        self._on_rehash = on_rehash
        self._max_concurrent_hashes = limit
        self._hash_slots = threading.BoundedSemaphore(limit)
        self._dummy_hash = _create_dummy_hash(hasher)

    @property
    def max_concurrent_hashes(self) -> int:
        """Return how many passwords this authenticator hashes at the same time."""
        return self._max_concurrent_hashes

    def _verify(self, password: str, hashed_password: str) -> bool:
        """Verify a password, waiting for a free hashing slot first."""
        with self._hash_slots:
            return self._hasher.verify_password(password=password, hashed_password=hashed_password)

    def _hash(self, password: str) -> str:
        """Hash a password, waiting for a free hashing slot first."""
        with self._hash_slots:
            return self._hasher.hash_password(password=password)

    def authenticate(self, username: str, password: str) -> Identity:
        """Return the identity of the user if the credentials are valid.

        With ``on_rehash``, an outdated stored hash is replaced after a successful login.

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
            self._verify(password=_PLACEHOLDER_PASSWORD, hashed_password=self._dummy_hash)
            raise InvalidCredentialsError

        user = self._store.get_by_username(username)

        if user is None:
            self._verify(password=password, hashed_password=self._dummy_hash)
            raise InvalidCredentialsError

        try:
            is_valid = self._verify(password=password, hashed_password=user.hashed_password)
        except InvalidHashError:
            # Verify the dummy hash too, so this login takes as long as any other.
            self._verify(password=password, hashed_password=self._dummy_hash)
            _log_invalid_hash(user.id)
            raise InvalidCredentialsError from None

        if not is_valid:
            raise InvalidCredentialsError

        identity = Identity(id=user.id, username=user.username)
        if self._on_rehash is not None:
            self._rehash(self._on_rehash, identity, password, user.hashed_password)
        return identity

    def _rehash(
        self,
        on_rehash: RehashCallback,
        identity: Identity,
        password: str,
        hashed_password: str,
    ) -> None:
        """Hand a new hash to ``on_rehash`` if the stored hash needs rehashing.

        Errors are logged, not raised, because the password was already verified.
        """
        try:
            if not self._hasher.needs_rehash(hashed_password=hashed_password):
                return
            new_hash = self._hash(password)
            on_rehash(identity, new_hash)
        except Exception as error:  # noqa: BLE001 - the login must succeed regardless.
            _log_rehash_failed(identity.id, error)


class AsyncAuthenticator:
    """Verify a username and password against an async user store.

    Password hashing is CPU-intensive, so it runs in a worker thread and does not
    block the event loop.
    """

    def __init__(
        self,
        store: AsyncUserStore,
        hasher: PasswordHasher,
        *,
        on_rehash: AsyncRehashCallback | None = None,
        max_concurrent_hashes: int | None = None,
    ) -> None:
        """Initialize the authenticator with an async user store and a password hasher.

        A dummy hash of a random value is created once, so that logins for
        unknown usernames take about as long as logins with a wrong password.

        Args:
            store: The async store to look users up in.
            hasher: The hasher that verifies passwords and creates new hashes.
            on_rehash: Called after a successful login whose stored hash needs
                rehashing, for example because it was created with older settings or
                by a legacy hasher of a ``MultiHasher``. It receives the user's
                identity and a new hash of the password, and should save the hash in
                the store. It can be a normal or an ``async`` function. If it raises,
                the login still succeeds and a warning is logged to the ``masoon``
                logger. It can be called twice for the same user when two logins
                happen at the same time.
            max_concurrent_hashes: How many passwords this authenticator verifies or
                hashes at the same time. Each hash needs a lot of memory on purpose, so
                further logins wait for a free slot instead of running at once; they are
                not rejected. Defaults to the number of CPU cores. The limit applies to
                this authenticator, so create one and share it.

        Raises:
            TypeError: If ``on_rehash`` is not callable, or ``max_concurrent_hashes`` is
                not an int.
            ValueError: If ``max_concurrent_hashes`` is less than 1.

        """
        _check_on_rehash(on_rehash)
        limit = _hash_limit(max_concurrent_hashes)
        self._store = store
        self._hasher = hasher
        self._on_rehash = on_rehash
        self._max_concurrent_hashes = limit
        self._hash_slots = asyncio.Semaphore(limit)
        self._dummy_hash = _create_dummy_hash(hasher)

    @property
    def max_concurrent_hashes(self) -> int:
        """Return how many passwords this authenticator hashes at the same time."""
        return self._max_concurrent_hashes

    async def _verify(self, password: str, hashed_password: str) -> bool:
        """Verify a password in a worker thread, waiting for a free hashing slot first.

        Logins waiting for a slot wait in the event loop, not in a worker thread.
        """
        async with self._hash_slots:
            return await asyncio.to_thread(
                self._hasher.verify_password,
                password=password,
                hashed_password=hashed_password,
            )

    async def _hash(self, password: str) -> str:
        """Hash a password in a worker thread, waiting for a free hashing slot first."""
        async with self._hash_slots:
            return await asyncio.to_thread(self._hasher.hash_password, password=password)

    async def authenticate(self, username: str, password: str) -> Identity:
        """Return the identity of the user if the credentials are valid.

        With ``on_rehash``, an outdated stored hash is replaced after a successful login.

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

        identity = Identity(id=user.id, username=user.username)
        if self._on_rehash is not None:
            await self._rehash(self._on_rehash, identity, password, user.hashed_password)
        return identity

    async def _rehash(
        self,
        on_rehash: AsyncRehashCallback,
        identity: Identity,
        password: str,
        hashed_password: str,
    ) -> None:
        """Hand a new hash to ``on_rehash`` if the stored hash needs rehashing.

        Errors are logged, not raised, because the password was already verified.
        """
        try:
            if not self._hasher.needs_rehash(hashed_password=hashed_password):
                return
            new_hash = await self._hash(password)
            result = on_rehash(identity, new_hash)
            if inspect.isawaitable(result):
                await result
        except Exception as error:  # noqa: BLE001 - the login must succeed regardless.
            _log_rehash_failed(identity.id, error)
