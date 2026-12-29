"""Provide a password hasher backed by Argon2.

Requires the optional ``argon2`` extra: ``pip install masoon[argon2]``.
"""

from argon2 import PasswordHasher as Argon2Hasher
from argon2 import exceptions as argon2_errors

from masoon.errors import InvalidHashError


class Argon2PasswordHasher:
    """Hash and verify passwords with Argon2 using the library's secure defaults."""

    def __init__(self) -> None:
        """Initialize the hasher with Argon2's default parameters."""
        self._hasher = Argon2Hasher()

    def hash_password(self, password: str) -> str:
        """Return an Argon2 hash of the given password."""
        return self._hasher.hash(password)

    def verify_password(self, password: str, hashed_password: str) -> bool:
        """Return whether the password matches the hashed password.

        Raises:
            InvalidHashError: If the hashed password is not an Argon2 hash, cannot be
                decoded, or has parameters Argon2 cannot use. The message never
                contains the hash.

        """
        try:
            self._hasher.verify(hashed_password, password)
        except argon2_errors.VerifyMismatchError:
            # A subclass of VerificationError, so it must be caught first: it is the
            # only error that means "wrong password".
            return False
        except argon2_errors.InvalidHashError:
            msg = "The stored password hash is not an Argon2 hash."
            raise InvalidHashError(msg) from None
        except argon2_errors.VerificationError:
            msg = "The stored Argon2 hash is corrupted or uses parameters Argon2 cannot use."
            raise InvalidHashError(msg) from None

        return True
