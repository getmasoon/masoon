"""Provide a password hasher backed by Argon2.

Requires the optional ``argon2`` extra: ``pip install masoon[argon2]``.
"""

from argon2 import PasswordHasher as Argon2Hasher
from argon2 import exceptions as argon2_errors

from masoon._text import password_forms, require_string
from masoon.errors import InvalidHashError


class Argon2PasswordHasher:
    """Hash and verify passwords with Argon2 using the library's secure defaults."""

    def __init__(self) -> None:
        """Initialize the hasher with Argon2's default parameters."""
        self._hasher = Argon2Hasher()

    def hash_password(self, password: str) -> str:
        """Return an Argon2 hash of the given password, normalized to Unicode NFC."""
        return self._hasher.hash(password_forms(password)[0])

    def verify_password(self, password: str, hashed_password: str) -> bool:
        """Return whether the password matches the hashed password.

        The password is checked in Unicode NFC first. If that does not match and the
        password was not already in NFC, it is also checked as given, so hashes created
        before passwords were normalized still verify.

        Raises:
            InvalidHashError: If the hashed password is not an Argon2 hash, cannot be
                decoded, or has parameters Argon2 cannot use. The message never
                contains the hash.

        """
        return any(self._matches(form, hashed_password) for form in password_forms(password))

    def _matches(self, password: str, hashed_password: str) -> bool:
        """Return whether this exact password matches the hashed password.

        Raises:
            InvalidHashError: If the hashed password cannot be used, as in
                ``verify_password``.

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

    def needs_rehash(self, hashed_password: str) -> bool:
        """Return whether the hashed password should be replaced by a new hash.

        A hash needs rehashing if it was created with other Argon2 parameters than this
        hasher's, or if it is not a usable Argon2 hash, for example a hash from another
        hasher or a corrupted one. It never raises for a bad hash, and it does not need
        the password.

        Raises:
            TypeError: If the hashed password is not a string.

        """
        require_string(hashed_password, "hashed_password")
        try:
            return self._hasher.check_needs_rehash(hashed_password)
        except argon2_errors.InvalidHashError:
            return True
