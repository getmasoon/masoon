"""Define the protocol that password hashers must implement."""

from typing import Protocol


class PasswordHasher(Protocol):
    """Hash passwords, verify them, and tell when a stored hash should be replaced."""

    def hash_password(self, password: str) -> str:
        """Return a hash of the given password."""
        ...

    def verify_password(self, password: str, hashed_password: str) -> bool:
        """Return whether the password matches the hashed password."""
        ...

    def needs_rehash(self, hashed_password: str) -> bool:
        """Return whether the hashed password should be replaced by a new hash.

        Return ``True`` if the hash was created with other settings than the hasher's
        current ones, or if it is not a usable hash of this hasher, for example a hash
        from another hasher or a corrupted one. Do not raise for a bad hash. The
        password is not needed.
        """
        ...
