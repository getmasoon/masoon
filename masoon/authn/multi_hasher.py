"""Provide a password hasher that combines several hashers."""

from masoon.authn.passwords import PasswordHasher
from masoon.errors import InvalidHashError

_METHODS = ("hash_password", "verify_password", "needs_rehash")


class MultiHasher:
    """Combine several password hashers, so hashes in older formats still verify.

    The first hasher is the primary: it creates every new hash and decides which hashes
    need rehashing. The other hashers are legacy hashers, used only to verify hashes they
    created. They are tried in the order given, after the primary.

    For example, to create new hashes with Argon2 but still accept scrypt hashes::

        hasher = MultiHasher(Argon2PasswordHasher(), ScryptPasswordHasher())
    """

    def __init__(self, primary: PasswordHasher, *legacy: PasswordHasher) -> None:
        """Initialize the hasher with a primary hasher and any legacy hashers.

        Args:
            primary: The hasher that creates new hashes.
            *legacy: Hashers whose hashes are still accepted, tried in this order.

        Raises:
            TypeError: If a hasher does not have ``hash_password``, ``verify_password``,
                and ``needs_rehash`` methods.

        """
        hashers = (primary, *legacy)
        for position, hasher in enumerate(hashers, start=1):
            for method in _METHODS:
                if not callable(getattr(hasher, method, None)):
                    msg = (
                        f"Hasher {position} ({type(hasher).__name__}) has no {method} "
                        "method. Pass password hashers, such as ScryptPasswordHasher()."
                    )
                    raise TypeError(msg)
        self._hashers = hashers

    def hash_password(self, password: str) -> str:
        """Return a hash of the password, created by the primary hasher."""
        return self._hashers[0].hash_password(password=password)

    def verify_password(self, password: str, hashed_password: str) -> bool:
        """Return whether the password matches the hashed password.

        The hashers are tried in order, starting with the primary. A hasher that raises
        ``InvalidHashError`` does not recognize the hash, so the next one is tried. The
        first hasher that recognizes the hash decides the result, even if the password is
        wrong, so later hashers are not tried.

        Raises:
            InvalidHashError: If none of the hashers can use the hashed password. The
                message never contains the hash.

        """
        for hasher in self._hashers:
            try:
                matches = hasher.verify_password(
                    password=password,
                    hashed_password=hashed_password,
                )
            except InvalidHashError:
                continue
            return matches
        msg = "None of the hashers could use the stored hash."
        raise InvalidHashError(msg)

    def needs_rehash(self, hashed_password: str) -> bool:
        """Return whether the hashed password should be replaced by a new hash.

        This is the primary hasher's answer: ``True`` for hashes created by legacy
        hashers, for hashes the primary would now create with other settings, and for
        hashes no hasher can use.

        Raises:
            TypeError: If the hashed password is not a string.

        """
        return self._hashers[0].needs_rehash(hashed_password=hashed_password)
