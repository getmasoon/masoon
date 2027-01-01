"""Provide a password hasher backed by scrypt from Python's standard library.

scrypt is a memory-hard password hashing function. It needs no extra packages, so
``ScryptPasswordHasher`` works with a plain ``pip install masoon``. If you can install
the ``argon2`` extra, ``Argon2PasswordHasher`` is the stronger choice.

Hashes are stored in this format, with the salt and the hash in base64 without padding::

    $scrypt$ln=16,r=8,p=2$<salt>$<hash>

The cost parameters are stored with every hash, so hashes created with other parameters
still verify after the defaults change.
"""

import base64
import binascii
import hashlib
import hmac
import re
import secrets
from dataclasses import dataclass
from typing import Final

from masoon._text import password_forms, require_string
from masoon.errors import InvalidHashError

_PREFIX: Final = "$scrypt$"
_PARAMETERS: Final = re.compile(r"ln=([1-9][0-9]?),r=([1-9][0-9]?),p=([1-9][0-9]?)")
_BASE64: Final = re.compile(r"[A-Za-z0-9+/]+")

_MAX_LN: Final = 20
_MAX_R: Final = 32
_MAX_P: Final = 16
_MAX_MEMORY: Final = 1024 * 1024 * 1024
_MIN_BYTES: Final = 16
_MAX_BYTES: Final = 64


@dataclass(frozen=True, slots=True)
class _Cost:
    """Hold scrypt's cost parameters: ``N = 2**ln``, block size ``r``, parallelization ``p``."""

    ln: int
    r: int
    p: int

    @property
    def memory(self) -> int:
        """Return the number of bytes scrypt needs for these parameters."""
        return 128 * self.r * ((1 << self.ln) + 2 + self.p)


def _cost_problem(ln: int, r: int, p: int) -> str | None:
    """Return why the cost parameters are not allowed, or ``None`` if they are."""
    for name, value, maximum in (("ln", ln, _MAX_LN), ("r", r, _MAX_R), ("p", p, _MAX_P)):
        if isinstance(value, bool) or not isinstance(value, int):
            return f"{name} must be an int."
        if not 1 <= value <= maximum:
            return f"{name} must be between 1 and {maximum}."
    if _Cost(ln, r, p).memory > _MAX_MEMORY:
        return "The parameters would need more than 1 GiB of memory."
    return None


def _length_problem(name: str, length: int) -> str | None:
    """Return why a salt or hash length is not allowed, or ``None`` if it is."""
    if isinstance(length, bool) or not isinstance(length, int):
        return f"{name} must be an int."
    if not _MIN_BYTES <= length <= _MAX_BYTES:
        return f"{name} must be between {_MIN_BYTES} and {_MAX_BYTES} bytes."
    return None


def _encode(data: bytes) -> str:
    """Return base64 without padding."""
    return base64.b64encode(data).decode("ascii").rstrip("=")


def _decode(text: str, name: str) -> bytes:
    """Decode base64 without padding.

    Raises:
        InvalidHashError: If the text is not valid base64 or has the wrong length.

    """
    if not _BASE64.fullmatch(text):
        msg = f"The {name} of the stored hash is not valid base64."
        raise InvalidHashError(msg)
    try:
        data = base64.b64decode(text + "=" * (-len(text) % 4), validate=True)
    except binascii.Error:
        msg = f"The {name} of the stored hash is not valid base64."
        raise InvalidHashError(msg) from None
    problem = _length_problem(f"The {name}", len(data))
    if problem is not None:
        raise InvalidHashError(problem)
    return data


def _derive(password: str, salt: bytes, cost: _Cost, length: int) -> bytes:
    """Return the scrypt hash of the password."""
    return hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=1 << cost.ln,
        r=cost.r,
        p=cost.p,
        maxmem=cost.memory + 1024 * 1024,
        dklen=length,
    )


class ScryptPasswordHasher:
    """Hash and verify passwords with scrypt, using only Python's standard library.

    The defaults are one of the equivalent settings OWASP recommends for scrypt:
    N = 2^16 (``ln=16``), ``r=8``, ``p=2``. They are as strong as N = 2^17, ``r=8``,
    ``p=1`` but need about 64 MiB of memory per hash instead of 128 MiB, so many logins
    at the same time do not exhaust the server's memory.

    Lower the cost only in tests, to make them faster. Verification always uses the
    parameters stored in the hash, so changing them later does not break existing
    hashes.
    """

    def __init__(
        self,
        *,
        ln: int = 16,
        r: int = 8,
        p: int = 2,
        salt_bytes: int = 16,
        hash_bytes: int = 32,
    ) -> None:
        """Initialize the hasher with its cost parameters.

        Args:
            ln: The base-2 logarithm of scrypt's CPU and memory cost N.
            r: The block size.
            p: The parallelization factor.
            salt_bytes: The length of the random salt, from 16 to 64 bytes.
            hash_bytes: The length of the hash, from 16 to 64 bytes.

        Raises:
            ValueError: If a parameter is out of range, or the parameters would need
                more than 1 GiB of memory.

        """
        problem = (
            _cost_problem(ln, r, p)
            or _length_problem("salt_bytes", salt_bytes)
            or _length_problem("hash_bytes", hash_bytes)
        )
        if problem is not None:
            raise ValueError(problem)

        self._cost = _Cost(ln, r, p)
        self._salt_bytes = salt_bytes
        self._hash_bytes = hash_bytes

    def hash_password(self, password: str) -> str:
        """Return a scrypt hash of the password, with a new random salt.

        The password is normalized to Unicode NFC before it is hashed.
        """
        salt = secrets.token_bytes(self._salt_bytes)
        key = _derive(password_forms(password)[0], salt, self._cost, self._hash_bytes)
        cost = self._cost
        return f"{_PREFIX}ln={cost.ln},r={cost.r},p={cost.p}${_encode(salt)}${_encode(key)}"

    def verify_password(self, password: str, hashed_password: str) -> bool:
        """Return whether the password matches the hashed password.

        The cost parameters, salt, and hash length are read from the stored hash. The
        password is checked in Unicode NFC first. If that does not match and the
        password was not already in NFC, it is also checked as given, so hashes created
        before passwords were normalized still verify.

        Raises:
            InvalidHashError: If the hashed password is malformed, or its parameters are
                outside the allowed limits.

        """
        cost, salt, expected = _parse(hashed_password)
        return any(
            hmac.compare_digest(_derive(form, salt, cost, len(expected)), expected)
            for form in password_forms(password)
        )

    def needs_rehash(self, hashed_password: str) -> bool:
        """Return whether the hashed password should be replaced by a new hash.

        A hash needs rehashing if its cost parameters, salt length, or hash length differ
        from this hasher's, or if it is not a usable scrypt hash, for example a hash from
        another hasher or a corrupted one. It never raises for a bad hash, and it does
        not need the password.

        Raises:
            TypeError: If the hashed password is not a string.

        """
        require_string(hashed_password, "hashed_password")
        try:
            cost, salt, key = _parse(hashed_password)
        except InvalidHashError:
            return True
        return cost != self._cost or len(salt) != self._salt_bytes or len(key) != self._hash_bytes


def _parse(hashed_password: str) -> tuple[_Cost, bytes, bytes]:
    """Return the parameters, salt, and hash of a stored scrypt hash.

    Raises:
        InvalidHashError: If the hash is malformed or its parameters are not allowed.

    """
    if not hashed_password.startswith(_PREFIX):
        msg = "The stored hash is not a scrypt hash."
        raise InvalidHashError(msg)

    parts = hashed_password.removeprefix(_PREFIX).split("$")
    if len(parts) != 3:  # noqa: PLR2004
        msg = "The stored hash must have parameters, a salt, and a hash."
        raise InvalidHashError(msg)
    parameters, salt_text, hash_text = parts

    match = _PARAMETERS.fullmatch(parameters)
    if match is None:
        msg = "The parameters of the stored hash are malformed."
        raise InvalidHashError(msg)
    ln, r, p = (int(value) for value in match.groups())

    problem = _cost_problem(ln, r, p)
    if problem is not None:
        raise InvalidHashError(problem)

    return _Cost(ln, r, p), _decode(salt_text, "salt"), _decode(hash_text, "hash")
