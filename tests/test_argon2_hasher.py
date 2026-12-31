from typing import TYPE_CHECKING

import pytest

from masoon.authn.argon2_hasher import Argon2PasswordHasher
from masoon.errors import InvalidHashError, MasoonError

if TYPE_CHECKING:
    from masoon.authn.passwords import PasswordHasher


def test_correct_password() -> None:
    hasher = Argon2PasswordHasher()

    password = "secure-password"
    hashed_password = hasher.hash_password(password=password)

    assert hasher.verify_password(password=password, hashed_password=hashed_password) is True


def test_wrong_password() -> None:
    hasher = Argon2PasswordHasher()

    password = "secure-password"
    hashed_password = hasher.hash_password(password=password)

    assert (
        hasher.verify_password(password="secure-2-password", hashed_password=hashed_password)
        is False
    )


def test_hash_not_password() -> None:
    hasher = Argon2PasswordHasher()

    password = "secure-password"
    hashed_password = hasher.hash_password(password=password)

    assert password != hashed_password


def test_hashes_differ() -> None:
    hasher = Argon2PasswordHasher()

    password = "secure-password"
    first_hash = hasher.hash_password(password=password)
    second_hash = hasher.hash_password(password=password)

    assert first_hash != second_hash


def test_malformed_hash_raises() -> None:
    hasher = Argon2PasswordHasher()

    with pytest.raises(InvalidHashError):
        hasher.verify_password(password="secure-password", hashed_password="invalid-hash")


def _valid_hash() -> str:
    return Argon2PasswordHasher().hash_password(password="secure-password")


# Each kind of broken hash, and the argon2 error it causes inside the hasher.
BROKEN_HASHES = {
    "garbage": lambda: "not-a-hash",  # argon2 InvalidHashError
    "empty": lambda: "",  # argon2 InvalidHashError
    "scrypt": lambda: "$scrypt$ln=16,r=8,p=2$c2FsdA$aGFzaA",  # argon2 InvalidHashError
    "truncated": lambda: _valid_hash()[:-10],  # VerificationError("Decoding failed")
    "bad-base64": lambda: _valid_hash()[:-5] + "!!!!!",  # VerificationError("Decoding failed")
    "bad-parameters": lambda: _valid_hash().replace("m=65536", "m=1"),  # memory too small
}


@pytest.mark.parametrize("kind", list(BROKEN_HASHES))
def test_broken_hash_raises_masoon_invalid_hash_error(kind: str) -> None:
    hashed_password = BROKEN_HASHES[kind]()

    with pytest.raises(InvalidHashError) as error:
        Argon2PasswordHasher().verify_password(
            password="secure-password", hashed_password=hashed_password
        )

    assert isinstance(error.value, MasoonError)
    assert str(error.value)
    if hashed_password:
        assert hashed_password not in str(error.value)
    # Raised "from None": argon2's error is not shown as the cause.
    assert error.value.__cause__ is None
    assert error.value.__suppress_context__ is True


def test_wrong_password_is_not_a_broken_hash() -> None:
    # VerifyMismatchError is a subclass of VerificationError, so it must still mean
    # "wrong password" and not "broken hash".
    hasher = Argon2PasswordHasher()
    hashed_password = hasher.hash_password(password="secure-password")

    assert hasher.verify_password(password="other", hashed_password=hashed_password) is False


def test_argon2_hasher_implements_password_hasher_protocol() -> None:
    hasher: PasswordHasher = Argon2PasswordHasher()

    hashed_password = hasher.hash_password(password="secure-password")

    assert hasher.verify_password(password="secure-password", hashed_password=hashed_password)
