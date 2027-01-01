import base64
import hashlib
import secrets
import unicodedata
from collections.abc import Callable

import pytest
from argon2 import PasswordHasher as Argon2Hasher

from masoon import (
    Authenticator,
    Identity,
    InMemoryUserStore,
    InvalidCredentialsError,
    InvalidHashError,
    ScryptPasswordHasher,
    StoredUser,
)
from masoon._text import password_forms
from masoon.authn.argon2_hasher import Argon2PasswordHasher
from masoon.authn.passwords import PasswordHasher

# "é" as one character (U+00E9) and as "e" plus a combining accent (U+0065 U+0301).
NFC_PASSWORD = unicodedata.normalize("NFC", "café-crème")
NFD_PASSWORD = unicodedata.normalize("NFD", "café-crème")


def _b64encode(data: bytes) -> str:
    """Encode base64 without padding."""
    return base64.b64encode(data).decode("ascii").rstrip("=")


def _legacy_scrypt_hash(password: str) -> str:
    """Return a scrypt hash of the password as given, like Masoon before normalization."""
    salt = secrets.token_bytes(16)
    key = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**4, r=8, p=1, dklen=32)
    return f"$scrypt$ln=4,r=8,p=1${_b64encode(salt)}${_b64encode(key)}"


def _legacy_argon2_hash(password: str) -> str:
    """Return an Argon2 hash of the password as given, like Masoon before normalization."""
    return Argon2Hasher().hash(password)


HASHERS: dict[str, tuple[Callable[[], PasswordHasher], Callable[[str], str]]] = {
    "scrypt": (lambda: ScryptPasswordHasher(ln=4), _legacy_scrypt_hash),
    "argon2": (Argon2PasswordHasher, _legacy_argon2_hash),
}


@pytest.fixture(params=list(HASHERS))
def hasher_name(request: pytest.FixtureRequest) -> str:
    return request.param


@pytest.fixture
def hasher(hasher_name: str) -> PasswordHasher:
    return HASHERS[hasher_name][0]()


@pytest.fixture
def legacy_hash(hasher_name: str) -> Callable[[str], str]:
    return HASHERS[hasher_name][1]


def test_the_two_forms_are_different_strings() -> None:
    # Guards the tests below: they prove nothing if the two forms were equal.
    assert NFC_PASSWORD != NFD_PASSWORD
    assert len(NFD_PASSWORD) == len(NFC_PASSWORD) + 2


# password_forms


@pytest.mark.parametrize("password", ["", "secure-password", "pässwörd", "密码", "🔑"])
def test_a_password_in_nfc_has_one_form(password: str) -> None:
    password = unicodedata.normalize("NFC", password)

    assert password_forms(password) == (password,)


def test_a_password_not_in_nfc_has_the_nfc_form_first() -> None:
    assert password_forms(NFD_PASSWORD) == (NFC_PASSWORD, NFD_PASSWORD)


# Both hashers


def test_password_saved_in_nfc_logs_in_when_typed_in_nfd(hasher: PasswordHasher) -> None:
    hashed_password = hasher.hash_password(NFC_PASSWORD)

    assert hasher.verify_password(NFD_PASSWORD, hashed_password)


def test_password_saved_in_nfd_logs_in_when_typed_in_nfc(hasher: PasswordHasher) -> None:
    hashed_password = hasher.hash_password(NFD_PASSWORD)

    assert hasher.verify_password(NFC_PASSWORD, hashed_password)


def test_both_forms_give_hashes_of_the_same_password(hasher: PasswordHasher) -> None:
    from_nfc = hasher.hash_password(NFC_PASSWORD)
    from_nfd = hasher.hash_password(NFD_PASSWORD)

    for typed in (NFC_PASSWORD, NFD_PASSWORD):
        assert hasher.verify_password(typed, from_nfc)
        assert hasher.verify_password(typed, from_nfd)


def test_hash_created_before_normalization_still_verifies(
    hasher: PasswordHasher,
    legacy_hash: Callable[[str], str],
) -> None:
    hashed_password = legacy_hash(NFD_PASSWORD)

    assert hasher.verify_password(NFD_PASSWORD, hashed_password)


def test_wrong_password_with_accents_is_rejected(hasher: PasswordHasher) -> None:
    hashed_password = hasher.hash_password(NFC_PASSWORD)

    for wrong in ("cafe-creme", unicodedata.normalize("NFD", "café-crèma"), "CAFÉ-CRÈME"):
        assert not hasher.verify_password(wrong, hashed_password)


def test_wrong_password_is_rejected_by_a_hash_created_before_normalization(
    hasher: PasswordHasher,
    legacy_hash: Callable[[str], str],
) -> None:
    hashed_password = legacy_hash(NFD_PASSWORD)

    assert not hasher.verify_password(unicodedata.normalize("NFD", "café-crèma"), hashed_password)


def test_ascii_password_works_as_before(
    hasher: PasswordHasher,
    legacy_hash: Callable[[str], str],
) -> None:
    hashed_password = legacy_hash("secure-password")

    assert hasher.verify_password("secure-password", hashed_password)
    assert hasher.verify_password("secure-password", hasher.hash_password("secure-password"))
    assert not hasher.verify_password("secure-passwore", hashed_password)


def test_broken_hash_still_raises_for_a_password_not_in_nfc(hasher: PasswordHasher) -> None:
    with pytest.raises(InvalidHashError):
        hasher.verify_password(NFD_PASSWORD, "not-a-hash")


def test_scrypt_hashes_the_utf8_of_the_nfc_form() -> None:
    hasher = ScryptPasswordHasher(ln=4)
    hashed_password = hasher.hash_password(NFD_PASSWORD)

    parameters, salt_text, hash_text = hashed_password.removeprefix("$scrypt$").split("$")
    ln, r, p = (int(item.split("=")[1]) for item in parameters.split(","))
    salt = base64.b64decode(salt_text + "=" * (-len(salt_text) % 4))
    expected = base64.b64decode(hash_text + "=" * (-len(hash_text) % 4))

    assert expected == hashlib.scrypt(
        NFC_PASSWORD.encode("utf-8"),
        salt=salt,
        n=2**ln,
        r=r,
        p=p,
        dklen=len(expected),
    )


def test_argon2_hashes_the_nfc_form() -> None:
    hashed_password = Argon2PasswordHasher().hash_password(NFD_PASSWORD)

    assert Argon2Hasher().verify(hashed_password, NFC_PASSWORD)


# Through the authenticator


def test_login_works_with_either_form(hasher: PasswordHasher) -> None:
    store = InMemoryUserStore()
    store.add(
        StoredUser(id="1", username="amelie", hashed_password=hasher.hash_password(NFC_PASSWORD)),
    )
    authenticator = Authenticator(store=store, hasher=hasher)

    assert authenticator.authenticate(username="amelie", password=NFD_PASSWORD) == Identity(
        id="1",
        username="amelie",
    )
    with pytest.raises(InvalidCredentialsError):
        authenticator.authenticate(username="amelie", password="cafe-creme")
