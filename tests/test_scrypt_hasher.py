import base64
import hashlib
import hmac
from typing import TYPE_CHECKING

import pytest

from masoon import (
    AsyncAuthenticator,
    AsyncInMemoryUserStore,
    Authenticator,
    Identity,
    InMemoryUserStore,
    InvalidCredentialsError,
    InvalidHashError,
    MasoonError,
    ScryptPasswordHasher,
    StoredUser,
)

if TYPE_CHECKING:
    from masoon.authn.passwords import PasswordHasher

PASSWORD = "secure-password"


@pytest.fixture
def hasher() -> ScryptPasswordHasher:
    """Return a hasher with a low cost, so the tests are fast."""
    return ScryptPasswordHasher(ln=4)


def _b64decode(text: str) -> bytes:
    """Decode base64 without padding."""
    return base64.b64decode(text + "=" * (-len(text) % 4))


def _b64encode(data: bytes) -> str:
    """Encode base64 without padding."""
    return base64.b64encode(data).decode("ascii").rstrip("=")


def _replace_part(hashed_password: str, index: int, value: str) -> str:
    """Return the hash with one of its ``$``-separated parts replaced."""
    parts = hashed_password.split("$")
    parts[index] = value
    return "$".join(parts)


# Hashing and verifying


def test_correct_password(hasher: ScryptPasswordHasher) -> None:
    hashed_password = hasher.hash_password(password=PASSWORD)

    assert hasher.verify_password(password=PASSWORD, hashed_password=hashed_password) is True


def test_wrong_password(hasher: ScryptPasswordHasher) -> None:
    hashed_password = hasher.hash_password(password=PASSWORD)

    is_valid = hasher.verify_password(password="wrong-password", hashed_password=hashed_password)

    assert is_valid is False


def test_hash_is_not_the_password(hasher: ScryptPasswordHasher) -> None:
    hashed_password = hasher.hash_password(password=PASSWORD)

    assert PASSWORD not in hashed_password


def test_hashes_of_the_same_password_differ(hasher: ScryptPasswordHasher) -> None:
    first = hasher.hash_password(password=PASSWORD)
    second = hasher.hash_password(password=PASSWORD)

    assert first != second
    assert hasher.verify_password(password=PASSWORD, hashed_password=first)
    assert hasher.verify_password(password=PASSWORD, hashed_password=second)


@pytest.mark.parametrize("password", ["", "pässwörd", "密码", "🔑🔑🔑", "a" * 1000])
def test_any_password_round_trips(hasher: ScryptPasswordHasher, password: str) -> None:
    hashed_password = hasher.hash_password(password=password)

    assert hasher.verify_password(password=password, hashed_password=hashed_password)
    assert not hasher.verify_password(password=password + "x", hashed_password=hashed_password)


def test_default_parameters_follow_owasp() -> None:
    hashed_password = ScryptPasswordHasher().hash_password(password=PASSWORD)

    assert hashed_password.startswith("$scrypt$ln=16,r=8,p=2$")
    assert ScryptPasswordHasher().verify_password(
        password=PASSWORD,
        hashed_password=hashed_password,
    )


# Format


def test_hash_format(hasher: ScryptPasswordHasher) -> None:
    hashed_password = hasher.hash_password(password=PASSWORD)

    empty, scheme, parameters, salt, key = hashed_password.split("$")

    assert empty == ""
    assert scheme == "scrypt"
    assert parameters == "ln=4,r=8,p=2"
    assert "=" not in salt
    assert "=" not in key
    assert len(base64.b64decode(salt + "==")) == 16
    assert len(base64.b64decode(key + "=")) == 32


def test_salt_and_hash_lengths_are_configurable() -> None:
    hasher = ScryptPasswordHasher(ln=4, salt_bytes=32, hash_bytes=64)

    hashed_password = hasher.hash_password(password=PASSWORD)
    _, _, _, salt, key = hashed_password.split("$")

    assert len(base64.b64decode(salt + "=" * (-len(salt) % 4))) == 32
    assert len(base64.b64decode(key + "=" * (-len(key) % 4))) == 64
    assert hasher.verify_password(password=PASSWORD, hashed_password=hashed_password)


def test_hash_with_other_parameters_still_verifies(hasher: ScryptPasswordHasher) -> None:
    old_hasher = ScryptPasswordHasher(ln=5, r=4, p=2, salt_bytes=24, hash_bytes=48)
    old_hash = old_hasher.hash_password(password=PASSWORD)

    assert hasher.verify_password(password=PASSWORD, hashed_password=old_hash)
    assert not hasher.verify_password(password="wrong-password", hashed_password=old_hash)


# Tampering


def test_tampered_hash_does_not_verify(hasher: ScryptPasswordHasher) -> None:
    hashed_password = hasher.hash_password(password=PASSWORD)
    key = hashed_password.split("$")[4]
    tampered_key = ("B" if key[0] == "A" else "A") + key[1:]

    tampered = _replace_part(hashed_password, 4, tampered_key)

    assert not hasher.verify_password(password=PASSWORD, hashed_password=tampered)


def test_change_in_the_last_byte_of_the_hash_does_not_verify(
    hasher: ScryptPasswordHasher,
) -> None:
    hashed_password = hasher.hash_password(password=PASSWORD)
    key = bytearray(_b64decode(hashed_password.split("$")[4]))
    key[-1] ^= 0x01

    tampered = _replace_part(hashed_password, 4, _b64encode(bytes(key)))

    assert not hasher.verify_password(password=PASSWORD, hashed_password=tampered)


def test_hashes_are_compared_in_constant_time(
    hasher: ScryptPasswordHasher,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[bytes, bytes]] = []
    compare_digest = hmac.compare_digest

    def spy(a: bytes, b: bytes) -> bool:
        calls.append((a, b))
        return compare_digest(a, b)

    monkeypatch.setattr("masoon.authn.scrypt_hasher.hmac.compare_digest", spy)
    hashed_password = hasher.hash_password(password=PASSWORD)

    assert hasher.verify_password(password=PASSWORD, hashed_password=hashed_password)
    assert len(calls) == 1


def test_tampered_salt_does_not_verify(hasher: ScryptPasswordHasher) -> None:
    hashed_password = hasher.hash_password(password=PASSWORD)
    salt = hashed_password.split("$")[3]
    tampered_salt = ("B" if salt[0] == "A" else "A") + salt[1:]

    tampered = _replace_part(hashed_password, 3, tampered_salt)

    assert not hasher.verify_password(password=PASSWORD, hashed_password=tampered)


def test_changed_parameters_do_not_verify(hasher: ScryptPasswordHasher) -> None:
    hashed_password = hasher.hash_password(password=PASSWORD)

    changed = _replace_part(hashed_password, 2, "ln=5,r=8,p=1")

    assert not hasher.verify_password(password=PASSWORD, hashed_password=changed)


# Malformed and unsafe hashes


@pytest.mark.parametrize(
    "hashed_password",
    [
        "",
        "not-a-hash",
        "$argon2id$v=19$m=65536,t=3,p=4$c2FsdHNhbHRzYWx0c2FsdA$aGFzaGhhc2hoYXNoaGFzaGhhc2g",
        "$scrypt$",
        "$scrypt$ln=4,r=8,p=1",
        "$scrypt$ln=4,r=8,p=1$c2FsdHNhbHRzYWx0c2FsdA",
        "$scrypt$ln=4,r=8,p=1$c2FsdHNhbHRzYWx0c2FsdA$aGFzaGhhc2hoYXNoaGFzaGhhc2g$extra",
    ],
)
def test_malformed_hash_raises(hasher: ScryptPasswordHasher, hashed_password: str) -> None:
    with pytest.raises(InvalidHashError):
        hasher.verify_password(password=PASSWORD, hashed_password=hashed_password)


@pytest.mark.parametrize("prefix", ["", "scrypt$", "$SCRYPT$", "$scrypt2$", "$$"])
def test_hash_without_the_scrypt_prefix_raises(
    hasher: ScryptPasswordHasher,
    prefix: str,
) -> None:
    valid = hasher.hash_password(password=PASSWORD)
    hashed_password = prefix + valid.removeprefix("$scrypt$")

    with pytest.raises(InvalidHashError):
        hasher.verify_password(password=PASSWORD, hashed_password=hashed_password)


@pytest.mark.parametrize(
    "parameters",
    [
        "",
        "ln=4,r=8",
        "ln=4,r=8,p=1,x=2",
        "r=8,ln=4,p=1",
        "ln=4,ln=4,r=8,p=1",
        "ln=x,r=8,p=1",
        "ln=-4,r=8,p=1",
        "ln=04,r=8,p=1",
        "ln=0,r=8,p=1",
        "ln=4,r=0,p=1",
        "ln=4,r=8,p=0",
        "ln=²,r=8,p=1",
        "ln=4, r=8, p=1",
    ],
)
def test_malformed_parameters_raise(hasher: ScryptPasswordHasher, parameters: str) -> None:
    hashed_password = _replace_part(hasher.hash_password(password=PASSWORD), 2, parameters)

    with pytest.raises(InvalidHashError):
        hasher.verify_password(password=PASSWORD, hashed_password=hashed_password)


@pytest.mark.parametrize(
    "parameters",
    ["ln=21,r=8,p=1", "ln=4,r=33,p=1", "ln=4,r=8,p=17", "ln=20,r=32,p=1", "ln=99,r=99,p=99"],
)
def test_unsafe_parameters_raise_instead_of_using_the_memory(
    hasher: ScryptPasswordHasher,
    parameters: str,
) -> None:
    hashed_password = _replace_part(hasher.hash_password(password=PASSWORD), 2, parameters)

    with pytest.raises(InvalidHashError):
        hasher.verify_password(password=PASSWORD, hashed_password=hashed_password)


@pytest.mark.parametrize(
    ("index", "value"),
    [
        (3, "not base64!"),
        (3, "c2FsdA=="),
        (3, "c2FsdA"),
        (3, "A" * 100),
        (4, "not base64!"),
        (4, "aGFzaA"),
        (4, "A" * 100),
        (4, ""),
        (3, "AAAAA"),
        (4, "A" * 45),
    ],
)
def test_bad_salt_or_hash_raises(hasher: ScryptPasswordHasher, index: int, value: str) -> None:
    hashed_password = _replace_part(hasher.hash_password(password=PASSWORD), index, value)

    with pytest.raises(InvalidHashError):
        hasher.verify_password(password=PASSWORD, hashed_password=hashed_password)


@pytest.mark.parametrize("index", [3, 4])
def test_padded_base64_raises(hasher: ScryptPasswordHasher, index: int) -> None:
    hashed_password = hasher.hash_password(password=PASSWORD)
    part = hashed_password.split("$")[index]
    padded = part + "=" * (-len(part) % 4)

    with pytest.raises(InvalidHashError):
        hasher.verify_password(
            password=PASSWORD,
            hashed_password=_replace_part(hashed_password, index, padded),
        )


def test_error_does_not_contain_the_hash(hasher: ScryptPasswordHasher) -> None:
    hashed_password = _replace_part(hasher.hash_password(password=PASSWORD), 2, "ln=99,r=8,p=1")
    salt = hashed_password.split("$")[3]

    with pytest.raises(InvalidHashError) as error:
        hasher.verify_password(password=PASSWORD, hashed_password=hashed_password)

    assert salt not in str(error.value)
    assert isinstance(error.value, MasoonError)


# Configuration


@pytest.mark.parametrize(
    "settings",
    [
        {"ln": 0},
        {"ln": 21},
        {"r": 0},
        {"r": 33},
        {"p": 0},
        {"p": 17},
        {"ln": 20, "r": 32},
        {"salt_bytes": 15},
        {"salt_bytes": 65},
        {"hash_bytes": 15},
        {"hash_bytes": 65},
        {"ln": True},
        {"r": 8.0},
    ],
)
def test_invalid_settings_raise(settings: dict[str, object]) -> None:
    with pytest.raises(ValueError, match=r"must be|memory"):
        ScryptPasswordHasher(**settings)  # ty: ignore[invalid-argument-type]


def test_settings_are_keyword_only() -> None:
    with pytest.raises(TypeError):
        ScryptPasswordHasher(4)  # ty: ignore[too-many-positional-arguments]


# Using the hasher


def test_scrypt_hasher_implements_password_hasher_protocol(
    hasher: ScryptPasswordHasher,
) -> None:
    password_hasher: PasswordHasher = hasher

    hashed_password = password_hasher.hash_password(password=PASSWORD)

    assert password_hasher.verify_password(password=PASSWORD, hashed_password=hashed_password)


def test_login_with_authenticator(hasher: ScryptPasswordHasher) -> None:
    store = InMemoryUserStore()
    store.add(
        StoredUser(
            id="1", username="apple", hashed_password=hasher.hash_password(password=PASSWORD)
        ),
    )
    authenticator = Authenticator(store=store, hasher=hasher)

    assert authenticator.authenticate(username="apple", password=PASSWORD) == Identity(
        id="1",
        username="apple",
    )
    with pytest.raises(InvalidCredentialsError):
        authenticator.authenticate(username="apple", password="wrong-password")
    with pytest.raises(InvalidCredentialsError):
        authenticator.authenticate(username="unknown", password=PASSWORD)


async def test_login_with_async_authenticator(hasher: ScryptPasswordHasher) -> None:
    store = AsyncInMemoryUserStore()
    await store.add(
        StoredUser(
            id="1", username="apple", hashed_password=hasher.hash_password(password=PASSWORD)
        ),
    )
    authenticator = AsyncAuthenticator(store=store, hasher=hasher)

    identity = await authenticator.authenticate(username="apple", password=PASSWORD)

    assert identity == Identity(id="1", username="apple")
    with pytest.raises(InvalidCredentialsError):
        await authenticator.authenticate(username="unknown", password=PASSWORD)


@pytest.mark.parametrize(
    ("password", "other_password"),
    [("пароль", "секрет"), ("密码", "密碼"), ("pässwörd", "passwörd"), ("🔑", "🔒")],
)
def test_different_non_ascii_passwords_do_not_match(
    hasher: ScryptPasswordHasher,
    password: str,
    other_password: str,
) -> None:
    hashed_password = hasher.hash_password(password=password)

    assert not hasher.verify_password(password=other_password, hashed_password=hashed_password)


def test_hash_matches_scrypt_of_the_utf8_password(hasher: ScryptPasswordHasher) -> None:
    password = "pässwörd 密码 🔑"
    hashed_password = hasher.hash_password(password=password)

    parameters, salt_text, hash_text = hashed_password.removeprefix("$scrypt$").split("$")
    ln, r, p = (int(item.split("=")[1]) for item in parameters.split(","))
    salt = base64.b64decode(salt_text + "=" * (-len(salt_text) % 4))
    expected = base64.b64decode(hash_text + "=" * (-len(hash_text) % 4))

    assert expected == hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=2**ln,
        r=r,
        p=p,
        maxmem=256 * 1024 * 1024,
        dklen=len(expected),
    )
