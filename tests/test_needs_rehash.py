from collections.abc import Callable

import pytest
from argon2 import PasswordHasher as Argon2Hasher

from masoon import ScryptPasswordHasher
from masoon.authn.argon2_hasher import Argon2PasswordHasher

PASSWORD = "secure-password"

# The PasswordHasher protocol gains needs_rehash in a later commit, so the tests name the
# two hashers directly.
type Hasher = ScryptPasswordHasher | Argon2PasswordHasher

HASHERS: dict[str, Callable[[], Hasher]] = {
    "scrypt": lambda: ScryptPasswordHasher(ln=4),
    "argon2": Argon2PasswordHasher,
}

# A hash from each hasher, so each can be checked against the other's format.
OTHER_HASHER = {"scrypt": "argon2", "argon2": "scrypt"}


@pytest.fixture(params=list(HASHERS))
def hasher_name(request: pytest.FixtureRequest) -> str:
    return request.param


@pytest.fixture
def hasher(hasher_name: str) -> Hasher:
    return HASHERS[hasher_name]()


# Both hashers


def test_fresh_hash_does_not_need_rehash(hasher: Hasher) -> None:
    assert hasher.needs_rehash(hasher.hash_password(PASSWORD)) is False


def test_hash_from_the_other_hasher_needs_rehash(hasher: Hasher, hasher_name: str) -> None:
    other = HASHERS[OTHER_HASHER[hasher_name]]()

    assert hasher.needs_rehash(other.hash_password(PASSWORD)) is True


@pytest.mark.parametrize(
    "hashed_password",
    ["", "not-a-hash", "$", "$scrypt$", "$argon2id$", "$argon2id$v=19$m=65536,t=3,p=4$broken"],
)
def test_unusable_hash_needs_rehash_without_raising(
    hasher: Hasher,
    hashed_password: str,
) -> None:
    assert hasher.needs_rehash(hashed_password) is True


@pytest.mark.parametrize("hashed_password", [None, 123, b"$scrypt$ln=4,r=8,p=1$a$b"])
def test_hash_that_is_not_a_string_raises_type_error(
    hasher: Hasher,
    hashed_password: object,
) -> None:
    with pytest.raises(TypeError, match="hashed_password must be a string"):
        hasher.needs_rehash(hashed_password)  # ty: ignore[invalid-argument-type]


# scrypt


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ({"ln": 4}, {"ln": 5}),
        ({"ln": 5}, {"ln": 4}),
        ({"ln": 4, "r": 8}, {"ln": 4, "r": 4}),
        ({"ln": 4, "p": 1}, {"ln": 4, "p": 2}),
        ({"ln": 4, "salt_bytes": 16}, {"ln": 4, "salt_bytes": 32}),
        ({"ln": 4, "hash_bytes": 32}, {"ln": 4, "hash_bytes": 64}),
    ],
)
def test_scrypt_hash_with_other_settings_needs_rehash(
    old: dict[str, int],
    new: dict[str, int],
) -> None:
    hashed_password = ScryptPasswordHasher(**old).hash_password(PASSWORD)
    hasher = ScryptPasswordHasher(**new)

    assert hasher.needs_rehash(hashed_password) is True
    # Out of date does not mean broken: the password still verifies.
    assert hasher.verify_password(PASSWORD, hashed_password) is True


def test_scrypt_hash_with_the_same_settings_does_not_need_rehash() -> None:
    settings = {"ln": 5, "r": 4, "p": 2, "salt_bytes": 24, "hash_bytes": 48}
    hashed_password = ScryptPasswordHasher(**settings).hash_password(PASSWORD)

    assert ScryptPasswordHasher(**settings).needs_rehash(hashed_password) is False


@pytest.mark.parametrize(
    "corrupt",
    [
        lambda h: h.replace("ln=4", "ln=99"),  # parameters out of range
        lambda h: h.replace("ln=4", "ln=x"),  # malformed parameters
        lambda h: h + "$extra",  # too many parts
        lambda h: h[: h.rindex("$")] + "$!!!!",  # hash is not base64
        lambda h: h[: h.rindex("$")] + "$AAAA",  # hash too short
    ],
)
def test_corrupted_scrypt_hash_needs_rehash(corrupt: Callable[[str], str]) -> None:
    hasher = ScryptPasswordHasher(ln=4)

    assert hasher.needs_rehash(corrupt(hasher.hash_password(PASSWORD))) is True


# Argon2


@pytest.mark.parametrize(
    "old_hasher",
    [
        pytest.param(Argon2Hasher(time_cost=2), id="time_cost"),
        pytest.param(Argon2Hasher(memory_cost=32768), id="memory_cost"),
        pytest.param(Argon2Hasher(parallelism=2), id="parallelism"),
        pytest.param(Argon2Hasher(hash_len=16), id="hash_len"),
    ],
)
def test_argon2_hash_with_other_settings_needs_rehash(old_hasher: Argon2Hasher) -> None:
    hashed_password = old_hasher.hash(PASSWORD)
    hasher = Argon2PasswordHasher()

    assert hasher.needs_rehash(hashed_password) is True
    # Out of date does not mean broken: the password still verifies.
    assert hasher.verify_password(PASSWORD, hashed_password) is True


def test_argon2_hash_with_the_library_defaults_does_not_need_rehash() -> None:
    assert Argon2PasswordHasher().needs_rehash(Argon2Hasher().hash(PASSWORD)) is False
