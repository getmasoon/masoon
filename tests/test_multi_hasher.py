import pytest

from masoon import (
    AsyncAuthenticator,
    AsyncInMemoryUserStore,
    Authenticator,
    Identity,
    InMemoryUserStore,
    InvalidCredentialsError,
    InvalidHashError,
    MultiHasher,
    ScryptPasswordHasher,
    StoredUser,
)
from masoon.authn.argon2_hasher import Argon2PasswordHasher
from masoon.authn.passwords import PasswordHasher

PASSWORD = "secure-password"
GARBAGE = ["", "not-a-hash", "$", "$scrypt$ln=4,r=8,p=1$broken", "$argon2id$broken"]


def _scrypt() -> ScryptPasswordHasher:
    """Return a scrypt hasher with a low cost, so the tests are fast."""
    return ScryptPasswordHasher(ln=4)


class CountingHasher:
    """Wrap a real hasher and count how often passwords are verified."""

    def __init__(self, hasher: PasswordHasher) -> None:
        self._hasher = hasher
        self.verify_calls = 0

    def hash_password(self, password: str) -> str:
        return self._hasher.hash_password(password=password)

    def verify_password(self, password: str, hashed_password: str) -> bool:
        self.verify_calls += 1
        return self._hasher.verify_password(password=password, hashed_password=hashed_password)

    def needs_rehash(self, hashed_password: str) -> bool:
        return self._hasher.needs_rehash(hashed_password=hashed_password)


def test_multi_hasher_implements_password_hasher_protocol() -> None:
    hasher: PasswordHasher = MultiHasher(Argon2PasswordHasher(), _scrypt())

    assert hasher.verify_password(PASSWORD, hasher.hash_password(PASSWORD))


# New hashes


def test_new_hashes_are_created_by_the_primary() -> None:
    assert (
        MultiHasher(Argon2PasswordHasher(), _scrypt())
        .hash_password(PASSWORD)
        .startswith(
            "$argon2id$",
        )
    )
    assert (
        MultiHasher(_scrypt(), Argon2PasswordHasher())
        .hash_password(PASSWORD)
        .startswith(
            "$scrypt$",
        )
    )


def test_new_hash_verifies() -> None:
    hasher = MultiHasher(Argon2PasswordHasher(), _scrypt())
    hashed_password = hasher.hash_password(PASSWORD)

    assert hasher.verify_password(PASSWORD, hashed_password) is True
    assert hasher.verify_password("wrong-password", hashed_password) is False


def test_primary_alone_works_like_the_primary() -> None:
    primary = _scrypt()
    hasher = MultiHasher(primary)
    hashed_password = primary.hash_password(PASSWORD)

    assert hasher.verify_password(PASSWORD, hashed_password) is True
    assert hasher.verify_password("wrong-password", hashed_password) is False
    assert hasher.needs_rehash(hashed_password) is False
    assert hasher.hash_password(PASSWORD).startswith("$scrypt$")


# Old hashes


@pytest.mark.parametrize(
    ("primary", "legacy"),
    [
        pytest.param(Argon2PasswordHasher(), _scrypt(), id="argon2-then-scrypt"),
        pytest.param(_scrypt(), Argon2PasswordHasher(), id="scrypt-then-argon2"),
    ],
)
def test_hash_from_a_legacy_hasher_verifies(
    primary: PasswordHasher,
    legacy: PasswordHasher,
) -> None:
    hasher = MultiHasher(primary, legacy)
    hashed_password = legacy.hash_password(PASSWORD)

    assert hasher.verify_password(PASSWORD, hashed_password) is True
    assert hasher.verify_password("wrong-password", hashed_password) is False


def test_hash_from_the_last_legacy_hasher_verifies() -> None:
    last = _scrypt()
    hasher = MultiHasher(Argon2PasswordHasher(), Argon2PasswordHasher(), last)

    assert hasher.verify_password(PASSWORD, last.hash_password(PASSWORD)) is True


# The first hasher that recognizes the hash decides


def test_wrong_password_with_a_primary_hash_does_not_try_the_legacy_hashers() -> None:
    legacy = CountingHasher(_scrypt())
    hasher = MultiHasher(Argon2PasswordHasher(), legacy)

    assert hasher.verify_password("wrong-password", hasher.hash_password(PASSWORD)) is False
    assert legacy.verify_calls == 0


def test_correct_password_with_a_primary_hash_does_not_try_the_legacy_hashers() -> None:
    legacy = CountingHasher(_scrypt())
    hasher = MultiHasher(Argon2PasswordHasher(), legacy)

    assert hasher.verify_password(PASSWORD, hasher.hash_password(PASSWORD)) is True
    assert legacy.verify_calls == 0


def test_wrong_password_with_a_legacy_hash_stops_at_that_hasher() -> None:
    scrypt = CountingHasher(_scrypt())
    later = CountingHasher(_scrypt())
    hasher = MultiHasher(Argon2PasswordHasher(), scrypt, later)

    assert hasher.verify_password("wrong-password", scrypt.hash_password(PASSWORD)) is False
    assert scrypt.verify_calls == 1
    assert later.verify_calls == 0


# Hashes no hasher can use


@pytest.mark.parametrize("hashed_password", GARBAGE)
def test_unusable_hash_raises_invalid_hash_error(hashed_password: str) -> None:
    hasher = MultiHasher(Argon2PasswordHasher(), _scrypt())

    with pytest.raises(InvalidHashError, match="None of the hashers") as error:
        hasher.verify_password(PASSWORD, hashed_password)

    assert hashed_password == "" or hashed_password not in str(error.value)


def test_hash_of_a_hasher_that_is_not_configured_raises() -> None:
    hasher = MultiHasher(Argon2PasswordHasher())

    with pytest.raises(InvalidHashError):
        hasher.verify_password(PASSWORD, _scrypt().hash_password(PASSWORD))


def test_every_hasher_is_tried_before_raising() -> None:
    first = CountingHasher(Argon2PasswordHasher())
    second = CountingHasher(_scrypt())

    with pytest.raises(InvalidHashError):
        MultiHasher(first, second).verify_password(PASSWORD, "not-a-hash")

    assert (first.verify_calls, second.verify_calls) == (1, 1)


def test_unusable_hash_is_a_failed_login_through_the_authenticator() -> None:
    store = InMemoryUserStore()
    store.add(StoredUser(id="1", username="apple", hashed_password="not-a-hash"))
    authenticator = Authenticator(
        store=store, hasher=MultiHasher(Argon2PasswordHasher(), _scrypt())
    )

    with pytest.raises(InvalidCredentialsError):
        authenticator.authenticate(username="apple", password=PASSWORD)


# needs_rehash


def test_fresh_primary_hash_does_not_need_rehash() -> None:
    hasher = MultiHasher(Argon2PasswordHasher(), _scrypt())

    assert hasher.needs_rehash(hasher.hash_password(PASSWORD)) is False


def test_legacy_hash_needs_rehash() -> None:
    legacy = _scrypt()
    hasher = MultiHasher(Argon2PasswordHasher(), legacy)

    assert hasher.needs_rehash(legacy.hash_password(PASSWORD)) is True


def test_primary_hash_with_old_settings_needs_rehash() -> None:
    old_hash = ScryptPasswordHasher(ln=4).hash_password(PASSWORD)
    hasher = MultiHasher(ScryptPasswordHasher(ln=5))

    assert hasher.needs_rehash(old_hash) is True
    assert hasher.verify_password(PASSWORD, old_hash) is True


@pytest.mark.parametrize("hashed_password", GARBAGE)
def test_unusable_hash_needs_rehash_without_raising(hashed_password: str) -> None:
    assert MultiHasher(Argon2PasswordHasher(), _scrypt()).needs_rehash(hashed_password) is True


def test_needs_rehash_rejects_a_hash_that_is_not_a_string() -> None:
    hasher = MultiHasher(_scrypt())

    with pytest.raises(TypeError, match="hashed_password must be a string"):
        hasher.needs_rehash(None)  # ty: ignore[invalid-argument-type]


# Arguments


class OnlyHashes:
    def hash_password(self, password: str) -> str:
        return password


class NotCallable:
    hash_password = "not a method"
    verify_password = "not a method"
    needs_rehash = "not a method"


def test_no_hashers_raises_type_error() -> None:
    with pytest.raises(TypeError):
        MultiHasher()  # ty: ignore[missing-argument]


@pytest.mark.parametrize(
    ("hashers", "message"),
    [
        ((None,), r"Hasher 1 \(NoneType\) has no hash_password method"),
        (("argon2",), r"Hasher 1 \(str\) has no hash_password method"),
        ((OnlyHashes(),), r"Hasher 1 \(OnlyHashes\) has no verify_password method"),
        ((NotCallable(),), r"Hasher 1 \(NotCallable\) has no hash_password method"),
        ((Argon2PasswordHasher(), None), r"Hasher 2 \(NoneType\) has no hash_password method"),
        (
            (Argon2PasswordHasher(), _scrypt(), OnlyHashes()),
            r"Hasher 3 \(OnlyHashes\) has no verify_password method",
        ),
    ],
)
def test_object_that_is_not_a_hasher_raises_type_error(
    hashers: tuple[object, ...],
    message: str,
) -> None:
    with pytest.raises(TypeError, match=message):
        MultiHasher(*hashers)  # ty: ignore[invalid-argument-type]


# Through the authenticators


def _users(scrypt: ScryptPasswordHasher, argon2: Argon2PasswordHasher) -> list[StoredUser]:
    return [
        StoredUser(id="1", username="old", hashed_password=scrypt.hash_password(PASSWORD)),
        StoredUser(id="2", username="new", hashed_password=argon2.hash_password(PASSWORD)),
    ]


def test_users_with_old_and_new_hashes_both_log_in() -> None:
    scrypt, argon2 = _scrypt(), Argon2PasswordHasher()
    store = InMemoryUserStore()
    for user in _users(scrypt, argon2):
        store.add(user)
    authenticator = Authenticator(store=store, hasher=MultiHasher(argon2, scrypt))

    assert authenticator.authenticate(username="old", password=PASSWORD) == Identity(
        id="1",
        username="old",
    )
    assert authenticator.authenticate(username="new", password=PASSWORD) == Identity(
        id="2",
        username="new",
    )
    for username in ("old", "new", "unknown"):
        with pytest.raises(InvalidCredentialsError):
            authenticator.authenticate(username=username, password="wrong-password")


async def test_users_with_old_and_new_hashes_both_log_in_async() -> None:
    scrypt, argon2 = _scrypt(), Argon2PasswordHasher()
    store = AsyncInMemoryUserStore()
    for user in _users(scrypt, argon2):
        await store.add(user)
    authenticator = AsyncAuthenticator(store=store, hasher=MultiHasher(argon2, scrypt))

    assert (await authenticator.authenticate(username="old", password=PASSWORD)).id == "1"
    assert (await authenticator.authenticate(username="new", password=PASSWORD)).id == "2"
    with pytest.raises(InvalidCredentialsError):
        await authenticator.authenticate(username="old", password="wrong-password")
