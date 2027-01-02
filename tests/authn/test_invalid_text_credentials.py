import pytest
from fastapi import FastAPI, HTTPException, status
from fastapi.testclient import TestClient
from pydantic import BaseModel

from masoon.authn.argon2_hasher import Argon2PasswordHasher
from masoon.authn.authenticator import AsyncAuthenticator, Authenticator
from masoon.authn.passwords import PasswordHasher
from masoon.authn.scrypt_hasher import ScryptPasswordHasher
from masoon.errors import InvalidCredentialsError
from masoon.storage.memory import AsyncInMemoryUserStore, InMemoryUserStore, StoredUser
from masoon.storage.protocols import UserRecord

LONE_SURROGATE = "\ud800"
PASSWORD = "password_1"

HASHERS = {
    "argon2": Argon2PasswordHasher,
    "scrypt": lambda: ScryptPasswordHasher(ln=4),
}

# (username, password) pairs that cannot be encoded as UTF-8.
INVALID_CREDENTIALS = [
    pytest.param("apple", LONE_SURROGATE, id="password"),
    pytest.param("apple", f"pass{LONE_SURROGATE}word", id="password-middle"),
    pytest.param(LONE_SURROGATE, PASSWORD, id="username"),
    pytest.param("unknown", LONE_SURROGATE, id="unknown-user"),
]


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


@pytest.fixture(params=list(HASHERS))
def hasher(request: pytest.FixtureRequest) -> CountingHasher:
    return CountingHasher(HASHERS[request.param]())


def _user(hasher: PasswordHasher) -> StoredUser:
    return StoredUser(
        id="1",
        username="apple",
        hashed_password=hasher.hash_password(password=PASSWORD),
    )


def _authenticator(hasher: CountingHasher) -> Authenticator:
    store = InMemoryUserStore()
    store.add(_user(hasher))
    return Authenticator(store=store, hasher=hasher)


async def _async_authenticator(hasher: CountingHasher) -> AsyncAuthenticator:
    store = AsyncInMemoryUserStore()
    await store.add(_user(hasher))
    return AsyncAuthenticator(store=store, hasher=hasher)


@pytest.mark.parametrize(("username", "password"), INVALID_CREDENTIALS)
def test_invalid_text_raises_invalid_credentials(
    hasher: CountingHasher,
    username: str,
    password: str,
) -> None:
    authenticator = _authenticator(hasher)
    hasher.verify_calls = 0

    with pytest.raises(InvalidCredentialsError) as error:
        authenticator.authenticate(username=username, password=password)

    assert str(error.value) == "Invalid username or password."
    assert hasher.verify_calls == 1


@pytest.mark.parametrize(("username", "password"), INVALID_CREDENTIALS)
async def test_async_invalid_text_raises_invalid_credentials(
    hasher: CountingHasher,
    username: str,
    password: str,
) -> None:
    authenticator = await _async_authenticator(hasher)
    hasher.verify_calls = 0

    with pytest.raises(InvalidCredentialsError) as error:
        await authenticator.authenticate(username=username, password=password)

    assert str(error.value) == "Invalid username or password."
    assert hasher.verify_calls == 1


class EncodingUserStore:
    """Encode usernames as UTF-8 before looking them up, like a database driver does."""

    def __init__(self, user: StoredUser) -> None:
        self._user = user
        self.lookups: list[str] = []

    def get_by_username(self, username: str) -> UserRecord | None:
        self.lookups.append(username)
        username.encode("utf-8")
        return self._user if username == self._user.username else None


class AsyncEncodingUserStore:
    """Async version of ``EncodingUserStore``."""

    def __init__(self, user: StoredUser) -> None:
        self._store = EncodingUserStore(user)

    @property
    def lookups(self) -> list[str]:
        return self._store.lookups

    async def get_by_username(self, username: str) -> UserRecord | None:
        return self._store.get_by_username(username)


def test_invalid_username_never_reaches_the_store(hasher: CountingHasher) -> None:
    store = EncodingUserStore(_user(hasher))
    authenticator = Authenticator(store=store, hasher=hasher)

    with pytest.raises(InvalidCredentialsError):
        authenticator.authenticate(username=LONE_SURROGATE, password=PASSWORD)

    assert store.lookups == []


async def test_async_invalid_username_never_reaches_the_store(hasher: CountingHasher) -> None:
    store = AsyncEncodingUserStore(_user(hasher))
    authenticator = AsyncAuthenticator(store=store, hasher=hasher)

    with pytest.raises(InvalidCredentialsError):
        await authenticator.authenticate(username=LONE_SURROGATE, password=PASSWORD)

    assert store.lookups == []


def test_invalid_text_gives_the_same_error_as_a_wrong_password(hasher: CountingHasher) -> None:
    authenticator = _authenticator(hasher)

    with pytest.raises(InvalidCredentialsError) as wrong_password:
        authenticator.authenticate(username="apple", password="wrong_password")
    with pytest.raises(InvalidCredentialsError) as invalid_text:
        authenticator.authenticate(username="apple", password=LONE_SURROGATE)

    assert str(invalid_text.value) == str(wrong_password.value)


def test_non_ascii_credentials_still_work(hasher: CountingHasher) -> None:
    store = InMemoryUserStore()
    store.add(
        StoredUser(
            id="2",
            username="জয়",
            hashed_password=hasher.hash_password(password="পাসওয়ার্ড-🔒"),
        ),
    )
    authenticator = Authenticator(store=store, hasher=hasher)

    identity = authenticator.authenticate(username="জয়", password="পাসওয়ার্ড-🔒")

    assert identity.id == "2"


class LoginRequest(BaseModel):
    username: str
    password: str


def test_fastapi_login_returns_401_instead_of_500() -> None:
    hasher = ScryptPasswordHasher(ln=4)
    store = InMemoryUserStore()
    store.add(_user(hasher))
    authenticator = Authenticator(store=store, hasher=hasher)

    app = FastAPI()

    @app.post("/login")
    def login(credentials: LoginRequest) -> dict[str, str]:
        try:
            identity = authenticator.authenticate(
                username=credentials.username,
                password=credentials.password,
            )
        except InvalidCredentialsError:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED) from None
        return {"id": identity.id}

    client = TestClient(app, raise_server_exceptions=False)
    headers = {"content-type": "application/json"}

    for body in (
        '{"username": "apple", "password": "\\ud800"}',
        '{"username": "\\ud800", "password": "password_1"}',
    ):
        response = client.post("/login", content=body, headers=headers)
        assert response.status_code == status.HTTP_401_UNAUTHORIZED
