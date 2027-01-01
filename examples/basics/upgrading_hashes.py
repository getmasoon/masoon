"""Move users from scrypt to Argon2 without resetting their passwords.

Stored hashes can only be replaced when a user logs in, because that is the only time
the password is known. ``MultiHasher`` keeps old scrypt hashes working, and
``on_rehash`` saves a new Argon2 hash after each user's next successful login.

Needs the ``argon2`` extra. Run it with:

    uv run python examples/basics/upgrading_hashes.py
"""

from masoon import (
    Argon2PasswordHasher,
    Authenticator,
    Identity,
    MultiHasher,
    ScryptPasswordHasher,
    StoredUser,
)


class UserStore:
    """A user store that can replace a user's hash, like an UPDATE in a real database."""

    def __init__(self) -> None:
        """Start with no users."""
        self._users: dict[str, StoredUser] = {}

    def add(self, user: StoredUser) -> None:
        """Register a user."""
        self._users[user.username] = user

    def get_by_username(self, username: str) -> StoredUser | None:
        """Return the user with this username, or ``None``."""
        return self._users.get(username)

    def save_password_hash(self, identity: Identity, new_hash: str) -> None:
        """Save the new hash of a user.

        With SQL, this is: ``UPDATE users SET hashed_password = ? WHERE id = ?``
        """
        self._users[identity.username] = StoredUser(
            id=identity.id,
            username=identity.username,
            hashed_password=new_hash,
        )


# Users registered while the application still used scrypt.
store = UserStore()
store.add(
    StoredUser(
        id="1",
        username="alice",
        hashed_password=ScryptPasswordHasher().hash_password(password="correct horse"),
    ),
)

# New hashes use Argon2, the first hasher. Old scrypt hashes still verify.
hasher = MultiHasher(Argon2PasswordHasher(), ScryptPasswordHasher())
authenticator = Authenticator(store=store, hasher=hasher, on_rehash=store.save_password_hash)


def stored_hash() -> str:
    """Return Alice's stored hash."""
    user = store.get_by_username("alice")
    if user is None:
        msg = "Alice is missing from the store."
        raise LookupError(msg)
    return user.hashed_password


print(stored_hash().split("$")[1])  # scrypt
print(hasher.needs_rehash(stored_hash()))  # True

# Alice logs in with her old password, as always.
identity = authenticator.authenticate(username="alice", password="correct horse")
print(identity)  # Identity(id='1', username='alice')

# Her hash was replaced with an Argon2 hash, so it no longer needs rehashing.
print(stored_hash().split("$")[1])  # argon2id
print(hasher.needs_rehash(stored_hash()))  # False

# Her password still works with the new hash.
print(authenticator.authenticate(username="alice", password="correct horse").id)  # 1
