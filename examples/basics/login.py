"""Log users in with a username and password.

Run it with:

    uv run python examples/basics/login.py
"""

from masoon import (
    Authenticator,
    InMemoryUserStore,
    InvalidCredentialsError,
    ScryptPasswordHasher,
    StoredUser,
)

hasher = ScryptPasswordHasher()

# Register a user. Always store the hash, never the password itself.
store = InMemoryUserStore()
store.add(
    StoredUser(
        id="1",
        username="alice",
        hashed_password=hasher.hash_password(password="correct horse battery staple"),
    ),
)

authenticator = Authenticator(store=store, hasher=hasher)

# A successful login returns the user's identity.
identity = authenticator.authenticate(
    username="alice",
    password="correct horse battery staple",
)
print(identity)  # Identity(id='1', username='alice')

# A wrong password raises InvalidCredentialsError.
try:
    authenticator.authenticate(username="alice", password="wrong password")
except InvalidCredentialsError as error:
    print(error)  # Invalid username or password.

# An unknown username raises the same error with the same message, and takes about as
# long as a wrong password. An attacker cannot use the login form to find out which
# usernames exist.
try:
    authenticator.authenticate(username="mallory", password="correct horse battery staple")
except InvalidCredentialsError as error:
    print(error)  # Invalid username or password.
