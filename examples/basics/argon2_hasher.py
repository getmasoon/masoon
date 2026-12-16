"""Use Argon2 instead of the built-in scrypt hasher.

Argon2id is OWASP's first recommendation for password hashing. It needs the ``argon2``
extra:

    pip install 'masoon[argon2]'

Switching is a one-line change: create an ``Argon2PasswordHasher`` instead of a
``ScryptPasswordHasher``. Everything else in your code stays the same.

Choose the hasher before you store any users. A hasher can only verify hashes that it
created, so switching later means rehashing each password the next time its user logs in.

Run it with:

    uv run python examples/basics/argon2_hasher.py
"""

from masoon import (
    Argon2PasswordHasher,
    Authenticator,
    InMemoryUserStore,
    InvalidCredentialsError,
    StoredUser,
)

# The only line that differs from examples/basics/login.py.
hasher = Argon2PasswordHasher()

store = InMemoryUserStore()
hashed_password = hasher.hash_password(password="correct horse battery staple")
store.add(StoredUser(id="1", username="alice", hashed_password=hashed_password))

# Argon2 hashes start with $argon2id$ and store their own salt and settings.
print(hashed_password.startswith("$argon2id$"))  # True

authenticator = Authenticator(store=store, hasher=hasher)

identity = authenticator.authenticate(username="alice", password="correct horse battery staple")
print(identity)  # Identity(id='1', username='alice')

try:
    authenticator.authenticate(username="alice", password="wrong password")
except InvalidCredentialsError as error:
    print(error)  # Invalid username or password.
