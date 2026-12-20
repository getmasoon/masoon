"""Store users, sessions, and role assignments in SQLite with async code.

This is the async version of ``examples/storage/sqlite_stores.py``. It implements
Masoon's async protocols, ``AsyncUserStore``, ``AsyncSessionStore``, and
``AsyncRoleAssignmentStore``, with aiosqlite, an async driver for SQLite. Compare the two
files to see what changes: every database call is awaited, and every write is committed
explicitly. The database lives in memory, so running the example creates no files.

aiosqlite is a separate package:

    pip install aiosqlite

Run it with:

    uv run python examples/async_examples/aiosqlite_stores.py
"""

import asyncio
import sqlite3
from datetime import datetime, timedelta

import aiosqlite

from masoon import (
    AsyncAuthenticator,
    AsyncAuthorizer,
    AsyncSessionManager,
    InvalidCredentialsError,
    InvalidSessionError,
    Role,
    ScryptPasswordHasher,
    SessionRecord,
    StoredSession,
    StoredUser,
    UserAlreadyExistsError,
)

PASSWORD = "correct horse battery staple"


async def create_tables(connection: aiosqlite.Connection) -> None:
    """Create the users, sessions, and user_roles tables if they do not exist yet."""
    await connection.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY,
            username TEXT NOT NULL UNIQUE,
            hashed_password TEXT NOT NULL
        )
    """)
    await connection.execute("""
        CREATE TABLE IF NOT EXISTS sessions (
            token_hash TEXT PRIMARY KEY,
            user_id TEXT NOT NULL,
            username TEXT NOT NULL,
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL
        )
    """)
    await connection.execute("""
        CREATE TABLE IF NOT EXISTS user_roles (
            user_id TEXT NOT NULL,
            role_name TEXT NOT NULL,
            PRIMARY KEY (user_id, role_name)
        )
    """)
    # aiosqlite has no "with connection:" transactions: commit every write explicitly.
    await connection.commit()


class AsyncSQLiteUserStore:
    """Look up users in the ``users`` table. Implements Masoon's ``AsyncUserStore`` protocol.

    The table stores IDs as integers. Masoon expects string IDs, so the store converts
    them when it reads a user.
    """

    def __init__(self, connection: aiosqlite.Connection) -> None:
        """Initialize the store with an open aiosqlite connection."""
        self._connection = connection

    async def get_by_username(self, username: str) -> StoredUser | None:
        """Return the user with the given username, or None if there is no such user."""
        async with self._connection.execute(
            """
            SELECT id, username, hashed_password
            FROM users
            WHERE username = ?
            """,
            (username,),
        ) as cursor:
            row = await cursor.fetchone()

        if row is None:
            return None

        return StoredUser(id=str(row[0]), username=row[1], hashed_password=row[2])

    async def add(self, username: str, hashed_password: str) -> str:
        """Register a new user with an already hashed password and return the new user's ID.

        This is not part of the ``AsyncUserStore`` protocol. The example uses it to create
        users.

        Raises:
            UserAlreadyExistsError: If a user with the same username already exists.

        """
        try:
            cursor = await self._connection.execute(
                """
                INSERT INTO users (username, hashed_password)
                VALUES (?, ?)
                """,
                (username, hashed_password),
            )
            await self._connection.commit()
        except sqlite3.IntegrityError:
            # aiosqlite passes sqlite3's errors through unchanged.
            await self._connection.rollback()
            raise UserAlreadyExistsError(username) from None

        return str(cursor.lastrowid)


class AsyncSQLiteSessionStore:
    """Store sessions in the ``sessions`` table.

    Implements Masoon's ``AsyncSessionStore`` protocol. Masoon passes only hashes of
    session tokens to the store, never the tokens themselves. Dates are stored as ISO 8601
    text, which keeps their UTC offset.
    """

    def __init__(self, connection: aiosqlite.Connection) -> None:
        """Initialize the store with an open aiosqlite connection."""
        self._connection = connection

    async def add(self, session: SessionRecord) -> None:
        """Save a new session."""
        await self._connection.execute(
            """
            INSERT INTO sessions (token_hash, user_id, username, created_at, expires_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                session.token_hash,
                session.user_id,
                session.username,
                session.created_at.isoformat(),
                session.expires_at.isoformat(),
            ),
        )
        await self._connection.commit()

    async def get_by_token_hash(self, token_hash: str) -> StoredSession | None:
        """Return the session with the given token hash, or None if there is none."""
        async with self._connection.execute(
            """
            SELECT token_hash, user_id, username, created_at, expires_at
            FROM sessions
            WHERE token_hash = ?
            """,
            (token_hash,),
        ) as cursor:
            row = await cursor.fetchone()

        if row is None:
            return None

        return StoredSession(
            token_hash=row[0],
            user_id=row[1],
            username=row[2],
            created_at=datetime.fromisoformat(row[3]),
            expires_at=datetime.fromisoformat(row[4]),
        )

    async def delete(self, token_hash: str) -> None:
        """Delete the session with the given token hash. Do nothing if it does not exist."""
        await self._connection.execute(
            "DELETE FROM sessions WHERE token_hash = ?",
            (token_hash,),
        )
        await self._connection.commit()


class AsyncSQLiteRoleAssignmentStore:
    """Record which roles each user has in the ``user_roles`` table.

    Implements Masoon's ``AsyncRoleAssignmentStore`` protocol. The roles themselves, with
    their permissions, are defined in code; the table only stores role names.
    """

    def __init__(self, connection: aiosqlite.Connection) -> None:
        """Initialize the store with an open aiosqlite connection."""
        self._connection = connection

    async def get_roles(self, user_id: str) -> frozenset[str]:
        """Return the names of the roles assigned to the user.

        Return an empty set if the user has no roles.
        """
        async with self._connection.execute(
            "SELECT role_name FROM user_roles WHERE user_id = ?",
            (user_id,),
        ) as cursor:
            rows = await cursor.fetchall()

        return frozenset(row[0] for row in rows)

    async def assign(self, user_id: str, role_name: str) -> None:
        """Assign a role to a user. Assigning the same role twice has no effect.

        This is not part of the ``AsyncRoleAssignmentStore`` protocol. The example uses it
        to give users roles.
        """
        await self._connection.execute(
            """
            INSERT OR IGNORE INTO user_roles (user_id, role_name)
            VALUES (?, ?)
            """,
            (user_id, role_name),
        )
        await self._connection.commit()


async def count_sessions(connection: aiosqlite.Connection) -> int:
    """Return how many sessions the sessions table holds."""
    async with connection.execute("SELECT COUNT(*) FROM sessions") as cursor:
        row = await cursor.fetchone()
    return 0 if row is None else int(row[0])


async def stored_token_hash(connection: aiosqlite.Connection) -> str | None:
    """Return the value stored in the sessions table, to show it is not the token."""
    async with connection.execute("SELECT token_hash FROM sessions") as cursor:
        row = await cursor.fetchone()
    return None if row is None else str(row[0])


async def run_demo(connection: aiosqlite.Connection) -> None:
    """Register, log in, keep a session, check a permission, and log out with aiosqlite."""
    await create_tables(connection)
    user_store = AsyncSQLiteUserStore(connection)
    session_store = AsyncSQLiteSessionStore(connection)
    role_store = AsyncSQLiteRoleAssignmentStore(connection)
    hasher = ScryptPasswordHasher()

    # Register a user. Hashing is slow on purpose, so run it in a worker thread instead of
    # on the event loop. The table assigns an integer ID, returned as a string.
    hashed_password = await asyncio.to_thread(hasher.hash_password, password=PASSWORD)
    user_id = await user_store.add(username="alice", hashed_password=hashed_password)
    print(user_id)  # 1

    # Usernames are unique, so registering the same name again fails.
    try:
        await user_store.add(username="alice", hashed_password=hashed_password)
    except UserAlreadyExistsError as error:
        print(error)  # User 'alice' already exists.

    # Log in. AsyncAuthenticator reads the user through the aiosqlite store.
    authenticator = AsyncAuthenticator(store=user_store, hasher=hasher)
    identity = await authenticator.authenticate(username="alice", password=PASSWORD)
    print(identity)  # Identity(id='1', username='alice')

    try:
        await authenticator.authenticate(username="alice", password="wrong password")
    except InvalidCredentialsError as error:
        print(error)  # Invalid username or password.

    try:
        await authenticator.authenticate(username="mallory", password=PASSWORD)
    except InvalidCredentialsError as error:
        print(error)  # Invalid username or password.

    # Create a session and validate its token, as a later request would.
    sessions = AsyncSessionManager(store=session_store, validity=timedelta(days=1))
    token = await sessions.create(identity)
    print(await sessions.validate(token))  # Identity(id='1', username='alice')

    # The sessions table holds only a hash of the token, never the token itself.
    print(await stored_token_hash(connection) == token)  # False

    # Roles are defined in code. The user_roles table only records role names.
    editor = Role(name="editor", permissions=frozenset({"posts:edit"}))
    authorizer = AsyncAuthorizer(roles=[editor], assignments=role_store)
    await role_store.assign(user_id=identity.id, role_name="editor")
    print(await authorizer.has_permission(identity, "posts:edit"))  # True
    print(await authorizer.has_permission(identity, "posts:delete"))  # False

    # Logging out deletes the session row, so the token stops working immediately.
    await sessions.revoke(token)
    try:
        await sessions.validate(token)
    except InvalidSessionError as error:
        print(error)  # Invalid session.

    print(await count_sessions(connection))  # 0


async def main() -> None:
    """Run the demo against a new in-memory database, and close it afterwards."""
    async with aiosqlite.connect(":memory:") as connection:
        await run_demo(connection)


if __name__ == "__main__":
    asyncio.run(main())
