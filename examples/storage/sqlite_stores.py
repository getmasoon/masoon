"""Store users, sessions, and role assignments in SQLite.

Masoon works with any database through three small protocols: ``UserStore``,
``SessionStore``, and ``RoleAssignmentStore``. This example implements all three with
``sqlite3`` from Python's standard library, so it needs no extra packages. The database
lives in memory, so running the example creates no files.

Run it with:

    uv run python examples/storage/sqlite_stores.py
"""

import sqlite3
from contextlib import closing
from datetime import UTC, datetime, timedelta

from masoon import (
    Authenticator,
    Authorizer,
    Identity,
    InvalidCredentialsError,
    InvalidSessionError,
    Role,
    ScryptPasswordHasher,
    SessionManager,
    SessionRecord,
    StoredSession,
    StoredUser,
    UserAlreadyExistsError,
)


def to_text(moment: datetime) -> str:
    """Return a datetime as ISO 8601 text in UTC, always with microseconds.

    Every stored date has the same format and offset, so SQLite can compare dates as text:
    ``expires_at <= ?`` is then the same as comparing the datetimes.
    """
    return moment.astimezone(UTC).isoformat(timespec="microseconds")


def create_tables(connection: sqlite3.Connection) -> None:
    """Create the users, sessions, and user_roles tables if they do not exist yet."""
    with connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY,
                username TEXT NOT NULL UNIQUE,
                hashed_password TEXT NOT NULL
            )
        """)
        connection.execute("""
            CREATE TABLE IF NOT EXISTS sessions (
                token_hash TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                username TEXT NOT NULL,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL
            )
        """)
        # Indexes for revoke_all, which deletes by user, and purge_expired, which deletes
        # by expiry. Without them, both would read the whole table.
        connection.execute("CREATE INDEX IF NOT EXISTS sessions_user_id ON sessions (user_id)")
        connection.execute(
            "CREATE INDEX IF NOT EXISTS sessions_expires_at ON sessions (expires_at)"
        )
        connection.execute("""
            CREATE TABLE IF NOT EXISTS user_roles (
                user_id TEXT NOT NULL,
                role_name TEXT NOT NULL,
                PRIMARY KEY (user_id, role_name)
            )
        """)


class SQLiteUserStore:
    """Look up users in the ``users`` table. Implements Masoon's ``UserStore`` protocol.

    The table stores IDs as integers. Masoon expects string IDs, so the store converts
    them when it reads a user.
    """

    def __init__(self, connection: sqlite3.Connection) -> None:
        """Initialize the store with an open SQLite connection."""
        self._connection = connection

    def get_by_username(self, username: str) -> StoredUser | None:
        """Return the user with the given username, or None if there is no such user."""
        row = self._connection.execute(
            """
            SELECT id, username, hashed_password
            FROM users
            WHERE username = ?
            """,
            (username,),
        ).fetchone()

        if row is None:
            return None

        return StoredUser(id=str(row[0]), username=row[1], hashed_password=row[2])

    def add(self, username: str, hashed_password: str) -> str:
        """Register a new user with an already hashed password and return the new user's ID.

        This is not part of the ``UserStore`` protocol. The example uses it to create users.

        Raises:
            UserAlreadyExistsError: If a user with the same username already exists.

        """
        try:
            with self._connection:
                cursor = self._connection.execute(
                    """
                    INSERT INTO users (username, hashed_password)
                    VALUES (?, ?)
                    """,
                    (username, hashed_password),
                )
        except sqlite3.IntegrityError:
            raise UserAlreadyExistsError(username) from None

        return str(cursor.lastrowid)


class SQLiteSessionStore:
    """Store sessions in the ``sessions`` table.

    Implements Masoon's ``SessionStore`` protocol. Masoon passes only hashes of session
    tokens to the store, never the tokens themselves. Dates are stored as ISO 8601 text,
    always in UTC (see ``to_text``).
    """

    def __init__(self, connection: sqlite3.Connection) -> None:
        """Initialize the store with an open SQLite connection."""
        self._connection = connection

    def add(self, session: SessionRecord) -> None:
        """Save a new session."""
        with self._connection:
            self._connection.execute(
                """
                INSERT INTO sessions (token_hash, user_id, username, created_at, expires_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    session.token_hash,
                    session.user_id,
                    session.username,
                    to_text(session.created_at),
                    to_text(session.expires_at),
                ),
            )

    def get_by_token_hash(self, token_hash: str) -> StoredSession | None:
        """Return the session with the given token hash, or None if there is none."""
        row = self._connection.execute(
            """
            SELECT token_hash, user_id, username, created_at, expires_at
            FROM sessions
            WHERE token_hash = ?
            """,
            (token_hash,),
        ).fetchone()

        if row is None:
            return None

        return StoredSession(
            token_hash=row[0],
            user_id=row[1],
            username=row[2],
            created_at=datetime.fromisoformat(row[3]),
            expires_at=datetime.fromisoformat(row[4]),
        )

    def delete(self, token_hash: str) -> None:
        """Delete the session with the given token hash. Do nothing if it does not exist."""
        with self._connection:
            self._connection.execute(
                "DELETE FROM sessions WHERE token_hash = ?",
                (token_hash,),
            )

    def delete_for_user(self, user_id: str) -> None:
        """Delete every session of the user. Do nothing if the user has none."""
        with self._connection:
            self._connection.execute(
                "DELETE FROM sessions WHERE user_id = ?",
                (user_id,),
            )

    def delete_expired(self, now: datetime) -> int:
        """Delete sessions that expire at or before ``now`` and return how many there were."""
        with self._connection:
            cursor = self._connection.execute(
                "DELETE FROM sessions WHERE expires_at <= ?",
                (to_text(now),),
            )
        return cursor.rowcount


class SQLiteRoleAssignmentStore:
    """Record which roles each user has in the ``user_roles`` table.

    Implements Masoon's ``RoleAssignmentStore`` protocol. The roles themselves, with their
    permissions, are defined in code; the table only stores role names.
    """

    def __init__(self, connection: sqlite3.Connection) -> None:
        """Initialize the store with an open SQLite connection."""
        self._connection = connection

    def get_roles(self, user_id: str) -> frozenset[str]:
        """Return the names of the roles assigned to the user.

        Return an empty set if the user has no roles.
        """
        rows = self._connection.execute(
            "SELECT role_name FROM user_roles WHERE user_id = ?",
            (user_id,),
        ).fetchall()
        return frozenset(row[0] for row in rows)

    def assign(self, user_id: str, role_name: str) -> None:
        """Assign a role to a user. Assigning the same role twice has no effect.

        This is not part of the ``RoleAssignmentStore`` protocol. The example uses it to
        give users roles.
        """
        with self._connection:
            self._connection.execute(
                """
                INSERT OR IGNORE INTO user_roles (user_id, role_name)
                VALUES (?, ?)
                """,
                (user_id, role_name),
            )


def run_demo(connection: sqlite3.Connection) -> None:
    """Register, log in, check a permission, log out, and clean up sessions with SQLite."""
    create_tables(connection)
    user_store = SQLiteUserStore(connection)
    session_store = SQLiteSessionStore(connection)
    role_store = SQLiteRoleAssignmentStore(connection)
    hasher = ScryptPasswordHasher()

    # Register a user. The table assigns an integer ID, which the store returns as a string.
    hashed_password = hasher.hash_password(password="correct horse battery staple")
    user_id = user_store.add(username="alice", hashed_password=hashed_password)
    print(user_id)  # 1

    # Usernames are unique, so registering the same name again fails.
    try:
        user_store.add(username="alice", hashed_password=hashed_password)
    except UserAlreadyExistsError as error:
        print(error)  # User 'alice' already exists.

    # Log in. Authenticator reads the user through the SQLite store.
    authenticator = Authenticator(store=user_store, hasher=hasher)
    identity = authenticator.authenticate(username="alice", password="correct horse battery staple")
    print(identity)  # Identity(id='1', username='alice')

    try:
        authenticator.authenticate(username="alice", password="wrong password")
    except InvalidCredentialsError as error:
        print(error)  # Invalid username or password.

    try:
        authenticator.authenticate(username="mallory", password="correct horse battery staple")
    except InvalidCredentialsError as error:
        print(error)  # Invalid username or password.

    # Create a session and validate its token, as a later request would.
    sessions = SessionManager(store=session_store, validity=timedelta(days=1))
    token = sessions.create(identity)
    print(sessions.validate(token))  # Identity(id='1', username='alice')

    # The sessions table holds only a hash of the token, never the token itself.
    (stored_value,) = connection.execute("SELECT token_hash FROM sessions").fetchone()
    print(stored_value == token)  # False

    # Roles are defined in code. The user_roles table only records role names.
    editor = Role(name="editor", permissions=frozenset({"posts:edit"}))
    authorizer = Authorizer(roles=[editor], assignments=role_store)
    role_store.assign(user_id=identity.id, role_name="editor")
    print(authorizer.has_permission(identity, "posts:edit"))  # True
    print(authorizer.has_permission(identity, "posts:delete"))  # False

    # Logging out deletes the session row, so the token stops working immediately.
    sessions.revoke(token)
    try:
        sessions.validate(token)
    except InvalidSessionError as error:
        print(error)  # Invalid session.

    (remaining,) = connection.execute("SELECT COUNT(*) FROM sessions").fetchone()
    print(remaining)  # 0

    run_cleanup_demo(connection, session_store, sessions, identity)


def run_cleanup_demo(
    connection: sqlite3.Connection,
    session_store: SQLiteSessionStore,
    sessions: SessionManager,
    identity: Identity,
) -> None:
    """Log a user out everywhere, and delete expired sessions, with SQLite."""
    # Log in on two devices, then log out everywhere, as after a password change.
    phone = sessions.create(identity)
    laptop = sessions.create(identity)
    sessions.revoke_all(identity.id)
    try:
        sessions.validate(phone)
    except InvalidSessionError as error:
        print(error)  # Invalid session.
    try:
        sessions.validate(laptop)
    except InvalidSessionError as error:
        print(error)  # Invalid session.

    # Expired sessions stay in the table until they are deleted. These two were created
    # two days ago and were valid for one day.
    two_days_ago = datetime.now(UTC) - timedelta(days=2)
    old_sessions = SessionManager(
        store=session_store, validity=timedelta(days=1), clock=lambda: two_days_ago
    )
    old_sessions.create(identity)
    old_sessions.create(identity)
    sessions.create(identity)  # Still valid, so purge_expired keeps it.

    # Run purge_expired on a schedule, for example once an hour, to delete them.
    print(sessions.purge_expired())  # 2
    (remaining,) = connection.execute("SELECT COUNT(*) FROM sessions").fetchone()
    print(remaining)  # 1


def main() -> None:
    """Run the demo against a new in-memory database, and close it afterwards."""
    with closing(sqlite3.connect(":memory:")) as connection:
        run_demo(connection)


if __name__ == "__main__":
    main()
