"""Log users in, keep them logged in, and check permissions with the async classes.

Use the async classes with an async web framework or an async database driver. They
behave exactly like the synchronous ones: the same errors, the same security rules, and
the same results. Only the calls change: every method that reaches a store is awaited.

Run it with:

    uv run python examples/async_examples/basics.py
"""

import asyncio
from datetime import timedelta

from masoon import (
    AsyncAuthenticator,
    AsyncAuthorizer,
    AsyncInMemoryRoleAssignmentStore,
    AsyncInMemorySessionStore,
    AsyncInMemoryUserStore,
    AsyncSessionManager,
    Identity,
    InvalidCredentialsError,
    InvalidSessionError,
    PermissionDeniedError,
    Role,
    ScryptPasswordHasher,
    StoredUser,
)

PASSWORD = "correct horse battery staple"


async def log_in(authenticator: AsyncAuthenticator) -> Identity:
    """Log Alice in, and show that wrong credentials all raise the same error."""
    # A successful login returns the user's identity.
    alice = await authenticator.authenticate(username="alice", password=PASSWORD)
    print(alice)  # Identity(id='1', username='alice')

    # A wrong password and an unknown username raise the same error.
    try:
        await authenticator.authenticate(username="alice", password="wrong password")
    except InvalidCredentialsError as error:
        print(error)  # Invalid username or password.

    try:
        await authenticator.authenticate(username="mallory", password=PASSWORD)
    except InvalidCredentialsError as error:
        print(error)  # Invalid username or password.

    return alice


async def use_a_session(sessions: AsyncSessionManager, alice: Identity) -> None:
    """Create a session after the login, validate its token, and log out."""
    token = await sessions.create(alice)

    # On later requests, validate the token sent by the client to get the identity back.
    print(await sessions.validate(token))  # Identity(id='1', username='alice')

    # Logging out revokes the session, so its token stops working immediately.
    await sessions.revoke(token)
    try:
        await sessions.validate(token)
    except InvalidSessionError as error:
        print(error)  # Invalid session.


async def check_permissions(authorizer: AsyncAuthorizer, alice: Identity) -> None:
    """Check permissions with roles, and use them in a policy."""
    bob = Identity(id="2", username="bob")  # Bob has no roles.

    print(await authorizer.has_permission(alice, "posts:edit"))  # True
    print(await authorizer.has_permission(bob, "posts:edit"))  # False

    try:
        await authorizer.require(bob, "posts:edit")
    except PermissionDeniedError as error:
        print(error)  # Permission denied: posts:edit

    # Policies are plain functions, so they stay synchronous. With an async authorizer,
    # await the permissions first, then make the decision without any further awaits.
    def can_edit(permissions: frozenset[str], author_id: str, identity: Identity) -> bool:
        """Allow editors, and authors editing their own posts."""
        return "posts:edit" in permissions or identity.id == author_id

    bob_permissions = await authorizer.permissions_for(bob)
    print(can_edit(bob_permissions, "1", bob))  # False
    print(can_edit(bob_permissions, "2", bob))  # True


async def log_in_without_blocking(authenticator: AsyncAuthenticator) -> None:
    """Show that other tasks keep running while a password is verified.

    AsyncAuthenticator verifies passwords in a worker thread, not on the event loop, so
    a slow password hash does not freeze the rest of the application.
    """
    login_done = asyncio.Event()
    ticks = 0

    async def heartbeat() -> None:
        nonlocal ticks
        while not login_done.is_set():
            ticks += 1
            await asyncio.sleep(0.001)

    background = asyncio.create_task(heartbeat())
    await authenticator.authenticate(username="alice", password=PASSWORD)
    login_done.set()
    await background

    print(ticks > 1)  # True


async def main() -> None:
    """Register a user, then log in, use a session, and check permissions."""
    hasher = ScryptPasswordHasher()
    user_store = AsyncInMemoryUserStore()
    role_store = AsyncInMemoryRoleAssignmentStore()

    authenticator = AsyncAuthenticator(store=user_store, hasher=hasher)
    sessions = AsyncSessionManager(store=AsyncInMemorySessionStore(), validity=timedelta(days=1))
    editor = Role(name="editor", permissions=frozenset({"posts:read", "posts:edit"}))
    authorizer = AsyncAuthorizer(roles=[editor], assignments=role_store)

    # Register a user. Hashing a password is slow on purpose, so run it in a worker
    # thread: calling it directly would block every other task on the event loop.
    # AsyncAuthenticator already does this for you when users log in.
    hashed_password = await asyncio.to_thread(hasher.hash_password, password=PASSWORD)
    await user_store.add(StoredUser(id="1", username="alice", hashed_password=hashed_password))
    await role_store.assign(user_id="1", role_name="editor")

    alice = await log_in(authenticator)
    await use_a_session(sessions, alice)
    await check_permissions(authorizer, alice)
    await log_in_without_blocking(authenticator)


if __name__ == "__main__":
    asyncio.run(main())
