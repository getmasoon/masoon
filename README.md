# Masoon

Framework-agnostic authentication and authorization for Python.

> **Status: pre-alpha.** Masoon is in early development. The API will change
> and it is not ready for production use.

## Features

**Available now**

- **Username and password login** with a single `Authenticator`.
- **Session tokens**: keep users logged in, with expiry, logout, logging out everywhere,
  and cleanup of expired sessions. Only a hash of each token is stored.
- **Role-based access control**: define roles in code, assign them to users, and check
  permissions. Access is denied by default.
- **Authorization policies**: combine rules such as "editors, or the post's author" for
  decisions that depend on the resource being accessed.
- **Password hashing built in**: scrypt from Python's standard library, with secure
  defaults and no extra packages. Argon2 is available as an optional extra.
- **Password upgrades**: switch hashers or raise their cost without resetting anyone's
  password. Old hashes keep working and are replaced at each user's next login.
- **FastAPI integration**: protect routes with a login or a permission check in one line
  (optional extra).
- **Flask integration**: protect views with `login_required` and `require_permission`
  decorators (optional extra).
- **Django integration**: the same decorators for Django views, sync or async, plus a
  middleware for errors raised inside views (optional extra).
- **Async support**: async versions of the authenticator, session manager, and authorizer
  for async database drivers. Password hashing runs in a worker thread, so it never blocks
  the event loop.
- **Bring your own storage**: plug in any database or ORM by implementing a small protocol.
- **Safe failures**: a wrong password and an unknown username raise the same error and take
  about the same time, so attackers cannot discover which usernames exist.
- **Typed**: fully type-hinted and checked with ty.
- **Minimal core**: no required dependencies. `pip install masoon` is enough to log users
  in.

**Planned**

- A documentation site.

## Installation

Masoon requires Python 3.12 or newer and has no required dependencies:

```bash
pip install masoon
```

Or with uv:

```bash
uv add masoon
```

This includes `ScryptPasswordHasher`, which needs nothing else. For Argon2, the stronger
password hasher, add the `argon2` extra. See
[Choosing a password hasher](#choosing-a-password-hasher).

```bash
pip install 'masoon[argon2]'
```

To use a web framework integration, add the `fastapi`, `flask`, or `django` extra. You can
install several extras at once:

```bash
pip install 'masoon[fastapi]'
pip install 'masoon[flask]'
pip install 'masoon[django]'

# With Argon2 as well
pip install 'masoon[argon2,fastapi]'
```

## Quick start

```python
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

# A failed login raises InvalidCredentialsError.
try:
    authenticator.authenticate(username="alice", password="wrong password")
except InvalidCredentialsError as error:
    print(error)  # Invalid username or password.
```

`InMemoryUserStore` is meant for tests and examples. In a real application, connect your
own database as shown below.

## Examples

Runnable examples for every feature are in the [`examples/`](examples/) folder: login,
sessions, roles, policies, SQLite and async stores, and complete FastAPI, Flask, and Django
apps. Every example runs in the test suite, so they always match the current version of
Masoon. See [`examples/README.md`](examples/README.md) for what each one shows and how to run
it.

## Choosing a password hasher

Masoon includes two password hashers. Both work with every part of Masoon, including
`AsyncAuthenticator` and the web framework integrations.

| Hasher | Install | Notes |
|---|---|---|
| `ScryptPasswordHasher` | Built in | scrypt from Python's standard library. No extra packages. |
| `Argon2PasswordHasher` | `pip install 'masoon[argon2]'` | Argon2id, OWASP's first recommendation. Use it if you can install the extra. |
| `MultiHasher` | Built in | Combines hashers: new hashes use the first one, and hashes from the others still verify. See [Upgrading password hashes](#upgrading-password-hashes). |

To switch in a new application, change one line. Nothing else in your code changes. If
your users already have hashes from another hasher, see
[Upgrading password hashes](#upgrading-password-hashes) instead.

```python
from masoon import Argon2PasswordHasher

hasher = Argon2PasswordHasher()
```

How `ScryptPasswordHasher` works:

- **Secure defaults.** The defaults are one of OWASP's recommended settings for scrypt:
  N = 2^16 (`ln=16`), `r=8`, and `p=2`. Each hash needs about 64 MiB of memory, which makes
  guessing passwords with graphics cards expensive while keeping many simultaneous logins
  affordable for your server.
- **A new random salt for every password**, so two users with the same password get
  different hashes.
- **The parameters are stored with each hash**, in the format
  `$scrypt$ln=16,r=8,p=2$<salt>$<hash>`. If you raise the cost later, hashes created with
  the old settings still verify, and `on_rehash` can replace them; see
  [Upgrading password hashes](#upgrading-password-hashes).
- **Damaged hashes are rejected.** A stored hash that is malformed, or whose parameters
  would need more than 1 GiB of memory, raises `InvalidHashError` instead of returning
  `False`, so corrupted or tampered data is noticed instead of looking like a wrong
  password.
- **Lower the cost only in tests.** `ScryptPasswordHasher(ln=4)` is much faster, but far
  too weak for real passwords.

Both hashers normalize passwords to Unicode NFC before hashing them. Some characters,
such as "é", can be typed either as one character or as "e" followed by an accent, and
devices differ in which one they send; after normalizing, both log in. Hashes created
before Masoon 0.11.0 still verify.

Masoon never stores or logs passwords, and you should not either: store only the string
that `hash_password` returns.

To use another algorithm, write a class with `hash_password`, `verify_password`, and
`needs_rehash` methods that match the `PasswordHasher` protocol, and pass it to
`Authenticator`. `needs_rehash` tells whether a stored hash should be replaced at the next
login, because it was created with older settings or is not a hash of this algorithm; it
must not raise for a bad hash. Use an established library for the algorithm itself; never
write your own.

### Upgrading password hashes

A stored hash can only be replaced when the user logs in, because that is the only time
Masoon sees the password. Two pieces make this work without resetting anyone's password:

- **`MultiHasher(primary, *legacy)`** creates every new hash with `primary` and still
  verifies hashes created by the `legacy` hashers.
- **`on_rehash`**, an option of `Authenticator` and `AsyncAuthenticator`, is called after
  a successful login whose stored hash needs replacing. It receives the user's identity
  and a new hash, and saves the hash.

For example, to move from scrypt to Argon2:

<!-- readme-test: compile-only, needs DatabaseUserStore and connection from "Using your own database" -->
```python
from masoon import (
    Argon2PasswordHasher,
    Authenticator,
    Identity,
    MultiHasher,
    ScryptPasswordHasher,
)


def save_password_hash(identity: Identity, new_hash: str) -> None:
    connection.execute(
        "UPDATE users SET hashed_password = ? WHERE id = ?",
        (new_hash, identity.id),
    )
    connection.commit()


authenticator = Authenticator(
    store=DatabaseUserStore(connection),
    hasher=MultiHasher(Argon2PasswordHasher(), ScryptPasswordHasher()),
    on_rehash=save_password_hash,
)
```

`DatabaseUserStore` is the store from [Using your own database](#using-your-own-database).
With `AsyncAuthenticator`, `on_rehash` can also be an `async` function.

To raise the cost of the same hasher, you do not need `MultiHasher`: pass the hasher with
its new settings, such as `ScryptPasswordHasher(ln=17)`, together with `on_rehash`.
scrypt and Argon2 store their settings in every hash, so old hashes still verify, and
they are replaced at the next login.

What to expect:

- **Old hashes keep working** until each user logs in once. A user who never logs in
  again keeps the old hash. To replace those hashes too, ask these users to reset their
  password, for example after a deadline.
- **A failed save does not break the login.** If `on_rehash` raises, the user is still
  logged in, the old hash still works, and the next login tries again. A warning is
  logged; see [Logging](#logging).
- **`on_rehash` can run twice** for the same user if they log in twice at the same moment.
  Saving the same kind of hash twice is harmless.
- **Logins take about the same time again.** An old hash with cheaper settings makes a
  wrong password faster to reject than an unknown username, which could tell an attacker
  that the username exists. Once the hash is replaced, both take the same time.

[`examples/basics/upgrading_hashes.py`](examples/basics/upgrading_hashes.py) runs the
whole move from scrypt to Argon2.

### Many logins at the same time

Each password hash needs a lot of memory on purpose: about 64 MiB with the default scrypt
settings. So that a burst of logins cannot exhaust your server's memory, each
authenticator runs at most as many hashes at the same time as the server has CPU cores.
Further logins wait for their turn; they are not rejected. Running more hashes at once
than there are cores would not be faster anyway.

To change the limit, pass `max_concurrent_hashes`:

```python
authenticator = Authenticator(store=store, hasher=hasher, max_concurrent_hashes=4)
```

The limit applies to one authenticator, so create one for your application and share it,
instead of one for each request.

### Usernames

Usernames are compared exactly as they are stored: `Alice` and `alice` are different
users, and so are usernames that differ only in spaces. To make logins case-insensitive,
store usernames in lowercase and lowercase the submitted username before calling
`authenticate`. Passwords are normalized as described above, but never lowercased.

## Sessions

After a successful login, create a session so the user stays logged in. `SessionManager`
returns a random token that your application sends to the client, for example in a
cookie. On later requests, validate the token to get the user's identity back.

```python
from datetime import timedelta

from masoon import Identity, InMemorySessionStore, InvalidSessionError, SessionManager

sessions = SessionManager(store=InMemorySessionStore(), validity=timedelta(days=1))

# After a successful login, create a session for the identity that authenticate returned.
identity = Identity(id="1", username="alice")
token = sessions.create(identity)

# On each later request, validate the token sent by the client.
identity = sessions.validate(token)
print(identity)  # Identity(id='1', username='alice')

# On logout, revoke the session. The token stops working immediately.
sessions.revoke(token)

try:
    sessions.validate(token)
except InvalidSessionError as error:
    print(error)  # Invalid session.
```

How sessions work:

- **The token is returned only once**, by `create`. Masoon stores a SHA-256 hash of it,
  never the token itself, so a leaked session database cannot be used to log in.
- **Sessions expire** after the `validity` you choose. Validating an expired token raises
  `InvalidSessionError` and removes the session from the store. The validity must be a
  positive `timedelta` of at most 3650 days, about 10 years (`MAX_SESSION_VALIDITY` in
  `masoon.authn.sessions`); anything else raises `TypeError` or `ValueError` when the
  manager is created, so a mistake shows up when your application starts.
- **One error for every failure.** Unknown, expired, and revoked tokens all raise the same
  `InvalidSessionError`, so the error never reveals why a token was rejected.
- **Revoking is safe to repeat.** Revoking a token that does not exist does nothing.

### Logging out everywhere

`revoke_all` revokes every session of a user, on every device:

```python
sessions.revoke_all(identity.id)
```

Call it when a user changes their password, or when you delete or disable an account.
Otherwise a session created before the change, for example by an attacker who knew the
old password, keeps working until it expires. `revoke_all` also revokes the session of
the request that calls it, so create a new session afterwards if the user should stay
logged in.

### Cleaning up expired sessions

An expired session is rejected and deleted when its token is used again, but a token that
is never used again stays in the store. `purge_expired` deletes every expired session and
returns how many it deleted:

```python
deleted = sessions.purge_expired()
print(deleted)  # 0
```

Run it on a schedule, for example once an hour from a cron job or a background task, so
the session table does not grow forever.

`InMemorySessionStore` loses all sessions when your application restarts. In a real
application, store sessions in your own database as shown below.

## Authorization

Masoon uses role-based access control. Define roles in your code, each with a set of
permissions, then record which roles each user has. `Authorizer` answers whether an
identity is allowed to do something.

```python
from masoon import (
    Authorizer,
    Identity,
    InMemoryRoleAssignmentStore,
    PermissionDeniedError,
    Role,
)

# Define roles in code. Permissions are plain strings.
viewer = Role(name="viewer", permissions=frozenset({"posts:read"}))
editor = Role(name="editor", permissions=frozenset({"posts:read", "posts:edit"}))

# Record which roles each user has.
assignments = InMemoryRoleAssignmentStore()
assignments.assign(user_id="1", role_name="editor")

authorizer = Authorizer(roles=[viewer, editor], assignments=assignments)
alice = Identity(id="1", username="alice")

print(authorizer.has_permission(alice, "posts:edit"))  # True
print(authorizer.has_permission(alice, "posts:delete"))  # False

# In a request handler, use require. It raises if the permission is missing.
try:
    authorizer.require(alice, "posts:delete")
except PermissionDeniedError as error:
    print(error)  # Permission denied: posts:delete
```

How authorization works:

- **Access is denied by default.** A user with no roles has no permissions.
- **Undefined roles grant nothing.** If a user is assigned a role name that your code does
  not define, for example one you removed, it is ignored.
- **Permissions match exactly.** `posts:edit` does not match `Posts:Edit` or `posts:*`.
- **There is no built-in admin.** To give a user every permission, define a role that
  lists them explicitly.
- **Permissions from several roles combine.** A user with two roles has the permissions
  of both.
- **Roles cannot change after they are created.** Their permissions are always stored as
  a `frozenset`, and two roles with the same name raise `ValueError`.
- **Role names are matched exactly.** A role name must be a non-empty string, and it is
  stored as you wrote it, without changing case or removing spaces.

`InMemoryRoleAssignmentStore` is meant for tests and examples. In a real application,
store role assignments in your own database as shown below.

## Policies

Roles answer "can editors edit posts?". Policies answer "can this user edit this post?",
for rules that depend on the resource being accessed.

A policy is any function that takes an `Identity` and a resource and returns `True` or
`False`. Combine policies with `all_of`, `any_of`, and `not_`, then call `enforce` in your
request handler.

```python
from dataclasses import dataclass

from masoon import (
    Authorizer,
    Identity,
    InMemoryRoleAssignmentStore,
    PermissionDeniedError,
    Policy,
    Role,
    any_of,
    enforce,
    has_permission,
    is_owner,
)


@dataclass(frozen=True)
class Post:
    id: int
    author_id: str
    published: bool


assignments = InMemoryRoleAssignmentStore()
assignments.assign(user_id="9", role_name="editor")
authorizer = Authorizer(
    roles=[Role(name="editor", permissions=frozenset({"posts:edit"}))],
    assignments=assignments,
)

# Editors can edit any post. Authors can edit their own posts.
can_edit: Policy[Post] = any_of(
    has_permission(authorizer, "posts:edit"),
    is_owner(lambda post: post.author_id),
)

alice = Identity(id="1", username="alice")
bob = Identity(id="2", username="bob")
editor = Identity(id="9", username="eve")
post = Post(id=7, author_id="1", published=True)

enforce(can_edit, alice, post)  # Allowed: Alice wrote the post.
enforce(can_edit, editor, post)  # Allowed: Eve is an editor.

try:
    enforce(can_edit, bob, post)
except PermissionDeniedError as error:
    print(error)  # Permission denied.
```

Write your own policies as plain functions, and combine them with the built-in ones:

```python
def is_published(identity: Identity, post: Post) -> bool:
    return post.published


# Anyone can read published posts. Authors can also read their own drafts.
can_read: Policy[Post] = any_of(is_published, is_owner(lambda post: post.author_id))
```

The building blocks:

| Function | Allows access when |
|---|---|
| `all_of(*policies)` | Every policy allows it. Checking stops at the first denial. |
| `any_of(*policies)` | At least one policy allows it. Checking stops at the first approval. |
| `not_(policy)` | The policy denies it. |
| `has_permission(authorizer, permission)` | The identity has the permission through its roles. |
| `is_owner(get_owner_id)` | `get_owner_id(resource)` equals the identity's ID. |

How policies work:

- **`enforce` raises `PermissionDeniedError`** when the policy denies access. The message
  is always `Permission denied.`, so it does not reveal which rule failed.
- **Policies must return a `bool`.** A policy that returns anything else, such as a string
  or `None`, raises `TypeError` instead of being treated as allowed. This catches mistakes
  like `return post.author_id` where `return post.author_id == identity.id` was meant.
- **`all_of()` and `any_of()` need at least one policy.** Calling them with none raises
  `ValueError`, because an empty `all_of` would allow everything.
- **Ownerless resources are denied.** If `get_owner_id` returns `None` or an empty
  string, `is_owner` denies access. An identity with an empty ID owns nothing, so an empty
  value never matches another empty value. Integer owner IDs are converted to strings
  before they are compared, and `bool` owner IDs raise `TypeError`.
- **Errors are not hidden.** If a policy raises an exception, it propagates to your code.

In a FastAPI application, call `add_exception_handlers(app)` once so that a
`PermissionDeniedError` raised by `enforce` returns 403 instead of 500. See
[Policies in FastAPI routes](#policies-in-fastapi-routes).

## FastAPI

The `fastapi` extra adds `MasoonFastAPI`, which provides FastAPI dependencies for
authentication and authorization. Create it once with your `SessionManager` and, if your
routes check permissions, your `Authorizer`. It also accepts `AsyncSessionManager` and
`AsyncAuthorizer`; see [Async FastAPI](#async-fastapi).

```python
from datetime import timedelta
from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException, Response, status
from pydantic import BaseModel

from masoon import (
    Authenticator,
    Authorizer,
    Identity,
    InMemoryRoleAssignmentStore,
    InMemorySessionStore,
    InMemoryUserStore,
    InvalidCredentialsError,
    Role,
    ScryptPasswordHasher,
    SessionManager,
    StoredUser,
)
from masoon.contrib.fastapi import MasoonFastAPI, add_exception_handlers

hasher = ScryptPasswordHasher()
users = InMemoryUserStore()
users.add(
    StoredUser(
        id="1",
        username="alice",
        hashed_password=hasher.hash_password(password="correct horse battery staple"),
    ),
)

assignments = InMemoryRoleAssignmentStore()
assignments.assign(user_id="1", role_name="editor")

authenticator = Authenticator(store=users, hasher=hasher)
sessions = SessionManager(store=InMemorySessionStore(), validity=timedelta(days=1))
authorizer = Authorizer(
    roles=[Role(name="editor", permissions=frozenset({"posts:read", "posts:edit"}))],
    assignments=assignments,
)

masoon = MasoonFastAPI(sessions, authorizer)
app = FastAPI()
add_exception_handlers(app)


class LoginRequest(BaseModel):
    username: str
    password: str


@app.post("/login")
def login(credentials: LoginRequest) -> dict[str, str]:
    try:
        identity = authenticator.authenticate(
            username=credentials.username,
            password=credentials.password,
        )
    except InvalidCredentialsError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
        ) from None
    return {"access_token": sessions.create(identity), "token_type": "bearer"}


# Revoke the session. Clearing the cookie matters only if you use use_cookie=True.
@app.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(
    token: Annotated[str, Depends(masoon.current_token)],
    response: Response,
) -> None:
    sessions.revoke(token)
    response.delete_cookie(masoon.cookie_name)


# Any logged-in user.
@app.get("/me")
def me(identity: Annotated[Identity, Depends(masoon.current_identity)]) -> dict[str, str]:
    return {"id": identity.id, "username": identity.username}


# Only users with the posts:edit permission.
@app.put("/posts/{post_id}")
def edit_post(
    post_id: int,
    identity: Annotated[Identity, Depends(masoon.require_permission("posts:edit"))],
) -> dict[str, str]:
    return {"edited": str(post_id), "by": identity.username}
```

Clients send the token from `/login` in the `Authorization` header:

```text
Authorization: Bearer <access_token>
```

How the integration works:

- **Where the token comes from.** By default, the token is read only from the
  `Authorization: Bearer` header. To also accept it from a cookie when there is no bearer
  header, pass `use_cookie=True`; the cookie is named `masoon_session`, and you can change
  it with `cookie_name="..."`. If a bearer header is present but invalid, the request is
  rejected; the cookie is not used instead.
- **Cookies need CSRF protection.** Browsers send cookies with every request, including
  requests started by other websites, and FastAPI has no protection against cross-site
  request forgery (CSRF) of its own. That is why cookies are off by default. If you turn
  them on, set the cookie with `samesite="lax"` or `samesite="strict"`, and check the
  `Origin` header of requests that change data.
- **Choose a cookie name of its own.** Do not use `session`: Starlette's
  `SessionMiddleware`, and Flask's `session`, use that name for their own cookie and
  would overwrite the token. The Flask and Django integrations refuse a `cookie_name`
  that is their framework's own session cookie.
- **401 Unauthorized.** A missing, invalid, expired, or revoked token always returns the
  same response, `{"detail": "Not authenticated"}`, with a `WWW-Authenticate: Bearer`
  header. The client cannot tell why the token was rejected.
- **403 Forbidden.** A logged-in user without the required permission gets
  `{"detail": "Forbidden"}`. The response does not name the missing permission.
- **Logging out.** `current_token` returns the validated session token of the request,
  from the header, or from the cookie with `use_cookie=True`, so a logout route can revoke
  it. It responds with 401 in
  the same cases as `current_identity`. `masoon.cookie_name` gives the cookie name, so the
  route can also clear the cookie.
- **One check per request.** The token is validated only once, even if a route uses
  `current_identity`, `current_token`, and `require_permission` together.
- **Setup errors.** Calling `require_permission` without passing an `Authorizer` raises
  `ValueError` when your routes are defined, not during a request.
- **API docs.** The bearer header appears in FastAPI's `/docs` page, and the cookie too
  with `use_cookie=True`, so you can test protected routes with the **Authorize** button.
- **Sync or async.** `MasoonFastAPI` accepts `SessionManager` or `AsyncSessionManager`,
  and `Authorizer` or `AsyncAuthorizer`, in any combination. Your routes use the same
  dependencies either way.

### Validating tokens yourself

`current_identity` reads the token from the `Authorization` header, and from the cookie with
`use_cookie=True`.
If a route gets its token from somewhere else, for example a custom header, call
`SessionManager.validate` in the route. `add_exception_handlers(app)` turns the
`InvalidSessionError` it raises into the same 401 response that `current_identity`
returns, including the `WWW-Authenticate: Bearer` header:

```python
from fastapi import Header

from masoon import InvalidSessionError


@app.get("/reports")
def reports(x_session_token: Annotated[str | None, Header()] = None) -> dict[str, str]:
    if x_session_token is None:
        raise InvalidSessionError  # 401 if the header is missing.
    identity = sessions.validate(x_session_token)  # 401 if the token is not valid.
    return {"owner": identity.username}
```

Make the header optional and raise `InvalidSessionError` yourself when it is missing.
Otherwise FastAPI rejects the request with `422 Unprocessable Entity` before your code runs.

Avoid passing tokens in the URL, for example as a query parameter. URLs end up in browser
history, server logs, and `Referer` headers.

### Policies in FastAPI routes

Policies usually depend on a resource that the route loads first, so call `enforce` inside
the route. `add_exception_handlers(app)` turns the `PermissionDeniedError` it raises into
the same 403 response that `require_permission` returns:

```python
from dataclasses import dataclass

from masoon import Policy, enforce, is_owner


@dataclass(frozen=True)
class Post:
    id: int
    author_id: str


POSTS = {1: Post(id=1, author_id="1"), 2: Post(id=2, author_id="2")}
can_delete: Policy[Post] = is_owner(lambda post: post.author_id)


@app.delete("/posts/{post_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_post(
    post_id: int,
    identity: Annotated[Identity, Depends(masoon.current_identity)],
) -> None:
    post = POSTS.get(post_id)
    if post is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND)
    enforce(can_delete, identity, post)  # 403 if the user is not the author.
    del POSTS[post_id]
```

Without `add_exception_handlers`, FastAPI treats these errors as bugs and returns
`500 Internal Server Error`. The handlers only change `PermissionDeniedError` and
`InvalidSessionError`; other exceptions behave as before.

Define the login route with `def`, not `async def`. Password hashing is deliberately slow,
and FastAPI runs `def` routes in a thread pool so that hashing does not block other
requests.

If you store the token in a cookie instead of returning it, create `MasoonFastAPI` with
`use_cookie=True`, and set the cookie with `httponly=True`, `secure=True`, and
`samesite="lax"` so that scripts cannot read it, it is only sent over HTTPS, and other
websites cannot make the browser send it with their requests.

`MasoonFastAPI` is imported from `masoon.contrib.fastapi`, not from `masoon`, so that
`import masoon` keeps working without FastAPI installed.

### Async FastAPI

If your application uses async stores, pass `AsyncSessionManager` and `AsyncAuthorizer`
to `MasoonFastAPI`. The dependencies are used exactly as before; only your own route code
awaits the async methods.

```python
from datetime import timedelta
from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException, Response, status
from pydantic import BaseModel

from masoon import (
    AsyncAuthenticator,
    AsyncAuthorizer,
    AsyncInMemoryRoleAssignmentStore,
    AsyncInMemorySessionStore,
    AsyncInMemoryUserStore,
    AsyncSessionManager,
    Identity,
    InvalidCredentialsError,
    Role,
    ScryptPasswordHasher,
)
from masoon.contrib.fastapi import MasoonFastAPI

hasher = ScryptPasswordHasher()
users = AsyncInMemoryUserStore()
assignments = AsyncInMemoryRoleAssignmentStore()

authenticator = AsyncAuthenticator(store=users, hasher=hasher)
sessions = AsyncSessionManager(store=AsyncInMemorySessionStore(), validity=timedelta(days=1))
authorizer = AsyncAuthorizer(
    roles=[Role(name="editor", permissions=frozenset({"posts:edit"}))],
    assignments=assignments,
)

masoon = MasoonFastAPI(sessions, authorizer)
app = FastAPI()


class LoginRequest(BaseModel):
    username: str
    password: str


@app.post("/login")
async def login(credentials: LoginRequest) -> dict[str, str]:
    try:
        identity = await authenticator.authenticate(
            username=credentials.username,
            password=credentials.password,
        )
    except InvalidCredentialsError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password.",
        ) from None
    return {"access_token": await sessions.create(identity), "token_type": "bearer"}


@app.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
async def logout(token: Annotated[str, Depends(masoon.current_token)], response: Response) -> None:
    await sessions.revoke(token)
    response.delete_cookie(masoon.cookie_name)


@app.get("/me")
async def me(identity: Annotated[Identity, Depends(masoon.current_identity)]) -> dict[str, str]:
    return {"id": identity.id, "username": identity.username}


@app.put("/posts/{post_id}")
async def edit_post(
    post_id: int,
    identity: Annotated[Identity, Depends(masoon.require_permission("posts:edit"))],
) -> dict[str, int | str]:
    return {"post_id": post_id, "edited_by": identity.id}
```

With async session managers and authorizers, the dependencies are `async` functions and
run on the event loop. With synchronous ones, FastAPI runs them in a worker thread. The
responses are identical in both cases: the same 401 and 403 bodies and headers, and the
token is still validated only once per request. You can also combine them, for example
an `AsyncSessionManager` with a synchronous `Authorizer`.

`add_exception_handlers` works the same way in async routes: an `InvalidSessionError` from
`await sessions.validate(...)` returns 401, and a `PermissionDeniedError` from
`await authorizer.require(...)` returns 403.

## Flask

The `flask` extra adds `MasoonFlask`, which protects Flask views with decorators. Create it
once with your `SessionManager` and, if your views check permissions, your `Authorizer`,
then register it with your application.

```python
from datetime import timedelta

from flask import Flask, Response, request

from masoon import (
    Authenticator,
    Authorizer,
    InMemoryRoleAssignmentStore,
    InMemorySessionStore,
    InMemoryUserStore,
    InvalidCredentialsError,
    Role,
    ScryptPasswordHasher,
    SessionManager,
    StoredUser,
)
from masoon.contrib.flask import MasoonFlask

hasher = ScryptPasswordHasher()
users = InMemoryUserStore()
users.add(
    StoredUser(
        id="1",
        username="alice",
        hashed_password=hasher.hash_password(password="correct horse battery staple"),
    ),
)

assignments = InMemoryRoleAssignmentStore()
assignments.assign(user_id="1", role_name="editor")

authenticator = Authenticator(store=users, hasher=hasher)
sessions = SessionManager(store=InMemorySessionStore(), validity=timedelta(days=1))
authorizer = Authorizer(
    roles=[Role(name="editor", permissions=frozenset({"posts:read", "posts:edit"}))],
    assignments=assignments,
)

app = Flask(__name__)
masoon = MasoonFlask(sessions, authorizer, app=app)


@app.post("/login")
def login() -> tuple[dict[str, str], int]:
    data = request.get_json(silent=True) or {}
    try:
        identity = authenticator.authenticate(
            username=str(data.get("username", "")),
            password=str(data.get("password", "")),
        )
    except InvalidCredentialsError:
        return {"detail": "Invalid username or password"}, 401
    return {"access_token": sessions.create(identity), "token_type": "bearer"}, 200


# Revoke the session. Clearing the cookie matters only if you use use_cookie=True.
@app.post("/logout")
@masoon.login_required
def logout() -> Response:
    sessions.revoke(masoon.current_token)
    response = Response(status=204)
    response.delete_cookie(masoon.cookie_name)
    return response


# Any logged-in user.
@app.get("/me")
@masoon.login_required
def me() -> dict[str, str]:
    identity = masoon.current_identity
    return {"id": identity.id, "username": identity.username}


# Only users with the posts:edit permission.
@app.put("/posts/<int:post_id>")
@masoon.require_permission("posts:edit")
def edit_post(post_id: int) -> dict[str, str]:
    return {"edited": str(post_id), "by": masoon.current_identity.username}
```

Put the route decorator, such as `@app.get`, above the Masoon decorator.

How the integration works:

- **Same behavior as the FastAPI integration.** By default, the token is read only from
  the `Authorization: Bearer` header. Pass `use_cookie=True` to also accept it from a
  cookie named `masoon_session` when there is no bearer header, and change the name with
  `cookie_name="..."`. Flask has no CSRF protection of its own, so follow the cookie
  advice in the FastAPI section if you turn cookies on.
  Responses are identical: 401 with `{"detail": "Not authenticated"}` and a
  `WWW-Authenticate: Bearer` header for every authentication failure, and 403 with
  `{"detail": "Forbidden"}` for every permission failure.
- **Inside a protected view**, `masoon.current_identity` and `masoon.current_token` give the
  identity and the session token of the request. Using them in a view without
  `login_required` or `require_permission` raises `RuntimeError`.
- **One check per request.** The token is validated only once, even if a view uses both
  decorators.
- **Errors raised inside views.** After registration, a `PermissionDeniedError` raised in a
  view, for example by `enforce`, returns the 403 response, and an `InvalidSessionError`,
  for example from calling `sessions.validate` yourself, returns the 401 response. Without
  registration, the decorators still work, but these errors return 500.
- **Application factories.** Leave out `app=` and call `masoon.init_app(app)` inside your
  factory instead.
- **Sync only.** `MasoonFlask` accepts `SessionManager` and `Authorizer`, and raises
  `TypeError` for their async versions: Flask runs each `async` view in its own event loop,
  which does not work with async database connections. You can still protect `async def`
  views, which needs Flask's async extra: `pip install 'flask[async]'`.

As with FastAPI, if you store the token in a cookie, create `MasoonFlask` with
`use_cookie=True`, and set the cookie with `httponly=True`, `secure=True`, and
`samesite="Lax"`.

`MasoonFlask` is imported from `masoon.contrib.flask`, not from `masoon`, so that
`import masoon` keeps working without Flask installed.

## Django

The `django` extra adds `MasoonDjango`, which protects Django views with decorators, and
`MasoonMiddleware`, which turns Masoon errors raised inside views into responses. It needs
Django 5.2 or newer.

Add the middleware to your settings:

```python
MIDDLEWARE = [
    # ... Django's own middleware, including CsrfViewMiddleware ...
    "masoon.contrib.django.MasoonMiddleware",
]
```

Create one `MasoonDjango` for your project and decorate your views:

```python
import json
from datetime import timedelta

from django.http import HttpRequest, HttpResponse, JsonResponse
from django.urls import path
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_GET, require_POST

from masoon import (
    Authenticator,
    Authorizer,
    InMemoryRoleAssignmentStore,
    InMemorySessionStore,
    InMemoryUserStore,
    InvalidCredentialsError,
    Role,
    ScryptPasswordHasher,
    SessionManager,
    StoredUser,
)
from masoon.contrib.django import MasoonDjango

hasher = ScryptPasswordHasher()
users = InMemoryUserStore()
users.add(
    StoredUser(
        id="1",
        username="alice",
        hashed_password=hasher.hash_password(password="correct horse battery staple"),
    ),
)

assignments = InMemoryRoleAssignmentStore()
assignments.assign(user_id="1", role_name="editor")

authenticator = Authenticator(store=users, hasher=hasher)
sessions = SessionManager(store=InMemorySessionStore(), validity=timedelta(days=1))
authorizer = Authorizer(
    roles=[Role(name="editor", permissions=frozenset({"posts:read", "posts:edit"}))],
    assignments=assignments,
)

# This API only accepts bearer tokens. Masoon ignores cookies by default, so the views
# below can safely be exempt from CSRF protection. See "CSRF" below.
masoon = MasoonDjango(sessions, authorizer)


@csrf_exempt
@require_POST
def login(request: HttpRequest) -> HttpResponse:
    data = json.loads(request.body or b"{}")
    try:
        identity = authenticator.authenticate(
            username=str(data.get("username", "")),
            password=str(data.get("password", "")),
        )
    except InvalidCredentialsError:
        return JsonResponse({"detail": "Invalid username or password"}, status=401)
    return JsonResponse({"access_token": sessions.create(identity), "token_type": "bearer"})


@csrf_exempt
@require_POST
@masoon.login_required
def logout(request: HttpRequest) -> HttpResponse:
    sessions.revoke(masoon.current_token(request))
    return HttpResponse(status=204)


# Any logged-in user.
@require_GET
@masoon.login_required
def me(request: HttpRequest) -> HttpResponse:
    identity = masoon.current_identity(request)
    return JsonResponse({"id": identity.id, "username": identity.username})


# Only users with the posts:edit permission.
@csrf_exempt
@masoon.require_permission("posts:edit")
def edit_post(request: HttpRequest, post_id: int) -> HttpResponse:
    return JsonResponse({"edited": post_id, "by": masoon.current_identity(request).username})


urlpatterns = [
    path("login", login),
    path("logout", logout),
    path("me", me),
    path("posts/<int:post_id>", edit_post),
]
```

How the integration works:

- **Same behavior as the FastAPI and Flask integrations.** By default, the token is read
  only from the `Authorization: Bearer` header. Pass `use_cookie=True` to also accept it
  from a cookie named `masoon_session` when there is no bearer header, and change the name
  with `cookie_name="..."`.
  Responses are identical: 401 with `{"detail": "Not authenticated"}` and a
  `WWW-Authenticate: Bearer` header for every authentication failure, and 403 with
  `{"detail": "Forbidden"}` for every permission failure.
- **Inside a protected view**, `masoon.current_identity(request)` and
  `masoon.current_token(request)` give the identity and the session token of the request.
  Using them in a view without `login_required` or `require_permission` raises
  `RuntimeError`.
- **One check per request.** The token is validated only once, even if a view uses both
  decorators.
- **Errors raised inside views.** With `MasoonMiddleware`, a `PermissionDeniedError`
  raised in a view, for example by `enforce`, returns the 403 response, and an
  `InvalidSessionError`, for example from calling `sessions.validate` yourself, returns the
  401 response. Without the middleware, the decorators still work, but these errors return
  500.
- **Order of decorators.** Put Django's own decorators, such as `require_POST` or
  `csrf_exempt`, above the Masoon decorator.

### Class-based views

Masoon's decorators expect the request as the first argument, so wrap them with Django's
`method_decorator` to protect the methods of a class-based view. Continuing the example
above:

```python
from django.utils.decorators import method_decorator
from django.views import View


# The API only accepts bearer tokens, so the view is exempt from CSRF. See "CSRF" below.
@method_decorator(csrf_exempt, name="dispatch")
class PostView(View):
    @method_decorator(masoon.login_required)
    def get(self, request: HttpRequest, post_id: int) -> HttpResponse:
        return JsonResponse({"post": post_id, "reader": masoon.current_identity(request).username})

    @method_decorator(masoon.require_permission("posts:edit"))
    def put(self, request: HttpRequest, post_id: int) -> HttpResponse:
        return JsonResponse({"edited": post_id, "by": masoon.current_identity(request).username})


urlpatterns += [path("v2/posts/<int:post_id>", PostView.as_view())]
```

- **Every method at once.** `@method_decorator(masoon.login_required, name="dispatch")` on
  the class protects all of its methods. This only works for synchronous views: Django's
  `dispatch` is synchronous, so decorate each method of an async view instead.
- **Without `method_decorator`**, the decorator would get the view instance instead of the
  request, so the first request to the view raises a `TypeError` that says to use
  `method_decorator`.

### Async views

Django runs `async def` views natively, so `MasoonDjango` accepts the async classes too:

| View | `SessionManager`, `Authorizer` | `AsyncSessionManager`, `AsyncAuthorizer` |
|---|---|---|
| `async def` | Called in a worker thread, so they do not block the event loop | Awaited |
| `def` | Called directly | `TypeError` when the view is decorated |

A synchronous view cannot await, so combining it with an async session manager or
authorizer fails when your code is loaded, not during a request.

```python
from datetime import timedelta

from django.http import HttpRequest, HttpResponse, JsonResponse

from masoon import (
    AsyncAuthorizer,
    AsyncInMemoryRoleAssignmentStore,
    AsyncInMemorySessionStore,
    AsyncSessionManager,
    Role,
)
from masoon.contrib.django import MasoonDjango

async_sessions = AsyncSessionManager(
    store=AsyncInMemorySessionStore(),
    validity=timedelta(days=1),
)
async_authorizer = AsyncAuthorizer(
    roles=[Role(name="editor", permissions=frozenset({"posts:edit"}))],
    assignments=AsyncInMemoryRoleAssignmentStore(),
)
masoon = MasoonDjango(async_sessions, async_authorizer)


@masoon.require_permission("posts:edit")
async def edit_post(request: HttpRequest, post_id: int) -> HttpResponse:
    return JsonResponse({"edited": post_id, "by": masoon.current_identity(request).username})
```

### CSRF

Masoon's decorators never turn off Django's CSRF protection, and you should keep it on for
any view that accepts the token from a cookie: browsers send cookies with every request,
including requests started by other websites, and CSRF protection is what stops those.

A token in the `Authorization` header cannot be sent by another website, so a view that
accepts only bearer tokens can be marked `@csrf_exempt`. That is safe with the default
`use_cookie=False`: Masoon then ignores cookies completely, so an exempt view can never be
authenticated by a cookie, even if your application sets one later. If you create
`MasoonDjango` with `use_cookie=True`, keep CSRF protection on.

`MasoonDjango` and `MasoonMiddleware` are imported from `masoon.contrib.django`, not from
`masoon`, so that `import masoon` keeps working without Django installed.

## Async

If your application uses an async database driver, such as asyncpg, aiosqlite, or
SQLAlchemy's async engine, use the async classes. They work exactly like the synchronous
ones, but their methods are `async` and they use async stores:

| Synchronous | Async |
|---|---|
| `Authenticator` | `AsyncAuthenticator` |
| `SessionManager` | `AsyncSessionManager` |
| `Authorizer` | `AsyncAuthorizer` |
| `UserStore`, `SessionStore`, `RoleAssignmentStore` | `AsyncUserStore`, `AsyncSessionStore`, `AsyncRoleAssignmentStore` |
| `InMemoryUserStore`, `InMemorySessionStore`, `InMemoryRoleAssignmentStore` | `AsyncInMemoryUserStore`, `AsyncInMemorySessionStore`, `AsyncInMemoryRoleAssignmentStore` |

```python
import asyncio
from datetime import timedelta

from masoon import (
    AsyncAuthenticator,
    AsyncAuthorizer,
    AsyncInMemoryRoleAssignmentStore,
    AsyncInMemorySessionStore,
    AsyncInMemoryUserStore,
    AsyncSessionManager,
    PermissionDeniedError,
    Role,
    ScryptPasswordHasher,
    StoredUser,
)


async def main() -> None:
    hasher = ScryptPasswordHasher()

    users = AsyncInMemoryUserStore()
    await users.add(
        StoredUser(
            id="1",
            username="alice",
            hashed_password=hasher.hash_password(password="correct horse battery staple"),
        ),
    )

    authenticator = AsyncAuthenticator(store=users, hasher=hasher)
    sessions = AsyncSessionManager(store=AsyncInMemorySessionStore(), validity=timedelta(days=1))

    assignments = AsyncInMemoryRoleAssignmentStore()
    await assignments.assign(user_id="1", role_name="editor")
    authorizer = AsyncAuthorizer(
        roles=[Role(name="editor", permissions=frozenset({"posts:edit"}))],
        assignments=assignments,
    )

    identity = await authenticator.authenticate(
        username="alice",
        password="correct horse battery staple",
    )
    token = await sessions.create(identity)
    print(await sessions.validate(token))  # Identity(id='1', username='alice')

    print(await authorizer.has_permission(identity, "posts:edit"))  # True
    try:
        await authorizer.require(identity, "posts:delete")
    except PermissionDeniedError as error:
        print(error)  # Permission denied: posts:delete

    await sessions.revoke(token)


asyncio.run(main())
```

How the async classes work:

- **The same rules apply.** Wrong passwords and unknown usernames raise the same error,
  only token hashes are stored, expired sessions are deleted, and access is denied by
  default. The sync and async classes share the same internal logic.
- **Password hashing does not block the event loop.** Password hashing is deliberately
  slow, so `AsyncAuthenticator` verifies passwords in a worker thread with
  `asyncio.to_thread`.
  Other requests keep running while a password is checked.
- **Constructors are not async.** Create the classes and stores normally, without
  `await`. Only their methods are async.
- **Do not mix sync and async.** The async classes need async stores, and the
  synchronous classes need synchronous stores. Type checkers report a mismatch.
- **Policies stay synchronous.** Policies are plain functions. To use permissions in a
  policy with `AsyncAuthorizer`, load them first and check them in the policy:

```python
from dataclasses import dataclass

from masoon import AsyncAuthorizer, Identity, Policy, any_of, enforce, is_owner


@dataclass(frozen=True)
class Post:
    id: int
    author_id: str


async def edit_post(authorizer: AsyncAuthorizer, identity: Identity, post: Post) -> None:
    permissions = await authorizer.permissions_for(identity)

    can_edit: Policy[Post] = any_of(
        lambda _identity, _post: "posts:edit" in permissions,
        is_owner(lambda post: post.author_id),
    )
    enforce(can_edit, identity, post)
```

### Async stores in your own database

An async store has the same methods as its synchronous protocol, defined with
`async def`. For example, an `AsyncUserStore` with
[aiosqlite](https://pypi.org/project/aiosqlite/):

```python
from dataclasses import dataclass

import aiosqlite


@dataclass(frozen=True)
class UserRow:
    id: str
    username: str
    hashed_password: str


class DatabaseAsyncUserStore:
    def __init__(self, connection: aiosqlite.Connection) -> None:
        self._connection = connection

    async def get_by_username(self, username: str) -> UserRow | None:
        async with self._connection.execute(
            "SELECT id, username, hashed_password FROM users WHERE username = ?",
            (username,),
        ) as cursor:
            row = await cursor.fetchone()
        if row is None:
            return None
        return UserRow(id=str(row[0]), username=row[1], hashed_password=row[2])
```

`AsyncSessionStore` needs `async def` versions of `add`, `get_by_token_hash`, `delete`,
`delete_for_user`, and `delete_expired`, and `AsyncRoleAssignmentStore` needs an
`async def get_roles`. The rules are the same as for the synchronous stores described
below.

## Using your own database

`Authenticator` accepts any object that matches the `UserStore` protocol. There is no
base class to inherit from: your store only needs a `get_by_username` method that returns
a user record, or `None` if the user does not exist.

A user record needs three readable attributes, all strings: `id`, `username`, and
`hashed_password`. If your database uses another type for IDs, such as integers, convert
them to strings in your store.

```python
from dataclasses import dataclass


@dataclass(frozen=True)
class UserRow:
    id: str
    username: str
    hashed_password: str


class DatabaseUserStore:
    def __init__(self, connection) -> None:
        self._connection = connection

    def get_by_username(self, username: str) -> UserRow | None:
        row = self._connection.execute(
            "SELECT id, username, hashed_password FROM users WHERE username = ?",
            (username,),
        ).fetchone()
        if row is None:
            return None
        return UserRow(id=str(row[0]), username=row[1], hashed_password=row[2])
```

Pass it to the authenticator like any other store:

```python
import sqlite3

from masoon import Authenticator, ScryptPasswordHasher

connection = sqlite3.connect("app.db")
authenticator = Authenticator(
    store=DatabaseUserStore(connection),
    hasher=ScryptPasswordHasher(),
)
```

### Sessions in your own database

`SessionManager` accepts any object that matches the `SessionStore` protocol. Your store
needs five methods. Masoon passes them token hashes, never tokens:

| Method | What it does |
|---|---|
| `add(session)` | Save a new session. |
| `get_by_token_hash(token_hash)` | Return the session, or `None` if it does not exist. |
| `delete(token_hash)` | Delete the session. Do nothing if it does not exist. |
| `delete_for_user(user_id)` | Delete every session of the user. Used by `revoke_all`. |
| `delete_expired(now)` | Delete sessions with `expires_at` at or before `now`, and return how many. Used by `purge_expired`. |

A session record has five readable attributes: `token_hash`, `user_id`, and `username`
are strings, and `created_at` and `expires_at` are timezone-aware `datetime` values.
Masoon passes a `StoredSession` to `add`, which you can store as it is.

Return `expires_at` with its timezone. Any timezone works, but many databases drop it
when they store a datetime, and Masoon raises `TypeError` for a datetime without one (a
naive datetime) instead of guessing which timezone it was in.

```python
from datetime import UTC, datetime

from masoon import SessionRecord, StoredSession


def to_text(moment: datetime) -> str:
    return moment.astimezone(UTC).isoformat(timespec="microseconds")


class DatabaseSessionStore:
    def __init__(self, connection) -> None:
        self._connection = connection

    def add(self, session: SessionRecord) -> None:
        self._connection.execute(
            "INSERT INTO sessions VALUES (?, ?, ?, ?, ?)",
            (
                session.token_hash,
                session.user_id,
                session.username,
                to_text(session.created_at),
                to_text(session.expires_at),
            ),
        )

    def get_by_token_hash(self, token_hash: str) -> SessionRecord | None:
        row = self._connection.execute(
            "SELECT token_hash, user_id, username, created_at, expires_at"
            " FROM sessions WHERE token_hash = ?",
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
        self._connection.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))

    def delete_for_user(self, user_id: str) -> None:
        self._connection.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))

    def delete_expired(self, now: datetime) -> int:
        cursor = self._connection.execute(
            "DELETE FROM sessions WHERE expires_at <= ?", (to_text(now),)
        )
        return cursor.rowcount
```

The store writes every date in the same format, UTC with microseconds, so that the
database can compare dates as text in `delete_expired`. If your database has a real
timestamp type, use it instead. Index the `user_id` and `expires_at` columns, so that
`delete_for_user` and `delete_expired` do not read the whole table.

### Role assignments in your own database

`Authorizer` accepts any object that matches the `RoleAssignmentStore` protocol. Your
store needs one method, `get_roles(user_id)`, which returns the names of the user's roles
as a collection of strings, such as a `frozenset`, or an empty collection if the user has
none. Roles themselves stay in your code; the database only records role names.

Return a collection even when the user has one role. A single string such as `"editor"`
raises `TypeError`, because it would otherwise be read one character at a time, as the
roles `e`, `d`, `i`, and so on.

```python
class DatabaseRoleAssignmentStore:
    def __init__(self, connection) -> None:
        self._connection = connection

    def get_roles(self, user_id: str) -> frozenset[str]:
        rows = self._connection.execute(
            "SELECT role_name FROM user_roles WHERE user_id = ?",
            (user_id,),
        ).fetchall()
        return frozenset(row[0] for row in rows)
```

## Errors

All exceptions raised by Masoon inherit from `MasoonError`.

| Exception | Raised when |
|---|---|
| `InvalidCredentialsError` | The username does not exist or the password is wrong. |
| `InvalidSessionError` | A session token is unknown, expired, or revoked. |
| `PermissionDeniedError` | An identity does not have a required permission, or a policy denies access. For permissions, the error names the permission. |
| `InvalidHashError` | A password hasher is given a stored hash that is malformed or uses parameters outside the allowed limits. It points to corrupted or tampered data, not to a wrong password. `Authenticator` and `AsyncAuthenticator` catch it and raise `InvalidCredentialsError` instead, as described in "Logging" below. |
| `UserAlreadyExistsError` | A user is added to `InMemoryUserStore` with a username that is already taken. |
| `AuthenticationError` | Base class for all authentication errors. |
| `AuthorizationError` | Base class for all authorization errors. |
| `MasoonError` | Base class for every Masoon error. |

Mistakes in your own code or stores raise Python's `TypeError` or `ValueError`, not a
`MasoonError`: for example a username that is not a string, a session validity that is
not a `timedelta`, a role store that returns a single string, or a naive `expires_at`.
They are bugs to fix, so they are kept apart from the errors you catch to reject a login
or a request.

## Logging

Masoon logs through Python's `logging` module. Every logger it uses is a child of the
`masoon` logger, such as `masoon.authn.authenticator`, so you can configure them all at
once. Masoon does not configure logging itself, so its messages go wherever your
application sends them.

It logs two warnings:

- **When a user's stored password hash is corrupted or cannot be used.** The login is
  rejected with `InvalidCredentialsError`, the same error and about the same delay as a
  wrong password, so an attacker cannot tell such accounts apart. The warning tells you
  which user to fix, for example by resetting their password.
- **When a new password hash could not be saved** by `on_rehash`, or could not be
  created. The login still succeeds and the old hash keeps working. The warning names
  the type of the error, such as `ConnectionError`, but not its message, because a
  database error can contain the values it tried to save.

Both name the user ID only, never the password, the username, or a hash.

To send Masoon's messages to their own handler, for example a file:

```python
import logging

masoon_logger = logging.getLogger("masoon")
masoon_logger.addHandler(logging.FileHandler("masoon.log"))
masoon_logger.setLevel(logging.WARNING)
```

## License

Licensed under the [Apache License 2.0](LICENSE).
