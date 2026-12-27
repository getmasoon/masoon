"""A complete Flask API protected by Masoon: login, logout, sessions, roles, and policies.

The API uses bearer tokens only (``use_cookie=False``, the default). Flask has no CSRF
protection of its own, so an API that does not read session cookies is the safe choice.

Run it from the root of the repository with:

    uv run flask --app examples.flask_app.app run

Demo users:

| Username | Password         | Roles  |
|----------|------------------|--------|
| alice    | alice_password   | none   |
| eve      | eve_password     | editor |
| bob      | bob_password     | none   |

Alice writes the posts, Eve is an editor, and Bob is a reader. Post 1 is published and
post 2 is a draft.

The routes and responses are the same as in ``examples/fastapi_app``. One difference:
FastAPI checks request bodies itself and answers a missing or wrongly typed field with
422. Flask does not check bodies, so this example answers them with 400.

Try it from the command line:

    curl -X POST http://127.0.0.1:5000/login \
        -H "Content-Type: application/json" \
        -d '{"username": "alice", "password": "alice_password"}'

    curl http://127.0.0.1:5000/me -H "Authorization: Bearer <access_token>"
"""

from dataclasses import asdict, dataclass, replace
from datetime import timedelta
from http import HTTPStatus

from flask import Flask, request

from masoon import (
    Authenticator,
    Authorizer,
    Identity,
    InMemoryRoleAssignmentStore,
    InMemorySessionStore,
    InMemoryUserStore,
    InvalidCredentialsError,
    Policy,
    Role,
    ScryptPasswordHasher,
    SessionManager,
    StoredUser,
    all_of,
    any_of,
    enforce,
    has_permission,
    is_owner,
    not_,
)
from masoon.contrib.flask import MasoonFlask

type JSONBody = dict[str, str | bool]
type Response = JSONBody | tuple[JSONBody | str, HTTPStatus]

editor = Role(name="editor", permissions=frozenset({"posts:edit", "posts:publish"}))


@dataclass(frozen=True, slots=True)
class Post:
    """A blog post. Posts are frozen, so a changed post replaces the old one."""

    id: str
    author_id: str
    title: str
    published: bool


# The demo posts, both written by Alice (user ID "1"). The keys are strings because
# post IDs arrive as strings in the URL.
POSTS: dict[str, Post] = {
    "1": Post(id="1", author_id="1", title="Hello, Masoon", published=True),
    "2": Post(id="2", author_id="1", title="Notes on policies", published=False),
}

# The demo users: (id, username, password). Only the password hashes are stored.
DEMO_USERS = (
    ("1", "alice", "alice_password"),
    ("2", "eve", "eve_password"),
    ("3", "bob", "bob_password"),
)

hasher = ScryptPasswordHasher()

user_store = InMemoryUserStore()
for user_id, username, password in DEMO_USERS:
    user_store.add(
        StoredUser(
            id=user_id,
            username=username,
            hashed_password=hasher.hash_password(password=password),
        ),
    )

session_store = InMemorySessionStore()
role_store = InMemoryRoleAssignmentStore()
role_store.assign(user_id="2", role_name="editor")

authenticator = Authenticator(store=user_store, hasher=hasher)
sessions = SessionManager(store=session_store, validity=timedelta(days=1))
authorizer = Authorizer(roles=[editor], assignments=role_store)

app = Flask(__name__)
# Passing the app registers Masoon's error handlers, so a PermissionDeniedError raised
# by enforce inside a view returns 403 {"detail": "Forbidden"} instead of a 500 error.
masoon = MasoonFlask(sessions=sessions, authorizer=authorizer, use_cookie=False, app=app)


# Policies decide what a user may do with a particular post.
def is_published(_identity: Identity, post: Post) -> bool:
    """Allow access to published posts."""
    return post.published


written_by_user: Policy[Post] = is_owner(lambda post: post.author_id)

# Anyone logged in can read published posts. Authors can also read their own drafts.
can_read: Policy[Post] = any_of(is_published, written_by_user)

# Editors can edit any post. Authors can edit their own posts.
can_edit: Policy[Post] = any_of(has_permission(authorizer, "posts:edit"), written_by_user)

# Authors can delete their own drafts, but not posts that are already published.
can_delete: Policy[Post] = all_of(written_by_user, not_(is_published))

POST_NOT_FOUND: Response = ({"detail": "Post not found"}, HTTPStatus.NOT_FOUND)
NO_CONTENT: Response = ("", HTTPStatus.NO_CONTENT)


def bad_request(detail: str) -> Response:
    """Return a 400 response for a request body that is missing a field or malformed."""
    return {"detail": detail}, HTTPStatus.BAD_REQUEST


def json_string(name: str) -> str | None:
    """Return a string field from the JSON body of the request, or None if it is missing.

    A body that is not JSON, or a field that is not a string, also returns None.
    """
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return None
    value = data.get(name)
    return value if isinstance(value, str) else None


def post_response(post: Post) -> JSONBody:
    """Return the JSON response for a post."""
    return asdict(post)


# Password hashing is slow on purpose. Flask runs each request in a worker thread, so a
# login does not block other requests. Masoon's decorators go below the route decorator:
# the other way round, Flask would register the unprotected view.
@app.post("/login")
def login() -> Response:
    """Log in with a username and password, and return a new session token.

    A wrong password and an unknown username return the same 401 response.
    """
    username = json_string("username")
    password = json_string("password")
    if username is None or password is None:
        return bad_request("username and password must be strings")

    try:
        identity = authenticator.authenticate(username=username, password=password)
    except InvalidCredentialsError:
        return {"detail": "Invalid username or password"}, HTTPStatus.UNAUTHORIZED
    return {"access_token": sessions.create(identity), "token_type": "bearer"}


@app.post("/logout")
@masoon.login_required
def logout() -> Response:
    """Log out by revoking the session token sent with the request."""
    sessions.revoke(masoon.current_token)
    return NO_CONTENT


@app.get("/me")
@masoon.login_required
def me() -> Response:
    """Return the ID and username of the logged-in user."""
    identity = masoon.current_identity
    return {"id": identity.id, "username": identity.username}


@app.get("/posts/<post_id>")
@masoon.login_required
def get_post(post_id: str) -> Response:
    """Return a post. Logged-in users can read published posts and their own drafts."""
    post = POSTS.get(post_id)
    if post is None:
        return POST_NOT_FOUND
    enforce(can_read, masoon.current_identity, post)
    return post_response(post)


@app.put("/posts/<post_id>")
@masoon.login_required
def put_post(post_id: str) -> Response:
    """Change a post's title. Editors can edit any post; authors can edit their own."""
    title = json_string("title")
    if title is None:
        return bad_request("title must be a string")

    post = POSTS.get(post_id)
    if post is None:
        return POST_NOT_FOUND
    enforce(can_edit, masoon.current_identity, post)
    POSTS[post_id] = changed = replace(post, title=title)
    return post_response(changed)


@app.delete("/posts/<post_id>")
@masoon.login_required
def delete_post(post_id: str) -> Response:
    """Delete a post. Authors can delete their own drafts, but not published posts."""
    post = POSTS.get(post_id)
    if post is None:
        return POST_NOT_FOUND
    enforce(can_delete, masoon.current_identity, post)
    del POSTS[post_id]
    return NO_CONTENT


@app.post("/posts/<post_id>/publish")
@masoon.require_permission("posts:publish")
def publish_post(post_id: str) -> Response:
    """Publish a post. Only users with the posts:publish permission can do this.

    Publishing a post that is already published returns it unchanged.
    """
    post = POSTS.get(post_id)
    if post is None:
        return POST_NOT_FOUND
    POSTS[post_id] = published = replace(post, published=True)
    return post_response(published)
