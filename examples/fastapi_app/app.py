"""A complete FastAPI API protected by Masoon: login, logout, sessions, roles, and policies.

The API uses bearer tokens only (``use_cookie=False``, the default). FastAPI has no CSRF
protection of its own, so an API that does not read session cookies is the safe choice.

Run it with:

    uv run --with uvicorn uvicorn examples.fastapi_app.app:app --reload

Then open http://127.0.0.1:8000/docs to try every route. Log in with ``POST /login``,
copy the ``access_token``, and paste it into the **Authorize** button.

Demo users:

| Username | Password         | Roles  |
|----------|------------------|--------|
| alice    | alice_password   | none   |
| eve      | eve_password     | editor |
| bob      | bob_password     | none   |

Alice writes the posts, Eve is an editor, and Bob is a reader. Post 1 is published and
post 2 is a draft.

Try it from the command line:

    curl -X POST http://127.0.0.1:8000/login \
        -H "Content-Type: application/json" \
        -d '{"username": "alice", "password": "alice_password"}'

    curl http://127.0.0.1:8000/me -H "Authorization: Bearer <access_token>"
"""

from dataclasses import asdict, dataclass, replace
from datetime import timedelta
from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException, status
from pydantic import BaseModel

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
from masoon.contrib.fastapi import MasoonFastAPI, add_exception_handlers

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

masoon = MasoonFastAPI(sessions=sessions, authorizer=authorizer, use_cookie=False)

app = FastAPI()
# Turns PermissionDeniedError raised by enforce into 403 {"detail": "Forbidden"}.
add_exception_handlers(app)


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


class UserLogin(BaseModel):
    """The body of a login request."""

    username: str
    password: str


class PostUpdate(BaseModel):
    """The body of a request that changes a post."""

    title: str


def find_post(post_id: str) -> Post:
    """Return the post with the given ID, or respond with 404 if there is none."""
    post = POSTS.get(post_id)
    if post is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Post not found")
    return post


def post_response(post: Post) -> dict[str, str | bool]:
    """Return the JSON response for a post."""
    return asdict(post)


# Password hashing is slow on purpose. FastAPI runs ``def`` routes in a worker thread,
# so a login does not block other requests.
@app.post("/login")
def login(user: UserLogin) -> dict[str, str]:
    """Log in with a username and password, and return a new session token.

    A wrong password and an unknown username return the same 401 response.
    """
    try:
        identity = authenticator.authenticate(username=user.username, password=user.password)
    except InvalidCredentialsError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
        ) from None
    return {"access_token": sessions.create(identity), "token_type": "bearer"}


@app.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(token: Annotated[str, Depends(masoon.current_token)]) -> None:
    """Log out by revoking the session token sent with the request."""
    sessions.revoke(token)


@app.get("/me")
def me(identity: Annotated[Identity, Depends(masoon.current_identity)]) -> dict[str, str]:
    """Return the ID and username of the logged-in user."""
    return {"id": identity.id, "username": identity.username}


@app.get("/posts/{post_id}")
def get_post(
    post_id: str,
    identity: Annotated[Identity, Depends(masoon.current_identity)],
) -> dict[str, str | bool]:
    """Return a post. Logged-in users can read published posts and their own drafts."""
    post = find_post(post_id)
    enforce(can_read, identity, post)
    return post_response(post)


@app.put("/posts/{post_id}")
def put_post(
    post_id: str,
    update: PostUpdate,
    identity: Annotated[Identity, Depends(masoon.current_identity)],
) -> dict[str, str | bool]:
    """Change a post's title. Editors can edit any post; authors can edit their own."""
    post = find_post(post_id)
    enforce(can_edit, identity, post)
    POSTS[post_id] = changed = replace(post, title=update.title)
    return post_response(changed)


@app.delete("/posts/{post_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_post(
    post_id: str,
    identity: Annotated[Identity, Depends(masoon.current_identity)],
) -> None:
    """Delete a post. Authors can delete their own drafts, but not published posts."""
    post = find_post(post_id)
    enforce(can_delete, identity, post)
    del POSTS[post_id]


@app.post("/posts/{post_id}/publish")
def publish_post(
    post_id: str,
    _identity: Annotated[Identity, Depends(masoon.require_permission("posts:publish"))],
) -> dict[str, str | bool]:
    """Publish a post. Only users with the posts:publish permission can do this.

    Publishing a post that is already published returns it unchanged.
    """
    post = find_post(post_id)
    POSTS[post_id] = published = replace(post, published=True)
    return post_response(published)
