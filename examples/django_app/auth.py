"""Set up Masoon and the demo data shared by the views.

The demo users, posts, roles, and policies are the same as in the FastAPI and Flask
examples, so the three can be compared side by side.
"""

from dataclasses import dataclass
from datetime import timedelta

from masoon import (
    Authenticator,
    Authorizer,
    Identity,
    InMemoryRoleAssignmentStore,
    InMemorySessionStore,
    InMemoryUserStore,
    Policy,
    Role,
    ScryptPasswordHasher,
    SessionManager,
    StoredUser,
    all_of,
    any_of,
    has_permission,
    is_owner,
    not_,
)
from masoon.contrib.django import MasoonDjango

# Editors can edit and publish any post.
editor = Role(name="editor", permissions=frozenset({"posts:edit", "posts:publish"}))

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

# The API accepts bearer tokens only and never reads cookies. A bearer header cannot be
# sent by another website, which is what makes it safe to exempt the views from CSRF.
masoon = MasoonDjango(sessions=sessions, authorizer=authorizer, use_cookie=False)


@dataclass(frozen=True, slots=True)
class Post:
    """A blog post written by one of the demo users."""

    id: str
    author_id: str
    title: str
    published: bool


# Alice wrote both posts. Post 1 is published and post 2 is a draft.
POSTS: dict[str, Post] = {
    "1": Post(id="1", author_id="1", title="Hello, Masoon", published=True),
    "2": Post(id="2", author_id="1", title="Notes on policies", published=False),
}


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
