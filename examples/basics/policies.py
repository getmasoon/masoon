"""Make decisions that depend on the resource, such as "authors can edit their own posts".

Roles answer "can editors edit posts?". Policies answer "can this user edit this post?".

Run it with:

    uv run python examples/basics/policies.py
"""

from dataclasses import dataclass

from masoon import (
    Authorizer,
    Identity,
    InMemoryRoleAssignmentStore,
    PermissionDeniedError,
    Policy,
    Role,
    all_of,
    any_of,
    enforce,
    has_permission,
    is_owner,
    not_,
)


@dataclass(frozen=True)
class Post:
    """A blog post. Any type works as a resource: a dataclass, an ORM model, a dict."""

    id: str
    author_id: str
    published: bool


# Roles still work inside policies. Here, Eve is an editor.
editor = Role(name="editor", permissions=frozenset({"posts:edit"}))
assignments = InMemoryRoleAssignmentStore()
assignments.assign(user_id="3", role_name="editor")
authorizer = Authorizer(roles=[editor], assignments=assignments)

alice = Identity(id="1", username="alice")  # writes the posts below
bob = Identity(id="2", username="bob")  # no roles, writes nothing
eve = Identity(id="3", username="eve")  # an editor

published_post = Post(id="1", author_id="1", published=True)
draft = Post(id="2", author_id="1", published=False)


# A policy is any function that takes an identity and a resource and returns a bool.
def is_published(_identity: Identity, post: Post) -> bool:
    """Allow access to published posts."""
    return post.published


written_by_user = is_owner(lambda post: post.author_id)

# Editors can edit any post. Authors can edit their own posts.
can_edit: Policy[Post] = any_of(has_permission(authorizer, "posts:edit"), written_by_user)

# Anyone can read published posts. Authors can also read their own drafts.
can_read: Policy[Post] = any_of(is_published, written_by_user)

# Authors can delete their own drafts, but not posts that are already published.
can_delete: Policy[Post] = all_of(written_by_user, not_(is_published))

# enforce returns nothing when access is allowed...
enforce(can_edit, alice, published_post)  # Alice wrote the post.
enforce(can_edit, eve, published_post)  # Eve is an editor.
print("Alice and Eve can edit the post.")  # Alice and Eve can edit the post.

# ...and raises PermissionDeniedError when it is denied. The message does not say which
# part of the policy failed.
try:
    enforce(can_edit, bob, published_post)
except PermissionDeniedError as error:
    print(error)  # Permission denied.

# Policies can also be called directly to get True or False.
print(can_read(bob, published_post))  # True
print(can_read(bob, draft))  # False
print(can_read(alice, draft))  # True

print(can_delete(alice, draft))  # True
print(can_delete(alice, published_post))  # False
print(can_delete(bob, draft))  # False
