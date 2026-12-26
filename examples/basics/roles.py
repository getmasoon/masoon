"""Check permissions with roles: define roles in code, then assign them to users.

Run it with:

    uv run python examples/basics/roles.py
"""

from masoon import Authorizer, Identity, InMemoryRoleAssignmentStore, PermissionDeniedError, Role

# Define roles in code. Each role grants a set of permissions, which are plain strings.
viewer = Role(name="viewer", permissions=frozenset({"posts:read"}))
editor = Role(name="editor", permissions=frozenset({"posts:read", "posts:edit"}))

# Record which roles each user has. In a real application, this is your database.
assignments = InMemoryRoleAssignmentStore()
assignments.assign(user_id="1", role_name="editor")
assignments.assign(user_id="2", role_name="viewer")

authorizer = Authorizer(roles=[viewer, editor], assignments=assignments)

alice = Identity(id="1", username="alice")  # an editor
bob = Identity(id="2", username="bob")  # a viewer
carol = Identity(id="3", username="carol")  # no roles

# has_permission returns True or False.
print(authorizer.has_permission(alice, "posts:edit"))  # True
print(authorizer.has_permission(bob, "posts:edit"))  # False

# require raises PermissionDeniedError instead. Use it in request handlers.
try:
    authorizer.require(bob, "posts:edit")
except PermissionDeniedError as error:
    print(error)  # Permission denied: posts:edit

# Access is denied by default: a user without roles has no permissions at all.
print(authorizer.has_permission(carol, "posts:read"))  # False

# A role name that is not defined in code grants nothing, for example a role you removed
# from your code that is still assigned in the database.
assignments.assign(user_id="3", role_name="admin")
print(authorizer.has_permission(carol, "posts:read"))  # False

# Permissions from several roles combine, and removing a role removes its permissions.
assignments.assign(user_id="2", role_name="editor")
print(authorizer.has_permission(bob, "posts:edit"))  # True
assignments.unassign(user_id="2", role_name="editor")
print(authorizer.has_permission(bob, "posts:edit"))  # False
