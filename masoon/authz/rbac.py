"""Check permissions with role-based access control."""

from collections.abc import Iterable, Mapping

from masoon.errors import PermissionDeniedError
from masoon.storage.protocols import AsyncRoleAssignmentStore, RoleAssignmentStore
from masoon.types import Identity, Role


def _index_roles(roles: Iterable[Role]) -> dict[str, Role]:
    """Return the roles indexed by name.

    Raises:
        ValueError: If two roles have the same name.

    """
    roles_by_name: dict[str, Role] = {}
    for role in roles:
        if role.name in roles_by_name:
            msg = f"Duplicate role name: {role.name}"
            raise ValueError(msg)
        roles_by_name[role.name] = role
    return roles_by_name


def _collect_permissions(
    roles: Mapping[str, Role], role_names: object, user_id: str
) -> frozenset[str]:
    """Return the combined permissions of the named roles, ignoring undefined role names.

    Args:
        roles: The defined roles, indexed by name.
        role_names: What the role assignment store returned for the user. It is
            checked here, because a store can return anything at runtime.
        user_id: The ID of the user, named in error messages.

    Raises:
        TypeError: If ``role_names`` is a single string or bytes, is not a collection,
            or contains a role name that is not a string. A single string would
            otherwise be read one character at a time, so ``"editor"`` would be
            checked as the roles ``e``, ``d``, ``i``, ``t``, ``o``, and ``r``.

    """
    if isinstance(role_names, (str, bytes)):
        msg = (
            f"get_roles returned {type(role_names).__name__} for user '{user_id}'; "
            "return a collection of role names, such as a set, not a single string."
        )
        raise TypeError(msg)

    if not isinstance(role_names, Iterable):
        msg = (
            f"get_roles returned {type(role_names).__name__} for user '{user_id}'; "
            "return a collection of role names, such as a set."
        )
        raise TypeError(msg)

    # Read the names once, so a generator is not used up by the checks.
    names: list[str] = []
    for name in role_names:
        if not isinstance(name, str):
            msg = (
                f"get_roles returned a role name of type {type(name).__name__} for user "
                f"'{user_id}'; role names must be strings."
            )
            raise TypeError(msg)
        names.append(name)

    permissions: set[str] = set()
    for role_name in names:
        role = roles.get(role_name)
        if role is not None:
            permissions |= role.permissions
    return frozenset(permissions)


class Authorizer:
    """Decide whether an identity is allowed to perform an action.

    Roles are defined in code and passed in when the authorizer is created.
    The role assignment store only records which role names each user has.

    Access is denied by default: a user with no roles, or with role names
    that are not defined, has no permissions.
    """

    def __init__(self, roles: Iterable[Role], assignments: RoleAssignmentStore) -> None:
        """Initialize the authorizer with the defined roles and an assignment store.

        Raises:
            ValueError: If two roles have the same name.

        """
        self._roles = _index_roles(roles)
        self._assignments = assignments

    def permissions_for(self, identity: Identity) -> frozenset[str]:
        """Return every permission granted to the identity through its roles.

        Role names that are not defined are ignored.

        Raises:
            TypeError: If the role assignment store does not return a collection of
                role names, for example a single role name as a string.

        """
        role_names = self._assignments.get_roles(identity.id)
        return _collect_permissions(self._roles, role_names, identity.id)

    def has_permission(self, identity: Identity, permission: str) -> bool:
        """Return whether the identity has the permission.

        Raises:
            TypeError: See ``permissions_for``.

        """
        return permission in self.permissions_for(identity)

    def require(self, identity: Identity, permission: str) -> None:
        """Raise an error unless the identity has the permission.

        Raises:
            PermissionDeniedError: If the identity does not have the permission.
            TypeError: See ``permissions_for``.

        """
        if not self.has_permission(identity, permission):
            raise PermissionDeniedError(permission)


class AsyncAuthorizer:
    """Decide whether an identity is allowed to perform an action, using an async store.

    Roles are defined in code and passed in when the authorizer is created.
    The role assignment store only records which role names each user has.

    Access is denied by default: a user with no roles, or with role names
    that are not defined, has no permissions.
    """

    def __init__(self, roles: Iterable[Role], assignments: AsyncRoleAssignmentStore) -> None:
        """Initialize the authorizer with the defined roles and an async assignment store.

        Raises:
            ValueError: If two roles have the same name.

        """
        self._roles = _index_roles(roles)
        self._assignments = assignments

    async def permissions_for(self, identity: Identity) -> frozenset[str]:
        """Return every permission granted to the identity through its roles.

        Role names that are not defined are ignored.

        Raises:
            TypeError: If the role assignment store does not return a collection of
                role names, for example a single role name as a string.

        """
        role_names = await self._assignments.get_roles(identity.id)
        return _collect_permissions(self._roles, role_names, identity.id)

    async def has_permission(self, identity: Identity, permission: str) -> bool:
        """Return whether the identity has the permission.

        Raises:
            TypeError: See ``permissions_for``.

        """
        return permission in await self.permissions_for(identity)

    async def require(self, identity: Identity, permission: str) -> None:
        """Raise an error unless the identity has the permission.

        Raises:
            PermissionDeniedError: If the identity does not have the permission.
            TypeError: See ``permissions_for``.

        """
        if not await self.has_permission(identity, permission):
            raise PermissionDeniedError(permission)
