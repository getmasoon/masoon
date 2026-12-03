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


def _collect_permissions(roles: Mapping[str, Role], role_names: Iterable[str]) -> frozenset[str]:
    """Return the combined permissions of the named roles, ignoring undefined role names."""
    permissions: set[str] = set()
    for role_name in role_names:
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
        """
        return _collect_permissions(self._roles, self._assignments.get_roles(identity.id))

    def has_permission(self, identity: Identity, permission: str) -> bool:
        """Return whether the identity has the permission."""
        return permission in self.permissions_for(identity)

    def require(self, identity: Identity, permission: str) -> None:
        """Raise an error unless the identity has the permission.

        Raises:
            PermissionDeniedError: If the identity does not have the permission.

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
        """
        role_names = await self._assignments.get_roles(identity.id)
        return _collect_permissions(self._roles, role_names)

    async def has_permission(self, identity: Identity, permission: str) -> bool:
        """Return whether the identity has the permission."""
        return permission in await self.permissions_for(identity)

    async def require(self, identity: Identity, permission: str) -> None:
        """Raise an error unless the identity has the permission.

        Raises:
            PermissionDeniedError: If the identity does not have the permission.

        """
        if not await self.has_permission(identity, permission):
            raise PermissionDeniedError(permission)
