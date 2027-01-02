import pytest

from masoon.authz.rbac import AsyncAuthorizer
from masoon.errors import PermissionDeniedError
from masoon.storage.memory import AsyncInMemoryRoleAssignmentStore
from masoon.types import Identity, Role

VIEWER = Role(name="viewer", permissions=frozenset({"posts:read"}))
EDITOR = Role(name="editor", permissions=frozenset({"posts:read", "posts:edit"}))
MODERATOR = Role(name="moderator", permissions=frozenset({"posts:delete"}))

ALICE = Identity(id="1", username="alice")
BOB = Identity(id="2", username="bob")


@pytest.fixture
def assignments() -> AsyncInMemoryRoleAssignmentStore:
    return AsyncInMemoryRoleAssignmentStore()


@pytest.fixture
def authorizer(assignments: AsyncInMemoryRoleAssignmentStore) -> AsyncAuthorizer:
    return AsyncAuthorizer(roles=[VIEWER, EDITOR, MODERATOR], assignments=assignments)


async def test_role_grants_permission(
    authorizer: AsyncAuthorizer,
    assignments: AsyncInMemoryRoleAssignmentStore,
) -> None:
    await assignments.assign(user_id="1", role_name="editor")

    assert await authorizer.has_permission(ALICE, "posts:edit") is True


async def test_role_without_permission_is_denied(
    authorizer: AsyncAuthorizer,
    assignments: AsyncInMemoryRoleAssignmentStore,
) -> None:
    await assignments.assign(user_id="1", role_name="viewer")

    assert await authorizer.has_permission(ALICE, "posts:edit") is False


async def test_require_raises_when_denied(
    authorizer: AsyncAuthorizer,
    assignments: AsyncInMemoryRoleAssignmentStore,
) -> None:
    await assignments.assign(user_id="1", role_name="viewer")

    with pytest.raises(PermissionDeniedError) as error:
        await authorizer.require(ALICE, "posts:edit")

    assert error.value.permission_name == "posts:edit"


async def test_require_raises_for_user_without_roles(authorizer: AsyncAuthorizer) -> None:
    with pytest.raises(PermissionDeniedError):
        await authorizer.require(ALICE, "posts:delete")


async def test_require_passes_when_allowed(
    authorizer: AsyncAuthorizer,
    assignments: AsyncInMemoryRoleAssignmentStore,
) -> None:
    await assignments.assign(user_id="1", role_name="editor")

    await authorizer.require(ALICE, "posts:edit")


async def test_user_without_roles_is_denied(authorizer: AsyncAuthorizer) -> None:
    assert await authorizer.has_permission(ALICE, "posts:read") is False
    assert await authorizer.permissions_for(ALICE) == frozenset()


async def test_undefined_role_grants_nothing(
    authorizer: AsyncAuthorizer,
    assignments: AsyncInMemoryRoleAssignmentStore,
) -> None:
    await assignments.assign(user_id="1", role_name="deleted-role")

    assert await authorizer.permissions_for(ALICE) == frozenset()


async def test_permissions_from_several_roles_combine(
    authorizer: AsyncAuthorizer,
    assignments: AsyncInMemoryRoleAssignmentStore,
) -> None:
    await assignments.assign(user_id="1", role_name="editor")
    await assignments.assign(user_id="1", role_name="moderator")

    assert await authorizer.permissions_for(ALICE) == frozenset(
        {"posts:read", "posts:edit", "posts:delete"},
    )


@pytest.mark.parametrize("permission", ["Posts:Edit", "posts:*", "posts", "posts:edit "])
async def test_permissions_match_exactly(
    authorizer: AsyncAuthorizer,
    assignments: AsyncInMemoryRoleAssignmentStore,
    permission: str,
) -> None:
    await assignments.assign(user_id="1", role_name="editor")

    assert await authorizer.has_permission(ALICE, permission) is False


async def test_unassigning_role_removes_permissions(
    authorizer: AsyncAuthorizer,
    assignments: AsyncInMemoryRoleAssignmentStore,
) -> None:
    await assignments.assign(user_id="1", role_name="editor")
    await assignments.unassign(user_id="1", role_name="editor")

    assert await authorizer.has_permission(ALICE, "posts:edit") is False


async def test_permissions_are_per_user(
    authorizer: AsyncAuthorizer,
    assignments: AsyncInMemoryRoleAssignmentStore,
) -> None:
    await assignments.assign(user_id="1", role_name="editor")

    assert await authorizer.has_permission(BOB, "posts:edit") is False


def test_duplicate_role_names_raise(assignments: AsyncInMemoryRoleAssignmentStore) -> None:
    with pytest.raises(ValueError, match="Duplicate role name: viewer"):
        AsyncAuthorizer(roles=[VIEWER, VIEWER], assignments=assignments)


async def test_roles_can_be_any_iterable(assignments: AsyncInMemoryRoleAssignmentStore) -> None:
    authorizer = AsyncAuthorizer(roles=(role for role in [VIEWER]), assignments=assignments)
    await assignments.assign(user_id="1", role_name="viewer")

    assert await authorizer.has_permission(ALICE, "posts:read") is True
