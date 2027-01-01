from dataclasses import FrozenInstanceError

import pytest

from masoon.authz.rbac import Authorizer
from masoon.storage.memory import InMemoryRoleAssignmentStore
from masoon.types import Role


def test_role_fields() -> None:
    role = Role(name="editor", permissions=frozenset({"posts:read", "posts:edit"}))

    assert role.name == "editor"
    assert role.permissions == frozenset({"posts:read", "posts:edit"})


def test_role_is_frozen() -> None:
    role = Role(name="editor", permissions=frozenset({"posts:read"}))

    with pytest.raises(FrozenInstanceError):
        role.name = "admin"  # ty: ignore[invalid-assignment]


def test_role_copies_mutable_permissions() -> None:
    permissions = {"posts:read"}
    role = Role(name="editor", permissions=permissions)  # ty: ignore[invalid-argument-type]

    permissions.add("posts:delete")

    assert role.permissions == frozenset({"posts:read"})
    assert isinstance(role.permissions, frozenset)


def test_role_rejects_single_string() -> None:
    with pytest.raises(TypeError, match="not a single string"):
        Role(name="editor", permissions="posts:edit")  # ty: ignore[invalid-argument-type]


def test_role_rejects_non_string_permissions() -> None:
    with pytest.raises(TypeError, match="must be a string"):
        Role(name="editor", permissions=frozenset({"posts:read", 1}))  # ty: ignore[invalid-argument-type]


# The role name


@pytest.mark.parametrize(
    ("name", "type_name"),
    [
        pytest.param(None, "NoneType", id="None"),
        pytest.param(1, "int", id="int"),
        pytest.param(b"admin", "bytes", id="bytes"),
    ],
)
def test_role_rejects_non_string_name(name: object, type_name: str) -> None:
    with pytest.raises(TypeError, match=f"^Role name must be a string, not {type_name}\\.$"):
        Role(name=name, permissions=frozenset({"posts:read"}))  # ty: ignore[invalid-argument-type]


@pytest.mark.parametrize("name", ["", " ", "\t\n"], ids=["empty", "space", "whitespace"])
def test_role_rejects_empty_name(name: str) -> None:
    with pytest.raises(ValueError, match=r"^Role name must not be empty or only whitespace\.$"):
        Role(name=name, permissions=frozenset({"posts:read"}))


@pytest.mark.parametrize("name", ["admin", "редактор", "Admin", " admin "])
def test_role_keeps_the_name_unchanged(name: str) -> None:
    assert Role(name=name, permissions=frozenset()).name == name


def test_role_checks_the_name_before_the_permissions() -> None:
    with pytest.raises(ValueError, match=r"^Role name"):
        Role(name="", permissions="posts:edit")  # ty: ignore[invalid-argument-type]


def test_duplicate_role_names_are_still_rejected() -> None:
    roles = [Role("editor", frozenset({"posts:edit"})), Role("editor", frozenset())]

    with pytest.raises(ValueError, match="Duplicate role name: editor"):
        Authorizer(roles, InMemoryRoleAssignmentStore())
