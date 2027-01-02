"""Tests for what the authorizers do with the result of ``get_roles``.

A role store can return anything at runtime. A single string is the dangerous case:
looping over ``"editor"`` gives the letters ``e``, ``d``, ``i``, ``t``, ``o`` and ``r``,
so a role named ``e`` would grant its permissions by mistake. Anything that is not a
collection of role names is a bug in the store and raises TypeError, never a denial.
"""

import inspect
from collections.abc import Awaitable, Iterator
from datetime import timedelta
from typing import Annotated

import pytest
from fastapi import Depends, FastAPI, status
from fastapi.testclient import TestClient

from masoon.authn.sessions import SessionManager
from masoon.authz.policies import enforce, has_permission, not_
from masoon.authz.rbac import AsyncAuthorizer, Authorizer
from masoon.contrib.fastapi import MasoonFastAPI
from masoon.errors import PermissionDeniedError
from masoon.storage.memory import InMemorySessionStore
from masoon.types import Identity, Role

ALICE = Identity(id="1", username="alice")
EDITOR = Role(name="editor", permissions=frozenset({"posts:edit"}))
# A role whose name is one letter of "editor": the string bug would grant it.
E = Role(name="e", permissions=frozenset({"secret"}))
ROLES = [EDITOR, E]

MODES = ["sync", "async"]


class FixedRoleStore:
    """A role store whose get_roles returns the same value for every user."""

    def __init__(self, result: object) -> None:
        self._result = result

    def get_roles(self, user_id: str) -> frozenset[str]:  # noqa: ARG002
        return self._result  # ty: ignore[invalid-explicit-return]


class AsyncFixedRoleStore:
    """An async role store whose get_roles returns the same value for every user."""

    def __init__(self, result: object) -> None:
        self._result = result

    async def get_roles(self, user_id: str) -> frozenset[str]:  # noqa: ARG002
        return self._result  # ty: ignore[invalid-explicit-return]


def _authorizer(mode: str, result: object) -> Authorizer | AsyncAuthorizer:
    if mode == "sync":
        return Authorizer(roles=ROLES, assignments=FixedRoleStore(result))
    return AsyncAuthorizer(roles=ROLES, assignments=AsyncFixedRoleStore(result))


async def _run[T](result: T | Awaitable[T]) -> T:
    """Return the result of a sync call, or await the result of an async one."""
    if inspect.isawaitable(result):
        return await result
    return result


def _editor_names() -> Iterator[str]:
    yield "editor"


# The original bug


@pytest.mark.parametrize("mode", MODES)
async def test_a_single_string_does_not_grant_the_roles_of_its_letters(mode: str) -> None:
    authorizer = _authorizer(mode, "editor")

    with pytest.raises(TypeError, match="not a single string"):
        await _run(authorizer.permissions_for(ALICE))


# Results that are bugs in the store


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize(
    ("result", "message"),
    [
        pytest.param(
            "editor",
            r"^get_roles returned str for user '1'; return a collection of role names, "
            r"such as a set, not a single string\.$",
            id="str",
        ),
        pytest.param(
            b"editor",
            r"^get_roles returned bytes for user '1'; .*not a single string\.$",
            id="bytes",
        ),
        pytest.param(
            None,
            r"^get_roles returned NoneType for user '1'; "
            r"return a collection of role names, such as a set\.$",
            id="None",
        ),
        pytest.param(5, r"^get_roles returned int for user '1'; ", id="int"),
        pytest.param(
            ["editor", 1],
            r"^get_roles returned a role name of type int for user '1'; "
            r"role names must be strings\.$",
            id="int-item",
        ),
        pytest.param(
            ["editor", ["admin"]],
            r"^get_roles returned a role name of type list for user '1'; ",
            id="list-item",
        ),
        pytest.param(
            [b"editor"],
            r"^get_roles returned a role name of type bytes for user '1'; ",
            id="bytes-item",
        ),
    ],
)
async def test_invalid_result_raises_type_error(mode: str, result: object, message: str) -> None:
    authorizer = _authorizer(mode, result)

    with pytest.raises(TypeError, match=message):
        await _run(authorizer.permissions_for(ALICE))


# Results that work


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize(
    "result",
    [
        pytest.param(frozenset({"editor"}), id="frozenset"),
        pytest.param({"editor"}, id="set"),
        pytest.param(["editor"], id="list"),
        pytest.param(("editor",), id="tuple"),
        pytest.param({"editor": 1}.keys(), id="dict-keys"),
        pytest.param(["editor", "editor"], id="duplicates"),
        pytest.param(["editor", "undefined"], id="undefined-name-is-ignored"),
    ],
)
async def test_collections_of_role_names_work(mode: str, result: object) -> None:
    authorizer = _authorizer(mode, result)

    assert await _run(authorizer.permissions_for(ALICE)) == frozenset({"posts:edit"})


@pytest.mark.parametrize("mode", MODES)
async def test_a_generator_is_read_only_once(mode: str) -> None:
    authorizer = _authorizer(mode, _editor_names())

    assert await _run(authorizer.permissions_for(ALICE)) == frozenset({"posts:edit"})


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("result", [[], set(), frozenset()])
async def test_no_roles_means_no_permissions(mode: str, result: object) -> None:
    authorizer = _authorizer(mode, result)

    assert await _run(authorizer.permissions_for(ALICE)) == frozenset()


# The error is never turned into a denial


@pytest.mark.parametrize("mode", MODES)
async def test_has_permission_and_require_raise_type_error(mode: str) -> None:
    authorizer = _authorizer(mode, "editor")

    with pytest.raises(TypeError):
        await _run(authorizer.has_permission(ALICE, "secret"))
    with pytest.raises(TypeError):
        await _run(authorizer.require(ALICE, "secret"))


def test_policies_raise_type_error_instead_of_denying() -> None:
    authorizer = Authorizer(roles=ROLES, assignments=FixedRoleStore("editor"))

    with pytest.raises(TypeError):
        enforce(has_permission(authorizer, "secret"), ALICE, None)
    # If the error became "no permissions", not_ would turn a broken store into access.
    with pytest.raises(TypeError):
        enforce(not_(has_permission(authorizer, "secret")), ALICE, None)


def test_working_store_still_denies_with_permission_denied_error() -> None:
    authorizer = Authorizer(roles=ROLES, assignments=FixedRoleStore({"editor"}))

    with pytest.raises(PermissionDeniedError):
        authorizer.require(ALICE, "secret")


# Through a framework: a bug in the store is a server error, not a 403.


def test_protected_route_returns_500_for_a_broken_role_store() -> None:
    sessions = SessionManager(store=InMemorySessionStore(), validity=timedelta(hours=1))
    authorizer = Authorizer(roles=ROLES, assignments=FixedRoleStore("editor"))
    masoon = MasoonFastAPI(sessions, authorizer)
    app = FastAPI()

    @app.get("/secret")
    def secret(
        identity: Annotated[Identity, Depends(masoon.require_permission("secret"))],
    ) -> dict[str, str]:
        return {"id": identity.id}

    token = sessions.create(ALICE)
    client = TestClient(app, raise_server_exceptions=False)

    response = client.get("/secret", headers={"Authorization": f"Bearer {token}"})

    assert response.status_code == status.HTTP_500_INTERNAL_SERVER_ERROR
