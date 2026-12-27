import asyncio
import importlib
import inspect
import sys
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Annotated

import pytest
from fastapi import Depends, FastAPI, Response, status
from fastapi.testclient import TestClient

from masoon import (
    AsyncAuthorizer,
    AsyncInMemoryRoleAssignmentStore,
    AsyncInMemorySessionStore,
    AsyncSessionManager,
    Authorizer,
    Identity,
    InMemoryRoleAssignmentStore,
    InMemorySessionStore,
    InvalidCredentialsError,
    PermissionDeniedError,
    Role,
    SessionManager,
    UserAlreadyExistsError,
    enforce,
)
from masoon.contrib.fastapi import MasoonFastAPI, add_exception_handlers

COOKIE_NAME = "sid"
DEFAULT_COOKIE_NAME = "masoon_session"
NOT_AUTHENTICATED = {"detail": "Not authenticated"}
ROLES = [Role(name="editor", permissions=frozenset({"posts:edit"}))]
MODES = ["sync", "async"]


class FakeTime:
    def __init__(self) -> None:
        self.now = datetime(2026, 11, 18, tzinfo=UTC)

    def __call__(self) -> datetime:
        return self.now


def _create_session(sessions: SessionManager | AsyncSessionManager, identity: Identity) -> str:
    if isinstance(sessions, AsyncSessionManager):
        return asyncio.run(sessions.create(identity))
    return sessions.create(identity)


def _revoke_session(sessions: SessionManager | AsyncSessionManager, token: str) -> None:
    if isinstance(sessions, AsyncSessionManager):
        asyncio.run(sessions.revoke(token))
    else:
        sessions.revoke(token)


def _session_manager(mode: str, clock: FakeTime) -> SessionManager | AsyncSessionManager:
    if mode == "async":
        return AsyncSessionManager(
            store=AsyncInMemorySessionStore(),
            validity=timedelta(hours=1),
            clock=clock,
        )
    return SessionManager(store=InMemorySessionStore(), validity=timedelta(hours=1), clock=clock)


def _authorizer(mode: str) -> Authorizer | AsyncAuthorizer:
    if mode == "async":
        async_assignments = AsyncInMemoryRoleAssignmentStore()
        asyncio.run(async_assignments.assign(user_id="1", role_name="editor"))
        return AsyncAuthorizer(roles=ROLES, assignments=async_assignments)

    assignments = InMemoryRoleAssignmentStore()
    assignments.assign(user_id="1", role_name="editor")
    return Authorizer(roles=ROLES, assignments=assignments)


@dataclass(frozen=True)
class App:
    client: TestClient
    sessions: SessionManager | AsyncSessionManager
    masoon: MasoonFastAPI
    clock: FakeTime
    editor_token: str
    viewer_token: str
    mode: str

    def revoke(self, token: str) -> None:
        _revoke_session(self.sessions, token)


def _build_app(session_mode: str, authorizer_mode: str, *, use_cookie: bool = True) -> App:
    clock = FakeTime()
    sessions = _session_manager(session_mode, clock)
    masoon = MasoonFastAPI(
        sessions,
        _authorizer(authorizer_mode),
        cookie_name=COOKIE_NAME,
        use_cookie=use_cookie,
    )
    fastapi_app = FastAPI()

    @fastapi_app.get("/me")
    def me(identity: Annotated[Identity, Depends(masoon.current_identity)]) -> dict[str, str]:
        return {"id": identity.id, "username": identity.username}

    @fastapi_app.get("/posts/edit")
    def edit_post(
        identity: Annotated[Identity, Depends(masoon.require_permission("posts:edit"))],
    ) -> dict[str, str]:
        return {"id": identity.id}

    @fastapi_app.get("/posts/delete")
    def delete_post(
        identity: Annotated[Identity, Depends(masoon.require_permission("posts:delete"))],
    ) -> dict[str, str]:
        return {"id": identity.id}

    @fastapi_app.get("/token")
    def token(session_token: Annotated[str, Depends(masoon.current_token)]) -> dict[str, str]:
        return {"token": session_token}

    @fastapi_app.get("/both")
    def both(
        identity: Annotated[Identity, Depends(masoon.current_identity)],
        session_token: Annotated[str, Depends(masoon.current_token)],
    ) -> dict[str, str]:
        return {"id": identity.id, "token": session_token}

    if isinstance(sessions, AsyncSessionManager):
        async_sessions = sessions

        @fastapi_app.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
        async def async_logout(
            session_token: Annotated[str, Depends(masoon.current_token)],
            response: Response,
        ) -> None:
            await async_sessions.revoke(session_token)
            response.delete_cookie(masoon.cookie_name)

    else:
        sync_sessions = sessions

        @fastapi_app.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
        def logout(
            session_token: Annotated[str, Depends(masoon.current_token)],
            response: Response,
        ) -> None:
            sync_sessions.revoke(session_token)
            response.delete_cookie(masoon.cookie_name)

    return App(
        client=TestClient(fastapi_app),
        sessions=sessions,
        masoon=masoon,
        clock=clock,
        editor_token=_create_session(sessions, Identity(id="1", username="alice")),
        viewer_token=_create_session(sessions, Identity(id="2", username="bob")),
        mode=session_mode,
    )


@pytest.fixture(params=MODES)
def app(request: pytest.FixtureRequest) -> App:
    """Build the test app with sync or async session managers and authorizers."""
    mode: str = request.param
    return _build_app(mode, mode)


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def assert_not_authenticated(status_code: int, body: object, www_authenticate: str | None) -> None:
    assert status_code == 401
    assert body == NOT_AUTHENTICATED
    assert www_authenticate == "Bearer"


# Authentication


def test_bearer_token_authenticates(app: App) -> None:
    response = app.client.get("/me", headers=bearer(app.editor_token))

    assert response.status_code == 200
    assert response.json() == {"id": "1", "username": "alice"}


def test_cookie_token_authenticates(app: App) -> None:
    app.client.cookies.set(COOKIE_NAME, app.viewer_token)

    response = app.client.get("/me")

    assert response.status_code == 200
    assert response.json() == {"id": "2", "username": "bob"}


def test_bearer_header_takes_priority_over_cookie(app: App) -> None:
    app.client.cookies.set(COOKIE_NAME, app.viewer_token)

    response = app.client.get("/me", headers=bearer(app.editor_token))

    assert response.json()["id"] == "1"


def test_invalid_bearer_header_does_not_fall_back_to_cookie(app: App) -> None:
    app.client.cookies.set(COOKIE_NAME, app.viewer_token)

    response = app.client.get("/me", headers=bearer("not-a-real-token"))

    assert_not_authenticated(
        response.status_code,
        response.json(),
        response.headers.get("WWW-Authenticate"),
    )


def test_non_bearer_header_falls_back_to_cookie(app: App) -> None:
    app.client.cookies.set(COOKIE_NAME, app.viewer_token)

    response = app.client.get("/me", headers={"Authorization": "Basic Zm9vOmJhcg=="})

    assert response.status_code == 200
    assert response.json()["id"] == "2"


def test_bearer_scheme_is_case_insensitive(app: App) -> None:
    response = app.client.get("/me", headers={"Authorization": f"bearer {app.editor_token}"})

    assert response.status_code == 200


def test_missing_token_returns_401(app: App) -> None:
    response = app.client.get("/me")

    assert_not_authenticated(
        response.status_code,
        response.json(),
        response.headers.get("WWW-Authenticate"),
    )


def test_invalid_token_returns_401(app: App) -> None:
    response = app.client.get("/me", headers=bearer("not-a-real-token"))

    assert_not_authenticated(
        response.status_code,
        response.json(),
        response.headers.get("WWW-Authenticate"),
    )


def test_empty_bearer_token_returns_401(app: App) -> None:
    response = app.client.get("/me", headers={"Authorization": "Bearer "})

    assert_not_authenticated(
        response.status_code,
        response.json(),
        response.headers.get("WWW-Authenticate"),
    )


def test_expired_token_returns_401(app: App) -> None:
    app.clock.now += timedelta(hours=2)

    response = app.client.get("/me", headers=bearer(app.editor_token))

    assert_not_authenticated(
        response.status_code,
        response.json(),
        response.headers.get("WWW-Authenticate"),
    )


def test_revoked_token_returns_401(app: App) -> None:
    app.revoke(app.editor_token)

    response = app.client.get("/me", headers=bearer(app.editor_token))

    assert_not_authenticated(
        response.status_code,
        response.json(),
        response.headers.get("WWW-Authenticate"),
    )


def test_every_authentication_failure_looks_the_same(app: App) -> None:
    missing = app.client.get("/me")
    invalid = app.client.get("/me", headers=bearer("not-a-real-token"))
    app.revoke(app.viewer_token)
    revoked = app.client.get("/me", headers=bearer(app.viewer_token))
    app.clock.now += timedelta(hours=2)
    expired = app.client.get("/me", headers=bearer(app.editor_token))

    responses = [missing, invalid, revoked, expired]

    assert {response.status_code for response in responses} == {401}
    assert {response.text for response in responses} == {missing.text}
    assert {response.headers.get("WWW-Authenticate") for response in responses} == {"Bearer"}


# Authorization


def test_user_with_permission_is_allowed(app: App) -> None:
    response = app.client.get("/posts/edit", headers=bearer(app.editor_token))

    assert response.status_code == 200
    assert response.json() == {"id": "1"}


def test_user_without_permission_gets_403(app: App) -> None:
    response = app.client.get("/posts/edit", headers=bearer(app.viewer_token))

    assert response.status_code == 403
    assert response.json() == {"detail": "Forbidden"}


def test_403_does_not_reveal_the_permission(app: App) -> None:
    response = app.client.get("/posts/delete", headers=bearer(app.editor_token))

    assert response.status_code == 403
    assert "posts:delete" not in response.text


def test_permission_route_without_token_returns_401(app: App) -> None:
    response = app.client.get("/posts/edit")

    assert_not_authenticated(
        response.status_code,
        response.json(),
        response.headers.get("WWW-Authenticate"),
    )


@pytest.mark.parametrize("mode", MODES)
def test_require_permission_without_authorizer_fails_at_setup(mode: str) -> None:
    masoon = MasoonFastAPI(_session_manager(mode, FakeTime()))

    with pytest.raises(ValueError, match="Authorizer"):
        masoon.require_permission("posts:edit")


# OpenAPI and optional dependency


def test_openapi_documents_both_token_locations(app: App) -> None:
    schema = app.client.get("/openapi.json").json()

    schemes = schema["components"]["securitySchemes"]

    assert schemes["HTTPBearer"]["type"] == "http"
    assert schemes["APIKeyCookie"] == {"type": "apiKey", "in": "cookie", "name": COOKIE_NAME}


def test_import_works_without_fastapi(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "fastapi", None)
    for module_name in list(sys.modules):
        if module_name == "masoon" or module_name.startswith("masoon."):
            monkeypatch.delitem(sys.modules, module_name)

    package = importlib.import_module("masoon")

    assert package.SessionManager is not None
    with pytest.raises(ImportError):
        importlib.import_module("masoon.contrib.fastapi")


# Session token and logout


def test_current_token_from_bearer_header(app: App) -> None:
    response = app.client.get("/token", headers=bearer(app.editor_token))

    assert response.status_code == 200
    assert response.json() == {"token": app.editor_token}


def test_current_token_from_cookie(app: App) -> None:
    app.client.cookies.set(COOKIE_NAME, app.viewer_token)

    response = app.client.get("/token")

    assert response.status_code == 200
    assert response.json() == {"token": app.viewer_token}


def test_current_token_requires_a_valid_session(app: App) -> None:
    missing = app.client.get("/token")
    invalid = app.client.get("/token", headers=bearer("not-a-real-token"))

    assert_not_authenticated(
        missing.status_code, missing.json(), missing.headers.get("www-authenticate")
    )
    assert_not_authenticated(
        invalid.status_code, invalid.json(), invalid.headers.get("www-authenticate")
    )


def test_current_identity_and_token_belong_to_the_same_session(app: App) -> None:
    response = app.client.get("/both", headers=bearer(app.editor_token))

    assert response.json() == {"id": "1", "token": app.editor_token}


def test_token_is_validated_once_per_request(app: App, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []
    sessions = app.sessions

    if isinstance(sessions, AsyncSessionManager):
        async_validate = sessions.validate

        async def counting_async_validate(token: str) -> Identity:
            calls.append(token)
            return await async_validate(token)

        monkeypatch.setattr(sessions, "validate", counting_async_validate)
    else:
        validate = sessions.validate

        def counting_validate(token: str) -> Identity:
            calls.append(token)
            return validate(token)

        monkeypatch.setattr(sessions, "validate", counting_validate)

    app.client.get("/both", headers=bearer(app.editor_token))

    assert calls == [app.editor_token]


def test_logout_with_bearer_header_revokes_the_session(app: App) -> None:
    response = app.client.post("/logout", headers=bearer(app.editor_token))
    after = app.client.get("/me", headers=bearer(app.editor_token))

    assert response.status_code == 204
    assert after.status_code == 401


def test_logout_with_cookie_revokes_the_session_and_clears_the_cookie(app: App) -> None:
    app.client.cookies.set(COOKIE_NAME, app.viewer_token)

    response = app.client.post("/logout")

    assert response.status_code == 204
    assert f'{COOKIE_NAME}=""' in response.headers["set-cookie"]

    app.client.cookies.set(COOKIE_NAME, app.viewer_token)
    after = app.client.get("/me")

    assert after.status_code == 401


def test_logout_without_session_returns_401(app: App) -> None:
    response = app.client.post("/logout")

    assert_not_authenticated(
        response.status_code, response.json(), response.headers.get("www-authenticate")
    )


def test_cookie_name_is_exposed(app: App) -> None:
    assert app.masoon.cookie_name == COOKIE_NAME


def _policy_app(*, with_handlers: bool) -> TestClient:
    alice = Identity(id="1", username="alice")
    fastapi_app = FastAPI()
    if with_handlers:
        add_exception_handlers(fastapi_app)

    @fastapi_app.get("/posts/{owner_id}")
    def read_post(owner_id: str) -> dict[str, str]:
        enforce(lambda identity, owner: identity.id == owner, alice, owner_id)
        return {"owner": owner_id}

    @fastapi_app.get("/broken")
    def broken() -> dict[str, str]:
        msg = "unrelated bug"
        raise ValueError(msg)

    @fastapi_app.get("/duplicate-user")
    def duplicate_user() -> dict[str, str]:
        raise UserAlreadyExistsError(username="alice")

    @fastapi_app.get("/invalid-credentials")
    def invalid_credentials() -> dict[str, str]:
        raise InvalidCredentialsError

    return TestClient(fastapi_app, raise_server_exceptions=False)


def test_exception_handler_turns_policy_denial_into_403() -> None:
    client = _policy_app(with_handlers=True)

    response = client.get("/posts/2")

    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert response.json() == {"detail": "Forbidden"}
    assert "www-authenticate" not in response.headers


def test_exception_handler_matches_require_permission_response(app: App) -> None:
    policy_response = _policy_app(with_handlers=True).get("/posts/2")
    permission_response = app.client.get("/posts/delete", headers=bearer(app.editor_token))

    assert policy_response.status_code == permission_response.status_code
    assert policy_response.json() == permission_response.json()


def test_exception_handler_allows_permitted_requests() -> None:
    client = _policy_app(with_handlers=True)

    response = client.get("/posts/1")

    assert response.status_code == status.HTTP_200_OK
    assert response.json() == {"owner": "1"}


def test_exception_handler_does_not_reveal_permission_name() -> None:
    fastapi_app = FastAPI()
    add_exception_handlers(fastapi_app)

    @fastapi_app.get("/secret")
    def secret() -> None:
        permission = "posts:delete"
        raise PermissionDeniedError(permission)

    response = TestClient(fastapi_app).get("/secret")

    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert "posts:delete" not in response.text


def test_exception_handler_does_not_affect_other_errors() -> None:
    client = _policy_app(with_handlers=True)

    response = client.get("/broken")

    assert response.status_code == status.HTTP_500_INTERNAL_SERVER_ERROR


def test_policy_denial_without_handler_is_a_server_error() -> None:
    client = _policy_app(with_handlers=False)

    response = client.get("/posts/2")

    assert response.status_code == status.HTTP_500_INTERNAL_SERVER_ERROR


# Invalid sessions raised inside routes


@dataclass(frozen=True)
class SessionApp:
    client: TestClient
    sessions: SessionManager | AsyncSessionManager
    clock: FakeTime
    token: str

    def revoke(self, token: str) -> None:
        _revoke_session(self.sessions, token)


def _session_app(*, with_handlers: bool, mode: str = "sync") -> SessionApp:
    """Build an app whose route validates a session token itself."""
    clock = FakeTime()
    sessions = _session_manager(mode, clock)
    fastapi_app = FastAPI()
    if with_handlers:
        add_exception_handlers(fastapi_app)

    if isinstance(sessions, AsyncSessionManager):
        async_sessions = sessions

        @fastapi_app.get("/validate")
        async def async_validate_token(token: str) -> dict[str, str]:
            identity = await async_sessions.validate(token)
            return {"id": identity.id, "username": identity.username}

    else:
        sync_sessions = sessions

        @fastapi_app.get("/validate")
        def validate_token(token: str) -> dict[str, str]:
            identity = sync_sessions.validate(token)
            return {"id": identity.id, "username": identity.username}

    return SessionApp(
        client=TestClient(fastapi_app, raise_server_exceptions=False),
        sessions=sessions,
        clock=clock,
        token=_create_session(sessions, Identity(id="1", username="alice")),
    )


@pytest.mark.parametrize("mode", MODES)
def test_invalid_session_handler_returns_401(mode: str) -> None:
    session_app = _session_app(with_handlers=True, mode=mode)

    response = session_app.client.get("/validate", params={"token": "not-a-real-token"})

    assert_not_authenticated(
        response.status_code,
        response.json(),
        response.headers.get("WWW-Authenticate"),
    )


@pytest.mark.parametrize("mode", MODES)
def test_invalid_session_handler_handles_expired_tokens(mode: str) -> None:
    session_app = _session_app(with_handlers=True, mode=mode)
    session_app.clock.now += timedelta(hours=2)

    response = session_app.client.get("/validate", params={"token": session_app.token})

    assert_not_authenticated(
        response.status_code,
        response.json(),
        response.headers.get("WWW-Authenticate"),
    )


@pytest.mark.parametrize("mode", MODES)
def test_invalid_session_handler_handles_revoked_tokens(mode: str) -> None:
    session_app = _session_app(with_handlers=True, mode=mode)
    session_app.revoke(session_app.token)

    response = session_app.client.get("/validate", params={"token": session_app.token})

    assert_not_authenticated(
        response.status_code,
        response.json(),
        response.headers.get("WWW-Authenticate"),
    )


def test_invalid_session_handler_matches_current_identity_response(app: App) -> None:
    handler_response = _session_app(with_handlers=True, mode=app.mode).client.get(
        "/validate",
        params={"token": "not-a-real-token"},
    )
    dependency_response = app.client.get("/me")

    assert handler_response.status_code == dependency_response.status_code
    assert handler_response.json() == dependency_response.json()
    assert handler_response.headers.get("WWW-Authenticate") == dependency_response.headers.get(
        "WWW-Authenticate"
    )


@pytest.mark.parametrize("mode", MODES)
def test_invalid_session_handler_allows_valid_tokens(mode: str) -> None:
    session_app = _session_app(with_handlers=True, mode=mode)

    response = session_app.client.get("/validate", params={"token": session_app.token})

    assert response.status_code == status.HTTP_200_OK
    assert response.json() == {"id": "1", "username": "alice"}


@pytest.mark.parametrize("mode", MODES)
def test_invalid_session_without_handler_is_a_server_error(mode: str) -> None:
    session_app = _session_app(with_handlers=False, mode=mode)

    response = session_app.client.get("/validate", params={"token": "not-a-real-token"})

    assert response.status_code == status.HTTP_500_INTERNAL_SERVER_ERROR


@pytest.mark.parametrize("path", ["/duplicate-user", "/invalid-credentials"])
def test_exception_handler_does_not_affect_other_masoon_errors(path: str) -> None:
    client = _policy_app(with_handlers=True)

    response = client.get(path)

    assert response.status_code == status.HTTP_500_INTERNAL_SERVER_ERROR
    assert "www-authenticate" not in response.headers


# Sync and async modes


def test_dependencies_are_async_only_with_async_managers(app: App) -> None:
    is_async = app.mode == "async"

    assert inspect.iscoroutinefunction(app.masoon.current_identity) is is_async
    assert inspect.iscoroutinefunction(app.masoon.current_token) is is_async
    assert inspect.iscoroutinefunction(app.masoon.require_permission("posts:edit")) is is_async


@pytest.mark.parametrize(
    ("session_mode", "authorizer_mode"),
    [("sync", "async"), ("async", "sync")],
)
def test_mixed_sync_and_async_setups(session_mode: str, authorizer_mode: str) -> None:
    mixed = _build_app(session_mode, authorizer_mode)

    allowed = mixed.client.get("/posts/edit", headers=bearer(mixed.editor_token))
    forbidden = mixed.client.get("/posts/edit", headers=bearer(mixed.viewer_token))
    missing = mixed.client.get("/posts/edit")

    assert allowed.status_code == 200
    assert allowed.json() == {"id": "1"}
    assert forbidden.status_code == 403
    assert forbidden.json() == {"detail": "Forbidden"}
    assert_not_authenticated(
        missing.status_code,
        missing.json(),
        missing.headers.get("WWW-Authenticate"),
    )
    assert inspect.iscoroutinefunction(mixed.masoon.current_identity) is (session_mode == "async")
    assert inspect.iscoroutinefunction(mixed.masoon.require_permission("posts:edit")) is (
        authorizer_mode == "async"
    )


def test_exception_handler_works_with_awaited_authorizer_in_async_route() -> None:
    authorizer = _authorizer("async")
    assert isinstance(authorizer, AsyncAuthorizer)
    fastapi_app = FastAPI()
    add_exception_handlers(fastapi_app)

    @fastapi_app.get("/users/{user_id}/posts/delete")
    async def delete_posts(user_id: str) -> dict[str, str]:
        await authorizer.require(Identity(id=user_id, username="someone"), "posts:delete")
        return {"id": user_id}

    @fastapi_app.get("/users/{user_id}/posts/edit")
    async def edit_posts(user_id: str) -> dict[str, str]:
        await authorizer.require(Identity(id=user_id, username="someone"), "posts:edit")
        return {"id": user_id}

    client = TestClient(fastapi_app, raise_server_exceptions=False)

    denied = client.get("/users/1/posts/delete")
    allowed = client.get("/users/1/posts/edit")

    assert denied.status_code == status.HTTP_403_FORBIDDEN
    assert denied.json() == {"detail": "Forbidden"}
    assert "posts:delete" not in denied.text
    assert allowed.status_code == status.HTTP_200_OK


# Bearer-only mode


@pytest.mark.parametrize("mode", MODES)
def test_cookie_is_ignored_when_use_cookie_is_false(mode: str) -> None:
    bearer_only = _build_app(mode, mode, use_cookie=False)
    bearer_only.client.cookies.set(COOKIE_NAME, bearer_only.editor_token)

    response = bearer_only.client.get("/me")

    assert_not_authenticated(
        response.status_code,
        response.json(),
        response.headers.get("WWW-Authenticate"),
    )


@pytest.mark.parametrize("mode", MODES)
def test_bearer_header_works_when_use_cookie_is_false(mode: str) -> None:
    bearer_only = _build_app(mode, mode, use_cookie=False)

    response = bearer_only.client.get("/me", headers=bearer(bearer_only.editor_token))

    assert response.status_code == 200
    assert response.json()["id"] == "1"


def test_openapi_documents_only_the_bearer_header_when_use_cookie_is_false() -> None:
    bearer_only = _build_app("sync", "sync", use_cookie=False)

    schemes = bearer_only.client.get("/openapi.json").json()["components"]["securitySchemes"]

    assert set(schemes) == {"HTTPBearer"}


# Default cookie name


def test_default_cookie_name_is_masoon_session() -> None:
    sessions = SessionManager(store=InMemorySessionStore(), validity=timedelta(hours=1))

    assert MasoonFastAPI(sessions).cookie_name == DEFAULT_COOKIE_NAME


def test_starlette_session_middleware_does_not_log_users_out() -> None:
    from starlette.middleware.sessions import SessionMiddleware  # noqa: PLC0415
    from starlette.requests import Request  # noqa: PLC0415

    sessions = SessionManager(store=InMemorySessionStore(), validity=timedelta(hours=1))
    masoon = MasoonFastAPI(sessions, use_cookie=True)
    fastapi_app = FastAPI()
    fastapi_app.add_middleware(SessionMiddleware, secret_key="test-secret")

    @fastapi_app.get("/me")
    def me(identity: Annotated[Identity, Depends(masoon.current_identity)]) -> dict[str, str]:
        return {"id": identity.id}

    @fastapi_app.get("/remember")
    def remember(request: Request) -> dict[str, str]:
        request.session["theme"] = "dark"
        return {"theme": "dark"}

    client = TestClient(fastapi_app)
    client.cookies.set(DEFAULT_COOKIE_NAME, sessions.create(Identity(id="1", username="alice")))

    assert client.get("/remember").status_code == status.HTTP_200_OK
    response = client.get("/me")

    assert response.status_code == status.HTTP_200_OK
    assert response.json() == {"id": "1"}


def test_openapi_documents_the_default_cookie_name() -> None:
    sessions = SessionManager(store=InMemorySessionStore(), validity=timedelta(hours=1))
    masoon = MasoonFastAPI(sessions, use_cookie=True)
    fastapi_app = FastAPI()

    @fastapi_app.get("/me")
    def me(identity: Annotated[Identity, Depends(masoon.current_identity)]) -> dict[str, str]:
        return {"id": identity.id}

    schemes = fastapi_app.openapi()["components"]["securitySchemes"]

    assert schemes["APIKeyCookie"]["name"] == DEFAULT_COOKIE_NAME


@pytest.mark.parametrize(("cookie_name", "error"), [("", ValueError), (None, TypeError)])
def test_invalid_cookie_name_is_rejected(cookie_name: object, error: type[Exception]) -> None:
    sessions = SessionManager(store=InMemorySessionStore(), validity=timedelta(hours=1))

    with pytest.raises(error, match="cookie_name"):
        MasoonFastAPI(sessions, cookie_name=cookie_name)  # ty: ignore[invalid-argument-type]


# Cookies are off by default


@pytest.mark.parametrize("mode", MODES)
def test_cookie_is_ignored_by_default(mode: str) -> None:
    sessions = _session_manager(mode, FakeTime())
    masoon = MasoonFastAPI(sessions)
    fastapi_app = FastAPI()

    @fastapi_app.post("/transfer")
    def transfer(identity: Annotated[Identity, Depends(masoon.current_identity)]) -> dict[str, str]:
        return {"by": identity.id}

    token = _create_session(sessions, Identity(id="1", username="alice"))
    client = TestClient(fastapi_app)
    client.cookies.set(DEFAULT_COOKIE_NAME, token)

    response = client.post("/transfer", headers={"Origin": "https://evil.example"})

    assert_not_authenticated(
        response.status_code,
        response.json(),
        response.headers.get("WWW-Authenticate"),
    )
    assert client.post("/transfer", headers=bearer(token)).json() == {"by": "1"}


def test_openapi_documents_only_the_bearer_header_by_default() -> None:
    sessions = SessionManager(store=InMemorySessionStore(), validity=timedelta(hours=1))
    masoon = MasoonFastAPI(sessions)
    fastapi_app = FastAPI()

    @fastapi_app.get("/me")
    def me(identity: Annotated[Identity, Depends(masoon.current_identity)]) -> dict[str, str]:
        return {"id": identity.id}

    schemes = fastapi_app.openapi()["components"]["securitySchemes"]

    assert set(schemes) == {"HTTPBearer"}
