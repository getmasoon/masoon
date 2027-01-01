import asyncio
import importlib
import sys
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Annotated

import pytest
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient
from flask import Flask, request, session
from flask.testing import FlaskClient

from masoon import (
    AsyncAuthorizer,
    AsyncInMemoryRoleAssignmentStore,
    AsyncInMemorySessionStore,
    AsyncSessionManager,
    Authorizer,
    Identity,
    InMemoryRoleAssignmentStore,
    InMemorySessionStore,
    Role,
    SessionManager,
    UserAlreadyExistsError,
    enforce,
    is_owner,
)
from masoon.contrib.fastapi import MasoonFastAPI, add_exception_handlers
from masoon.contrib.flask import MasoonFlask

COOKIE_NAME = "sid"
DEFAULT_COOKIE_NAME = "masoon_session"
NOT_AUTHENTICATED = {"detail": "Not authenticated"}
FORBIDDEN = {"detail": "Forbidden"}
ROLES = [Role(name="editor", permissions=frozenset({"posts:edit"}))]


class FakeTime:
    def __init__(self) -> None:
        self.now = datetime(2026, 12, 10, tzinfo=UTC)

    def __call__(self) -> datetime:
        return self.now


def _authorizer() -> Authorizer:
    assignments = InMemoryRoleAssignmentStore()
    assignments.assign(user_id="1", role_name="editor")
    return Authorizer(roles=ROLES, assignments=assignments)


def _register_views(app: Flask, masoon: MasoonFlask, sessions: SessionManager) -> None:
    _register_session_views(app, masoon, sessions)
    _register_permission_views(app, masoon, sessions)


def _register_session_views(app: Flask, masoon: MasoonFlask, sessions: SessionManager) -> None:
    @app.get("/me")
    @masoon.login_required
    def me() -> dict[str, str]:
        return {"id": masoon.current_identity.id}

    @app.get("/token")
    @masoon.login_required
    def token() -> dict[str, str]:
        return {"token": masoon.current_token}

    @app.post("/logout")
    @masoon.login_required
    def logout() -> tuple[str, int]:
        sessions.revoke(masoon.current_token)
        return "", 204

    @app.get("/unprotected")
    def unprotected() -> dict[str, str]:
        return {"id": masoon.current_identity.id}


def _register_permission_views(app: Flask, masoon: MasoonFlask, sessions: SessionManager) -> None:
    @app.get("/posts/edit")
    @masoon.require_permission("posts:edit")
    def edit_post() -> dict[str, str]:
        return {"id": masoon.current_identity.id}

    @app.get("/posts/delete")
    @masoon.require_permission("posts:delete")
    def delete_post() -> dict[str, str]:
        return {"id": masoon.current_identity.id}

    @app.get("/both")
    @masoon.login_required
    @masoon.require_permission("posts:edit")
    def both() -> dict[str, str]:
        return {"id": masoon.current_identity.id, "token": masoon.current_token}

    @app.get("/own")
    @masoon.login_required
    def own() -> dict[str, str]:
        enforce(is_owner(lambda owner_id: owner_id), masoon.current_identity, "1")
        return {"id": masoon.current_identity.id}

    @app.get("/validate")
    def validate() -> dict[str, str]:
        identity = sessions.validate(request.args.get("token", ""))
        return {"id": identity.id}

    @app.get("/duplicate-user")
    def duplicate_user() -> dict[str, str]:
        raise UserAlreadyExistsError(username="apple")


@dataclass(frozen=True)
class App:
    client: FlaskClient
    flask_app: Flask
    sessions: SessionManager
    masoon: MasoonFlask
    clock: FakeTime
    editor_token: str
    viewer_token: str

    def new_token(self, user_id: str = "1") -> str:
        return self.sessions.create(Identity(id=user_id, username=f"user-{user_id}"))


def _build_app(*, init_app: bool = True, use_cookie: bool = True) -> App:
    clock = FakeTime()
    sessions = SessionManager(
        store=InMemorySessionStore(),
        validity=timedelta(hours=1),
        clock=clock,
    )
    masoon = MasoonFlask(
        sessions,
        _authorizer(),
        cookie_name=COOKIE_NAME,
        use_cookie=use_cookie,
    )
    flask_app = Flask(__name__)
    if init_app:
        masoon.init_app(flask_app)
    _register_views(flask_app, masoon, sessions)

    return App(
        client=flask_app.test_client(),
        flask_app=flask_app,
        sessions=sessions,
        masoon=masoon,
        clock=clock,
        editor_token=sessions.create(Identity(id="1", username="editor")),
        viewer_token=sessions.create(Identity(id="2", username="viewer")),
    )


@pytest.fixture
def app() -> App:
    return _build_app()


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def assert_not_authenticated(app: App, path: str, headers: dict[str, str] | None = None) -> None:
    response = app.client.get(path, headers=headers or {})

    assert response.status_code == 401
    assert response.get_json() == NOT_AUTHENTICATED
    assert response.headers.get("WWW-Authenticate") == "Bearer"


# Where the token comes from


def test_bearer_token_authenticates(app: App) -> None:
    response = app.client.get("/me", headers=bearer(app.editor_token))

    assert response.status_code == 200
    assert response.get_json() == {"id": "1"}


def test_cookie_token_authenticates(app: App) -> None:
    app.client.set_cookie(COOKIE_NAME, app.viewer_token)

    response = app.client.get("/me")

    assert response.status_code == 200
    assert response.get_json() == {"id": "2"}


def test_bearer_header_takes_priority_over_cookie(app: App) -> None:
    app.client.set_cookie(COOKIE_NAME, app.viewer_token)

    response = app.client.get("/me", headers=bearer(app.editor_token))

    assert response.get_json() == {"id": "1"}


def test_invalid_bearer_header_does_not_fall_back_to_cookie(app: App) -> None:
    app.client.set_cookie(COOKIE_NAME, app.viewer_token)

    assert_not_authenticated(app, "/me", bearer("not-a-real-token"))


@pytest.mark.parametrize(
    "authorization",
    ["Basic Zm9vOmJhcg==", "Bearer", "Bearer ", "Bearer    "],
)
def test_header_without_bearer_token_falls_back_to_cookie(app: App, authorization: str) -> None:
    app.client.set_cookie(COOKIE_NAME, app.viewer_token)

    response = app.client.get("/me", headers={"Authorization": authorization})

    assert response.status_code == 200
    assert response.get_json() == {"id": "2"}


def test_bearer_scheme_is_case_insensitive(app: App) -> None:
    response = app.client.get("/me", headers={"Authorization": f"bEaReR {app.editor_token}"})

    assert response.get_json() == {"id": "1"}


def test_whitespace_around_bearer_token_is_ignored(app: App) -> None:
    response = app.client.get("/me", headers={"Authorization": f"Bearer   {app.editor_token}  "})

    assert response.get_json() == {"id": "1"}


def test_cookie_name_is_configurable(app: App) -> None:
    app.client.set_cookie(DEFAULT_COOKIE_NAME, app.editor_token)

    assert app.masoon.cookie_name == COOKIE_NAME
    assert_not_authenticated(app, "/me")


# Authentication failures


def test_missing_token_returns_401(app: App) -> None:
    assert_not_authenticated(app, "/me")


def test_empty_cookie_returns_401(app: App) -> None:
    app.client.set_cookie(COOKIE_NAME, "")

    assert_not_authenticated(app, "/me")


def test_invalid_token_returns_401(app: App) -> None:
    assert_not_authenticated(app, "/me", bearer("not-a-real-token"))


def test_empty_bearer_token_without_cookie_returns_401(app: App) -> None:
    assert_not_authenticated(app, "/me", {"Authorization": "Bearer "})


def test_expired_token_returns_401(app: App) -> None:
    token = app.new_token()
    app.clock.now += timedelta(hours=1)

    assert_not_authenticated(app, "/me", bearer(token))


def test_token_is_valid_until_it_expires(app: App) -> None:
    token = app.new_token()
    app.clock.now += timedelta(minutes=59)

    response = app.client.get("/me", headers=bearer(token))

    assert response.status_code == 200


def test_revoked_token_returns_401(app: App) -> None:
    token = app.new_token()
    app.sessions.revoke(token)

    assert_not_authenticated(app, "/me", bearer(token))


def test_every_authentication_failure_looks_the_same(app: App) -> None:
    expired = app.new_token()
    revoked = app.new_token()
    app.sessions.revoke(revoked)

    missing = app.client.get("/me")
    invalid = app.client.get("/me", headers=bearer("not-a-real-token"))
    app.clock.now += timedelta(hours=2)
    expired_response = app.client.get("/me", headers=bearer(expired))
    revoked_response = app.client.get("/me", headers=bearer(revoked))

    responses = [missing, invalid, expired_response, revoked_response]
    assert {
        (r.status_code, r.get_data(), r.headers.get("WWW-Authenticate")) for r in responses
    } == {
        (401, missing.get_data(), "Bearer"),
    }


# Permissions


def test_user_with_permission_is_allowed(app: App) -> None:
    response = app.client.get("/posts/edit", headers=bearer(app.editor_token))

    assert response.status_code == 200
    assert response.get_json() == {"id": "1"}


def test_user_without_permission_gets_403(app: App) -> None:
    response = app.client.get("/posts/edit", headers=bearer(app.viewer_token))

    assert response.status_code == 403
    assert response.get_json() == FORBIDDEN


def test_403_does_not_reveal_the_permission(app: App) -> None:
    response = app.client.get("/posts/delete", headers=bearer(app.editor_token))

    assert response.status_code == 403
    assert b"posts:delete" not in response.get_data()
    assert "WWW-Authenticate" not in response.headers


def test_permission_view_without_token_returns_401(app: App) -> None:
    assert_not_authenticated(app, "/posts/edit")


def test_require_permission_without_authorizer_fails_at_setup() -> None:
    sessions = SessionManager(store=InMemorySessionStore(), validity=timedelta(hours=1))
    masoon = MasoonFlask(sessions)

    with pytest.raises(ValueError, match="needs an Authorizer"):
        masoon.require_permission("posts:edit")


# Errors raised inside views


def test_enforce_in_view_returns_403(app: App) -> None:
    allowed = app.client.get("/own", headers=bearer(app.editor_token))
    denied = app.client.get("/own", headers=bearer(app.viewer_token))

    assert allowed.status_code == 200
    assert denied.status_code == 403
    assert denied.get_json() == FORBIDDEN


def test_invalid_session_in_view_returns_401(app: App) -> None:
    valid = app.client.get("/validate", query_string={"token": app.editor_token})
    invalid = app.client.get("/validate", query_string={"token": "not-a-real-token"})

    assert valid.status_code == 200
    assert invalid.status_code == 401
    assert invalid.get_json() == NOT_AUTHENTICATED
    assert invalid.headers.get("WWW-Authenticate") == "Bearer"


def test_other_errors_are_not_handled(app: App) -> None:
    response = app.client.get("/duplicate-user")

    assert response.status_code == 500


def test_decorators_work_without_init_app() -> None:
    plain = _build_app(init_app=False)

    allowed = plain.client.get("/posts/edit", headers=bearer(plain.editor_token))
    forbidden = plain.client.get("/posts/edit", headers=bearer(plain.viewer_token))
    missing = plain.client.get("/me")

    assert allowed.status_code == 200
    assert forbidden.status_code == 403
    assert missing.status_code == 401


def test_errors_inside_views_need_init_app() -> None:
    plain = _build_app(init_app=False)

    denied = plain.client.get("/own", headers=bearer(plain.viewer_token))
    invalid = plain.client.get("/validate", query_string={"token": "not-a-real-token"})

    assert denied.status_code == 500
    assert invalid.status_code == 500


# Request state


def test_token_is_validated_once_per_request(app: App, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []
    validate = app.sessions.validate

    def counting_validate(token: str) -> Identity:
        calls.append(token)
        return validate(token)

    monkeypatch.setattr(app.sessions, "validate", counting_validate)

    response = app.client.get("/both", headers=bearer(app.editor_token))

    assert response.get_json() == {"id": "1", "token": app.editor_token}
    assert calls == [app.editor_token]


def test_each_request_is_validated_again(app: App) -> None:
    token = app.new_token()
    first = app.client.get("/me", headers=bearer(token))
    app.sessions.revoke(token)
    second = app.client.get("/me", headers=bearer(token))

    assert first.status_code == 200
    assert second.status_code == 401


def test_current_token_from_bearer_header(app: App) -> None:
    response = app.client.get("/token", headers=bearer(app.editor_token))

    assert response.get_json() == {"token": app.editor_token}


def test_current_token_from_cookie(app: App) -> None:
    app.client.set_cookie(COOKIE_NAME, app.viewer_token)

    response = app.client.get("/token")

    assert response.get_json() == {"token": app.viewer_token}


def test_logout_revokes_the_session(app: App) -> None:
    token = app.new_token()

    logout = app.client.post("/logout", headers=bearer(token))

    assert logout.status_code == 204
    assert_not_authenticated(app, "/me", bearer(token))


def test_current_identity_in_unprotected_view_raises(app: App) -> None:
    app.flask_app.config["PROPAGATE_EXCEPTIONS"] = True

    with pytest.raises(RuntimeError, match="login_required or require_permission"):
        app.client.get("/unprotected", headers=bearer(app.editor_token))


# Decorators


def test_protected_views_keep_their_names(app: App) -> None:
    endpoints = {rule.endpoint for rule in app.flask_app.url_map.iter_rules()}

    assert {"me", "token", "edit_post", "delete_post", "both", "own", "logout"} <= endpoints


def test_async_view_is_protected() -> None:
    pytest.importorskip("asgiref")
    protected = _build_app()

    @protected.flask_app.get("/async")
    @protected.masoon.login_required
    async def async_view() -> dict[str, str]:
        await asyncio.sleep(0)
        return {"id": protected.masoon.current_identity.id}

    allowed = protected.client.get("/async", headers=bearer(protected.editor_token))
    missing = protected.client.get("/async")

    assert allowed.get_json() == {"id": "1"}
    assert missing.status_code == 401


# Setup


def test_app_argument_calls_init_app() -> None:
    sessions = SessionManager(store=InMemorySessionStore(), validity=timedelta(hours=1))
    flask_app = Flask(__name__)

    masoon = MasoonFlask(sessions, app=flask_app)

    assert flask_app.extensions["masoon"] is masoon


def test_async_session_manager_is_rejected() -> None:
    sessions = AsyncSessionManager(store=AsyncInMemorySessionStore(), validity=timedelta(hours=1))

    with pytest.raises(TypeError, match="not an AsyncSessionManager"):
        MasoonFlask(sessions)  # ty: ignore[invalid-argument-type]


def test_async_authorizer_is_rejected() -> None:
    sessions = SessionManager(store=InMemorySessionStore(), validity=timedelta(hours=1))
    authorizer = AsyncAuthorizer(roles=ROLES, assignments=AsyncInMemoryRoleAssignmentStore())

    with pytest.raises(TypeError, match="not an AsyncAuthorizer"):
        MasoonFlask(sessions, authorizer)  # ty: ignore[invalid-argument-type]


def test_import_works_without_flask(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "flask", None)
    for module_name in list(sys.modules):
        if module_name == "masoon" or module_name.startswith("masoon."):
            monkeypatch.delitem(sys.modules, module_name)

    package = importlib.import_module("masoon")

    assert package.SessionManager is not None
    with pytest.raises(ImportError):
        importlib.import_module("masoon.contrib.flask")


# Same responses as the FastAPI integration


@dataclass(frozen=True)
class Pair:
    flask: FlaskClient
    fastapi: TestClient
    tokens: dict[str, str]


@pytest.fixture
def pair() -> Pair:
    sessions = SessionManager(store=InMemorySessionStore(), validity=timedelta(hours=1))
    authorizer = _authorizer()

    flask_masoon = MasoonFlask(sessions, authorizer, cookie_name=COOKIE_NAME, use_cookie=True)
    flask_app = Flask(__name__)
    flask_masoon.init_app(flask_app)
    _register_views(flask_app, flask_masoon, sessions)

    fastapi_masoon = MasoonFastAPI(sessions, authorizer, cookie_name=COOKIE_NAME, use_cookie=True)
    fastapi_app = FastAPI()
    add_exception_handlers(fastapi_app)

    @fastapi_app.get("/me")
    def me(
        identity: Annotated[Identity, Depends(fastapi_masoon.current_identity)],
    ) -> dict[str, str]:
        return {"id": identity.id}

    @fastapi_app.get("/posts/edit")
    def edit_post(
        identity: Annotated[Identity, Depends(fastapi_masoon.require_permission("posts:edit"))],
    ) -> dict[str, str]:
        return {"id": identity.id}

    @fastapi_app.get("/own")
    def own(
        identity: Annotated[Identity, Depends(fastapi_masoon.current_identity)],
    ) -> dict[str, str]:
        enforce(is_owner(lambda owner_id: owner_id), identity, "1")
        return {"id": identity.id}

    revoked = sessions.create(Identity(id="1", username="editor"))
    sessions.revoke(revoked)

    return Pair(
        flask=flask_app.test_client(),
        fastapi=TestClient(fastapi_app),
        tokens={
            "editor": sessions.create(Identity(id="1", username="editor")),
            "viewer": sessions.create(Identity(id="2", username="viewer")),
            "revoked": revoked,
            "invalid": "not-a-real-token",
        },
    )


PARITY_CASES: list[tuple[str, str, Callable[[dict[str, str]], dict[str, str]], str | None]] = [
    ("bearer", "/me", lambda t: bearer(t["editor"]), None),
    ("cookie", "/me", lambda _: {}, "viewer"),
    ("header over cookie", "/me", lambda t: bearer(t["editor"]), "viewer"),
    ("invalid header with cookie", "/me", lambda t: bearer(t["invalid"]), "viewer"),
    ("basic header with cookie", "/me", lambda _: {"Authorization": "Basic Zm9v"}, "viewer"),
    ("empty bearer with cookie", "/me", lambda _: {"Authorization": "Bearer "}, "viewer"),
    ("empty bearer", "/me", lambda _: {"Authorization": "Bearer "}, None),
    ("lowercase scheme", "/me", lambda t: {"Authorization": f"bearer {t['editor']}"}, None),
    ("missing", "/me", lambda _: {}, None),
    ("invalid", "/me", lambda t: bearer(t["invalid"]), None),
    ("revoked", "/me", lambda t: bearer(t["revoked"]), None),
    ("permission allowed", "/posts/edit", lambda t: bearer(t["editor"]), None),
    ("permission denied", "/posts/edit", lambda t: bearer(t["viewer"]), None),
    ("permission without token", "/posts/edit", lambda _: {}, None),
    ("enforce allowed", "/own", lambda t: bearer(t["editor"]), None),
    ("enforce denied", "/own", lambda t: bearer(t["viewer"]), None),
]


@pytest.mark.parametrize(
    ("path", "headers", "cookie"),
    [case[1:] for case in PARITY_CASES],
    ids=[case[0] for case in PARITY_CASES],
)
def test_responses_match_fastapi(
    pair: Pair,
    path: str,
    headers: Callable[[dict[str, str]], dict[str, str]],
    cookie: str | None,
) -> None:
    if cookie is not None:
        pair.flask.set_cookie(COOKIE_NAME, pair.tokens[cookie])
        pair.fastapi.cookies.set(COOKIE_NAME, pair.tokens[cookie])

    flask_response = pair.flask.get(path, headers=headers(pair.tokens))
    fastapi_response = pair.fastapi.get(path, headers=headers(pair.tokens))

    assert flask_response.status_code == fastapi_response.status_code
    assert flask_response.get_json() == fastapi_response.json()
    assert flask_response.headers.get("WWW-Authenticate") == fastapi_response.headers.get(
        "WWW-Authenticate",
    )


# Bearer-only mode


def test_cookie_is_ignored_when_use_cookie_is_false() -> None:
    bearer_only = _build_app(use_cookie=False)
    bearer_only.client.set_cookie(COOKIE_NAME, bearer_only.editor_token)

    assert_not_authenticated(bearer_only, "/me")


def test_bearer_header_works_when_use_cookie_is_false() -> None:
    bearer_only = _build_app(use_cookie=False)

    response = bearer_only.client.get("/me", headers=bearer(bearer_only.editor_token))

    assert response.status_code == 200


# Default cookie name


def _default_cookie_app() -> tuple[FlaskClient, SessionManager]:
    sessions = SessionManager(store=InMemorySessionStore(), validity=timedelta(hours=1))
    flask_app = Flask(__name__)
    flask_app.secret_key = "test-secret"
    masoon = MasoonFlask(sessions, use_cookie=True, app=flask_app)

    @flask_app.get("/me")
    @masoon.login_required
    def me() -> dict[str, str]:
        return {"id": masoon.current_identity.id}

    @flask_app.get("/remember")
    def remember() -> dict[str, str]:
        session["theme"] = "dark"
        return {"theme": session["theme"]}

    return flask_app.test_client(), sessions


def test_default_cookie_name_is_masoon_session() -> None:
    sessions = SessionManager(store=InMemorySessionStore(), validity=timedelta(hours=1))

    assert MasoonFlask(sessions).cookie_name == DEFAULT_COOKIE_NAME


def test_default_cookie_name_authenticates() -> None:
    client, sessions = _default_cookie_app()
    client.set_cookie(DEFAULT_COOKIE_NAME, sessions.create(Identity(id="1", username="alice")))

    assert client.get("/me").get_json() == {"id": "1"}


def test_flask_session_does_not_log_users_out() -> None:
    client, sessions = _default_cookie_app()
    client.set_cookie(DEFAULT_COOKIE_NAME, sessions.create(Identity(id="1", username="alice")))

    assert client.get("/remember").status_code == 200
    response = client.get("/me")

    assert response.status_code == 200
    assert response.get_json() == {"id": "1"}


def test_cookie_name_of_flask_session_is_rejected() -> None:
    sessions = SessionManager(store=InMemorySessionStore(), validity=timedelta(hours=1))
    flask_app = Flask(__name__)

    with pytest.raises(ValueError, match="SESSION_COOKIE_NAME"):
        MasoonFlask(sessions, cookie_name="session", use_cookie=True, app=flask_app)

    with pytest.raises(ValueError, match="SESSION_COOKIE_NAME"):
        MasoonFlask(sessions, cookie_name="session", use_cookie=True).init_app(flask_app)


def test_custom_flask_session_cookie_name_is_rejected() -> None:
    sessions = SessionManager(store=InMemorySessionStore(), validity=timedelta(hours=1))
    flask_app = Flask(__name__)
    flask_app.config["SESSION_COOKIE_NAME"] = "app_session"

    with pytest.raises(ValueError, match="SESSION_COOKIE_NAME"):
        MasoonFlask(sessions, cookie_name="app_session", use_cookie=True, app=flask_app)


def test_cookie_name_of_flask_session_is_allowed_without_cookies() -> None:
    sessions = SessionManager(store=InMemorySessionStore(), validity=timedelta(hours=1))

    MasoonFlask(sessions, cookie_name="session", use_cookie=False, app=Flask(__name__))


@pytest.mark.parametrize(("cookie_name", "error"), [("", ValueError), (None, TypeError)])
def test_invalid_cookie_name_is_rejected(cookie_name: object, error: type[Exception]) -> None:
    sessions = SessionManager(store=InMemorySessionStore(), validity=timedelta(hours=1))

    with pytest.raises(error, match="cookie_name"):
        MasoonFlask(sessions, cookie_name=cookie_name)  # ty: ignore[invalid-argument-type]


# Cookies are off by default


def test_cookie_is_ignored_by_default() -> None:
    sessions = SessionManager(store=InMemorySessionStore(), validity=timedelta(hours=1))
    flask_app = Flask(__name__)
    masoon = MasoonFlask(sessions, app=flask_app)

    @flask_app.post("/transfer")
    @masoon.login_required
    def transfer() -> dict[str, str]:
        return {"by": masoon.current_identity.id}

    token = sessions.create(Identity(id="1", username="alice"))
    client = flask_app.test_client()
    client.set_cookie(DEFAULT_COOKIE_NAME, token)

    response = client.post("/transfer", headers={"Origin": "https://evil.example"})

    assert response.status_code == 401
    assert response.get_json() == {"detail": "Not authenticated"}
    assert client.post("/transfer", headers=bearer(token)).get_json() == {"by": "1"}


def test_default_cookie_name_is_allowed_when_cookies_are_off() -> None:
    sessions = SessionManager(store=InMemorySessionStore(), validity=timedelta(hours=1))

    masoon = MasoonFlask(sessions, cookie_name="session", app=Flask(__name__))

    assert masoon.cookie_name == "session"
