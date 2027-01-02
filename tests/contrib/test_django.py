import contextlib
import importlib
import json
import sys
import threading
from collections.abc import Callable, Generator, Iterator
from dataclasses import dataclass
from datetime import timedelta
from typing import Any

import django
import pytest
from asgiref.sync import async_to_sync
from django.conf import settings

if not settings.configured:
    settings.configure(
        DEBUG=False,
        SECRET_KEY="masoon-tests-only",
        ALLOWED_HOSTS=["*"],
        ROOT_URLCONF="tests.contrib.test_django",
        MIDDLEWARE=[
            "django.middleware.csrf.CsrfViewMiddleware",
            "masoon.contrib.django.MasoonMiddleware",
        ],
    )
    django.setup()

from django.http import HttpRequest, HttpResponse, JsonResponse
from django.test import AsyncClient, Client, override_settings
from django.urls import URLPattern, path
from django.utils.decorators import method_decorator
from django.views import View
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient
from flask import Flask

from masoon import (
    AsyncSessionManager,
    Authorizer,
    Identity,
    InMemorySessionStore,
    SessionManager,
    UserAlreadyExistsError,
    enforce,
)
from masoon.contrib.django import MasoonDjango, MasoonMiddleware
from masoon.contrib.fastapi import MasoonFastAPI
from masoon.contrib.flask import MasoonFlask
from tests.contrib.helpers import (
    COOKIE_NAME,
    DEFAULT_COOKIE_NAME,
    FORBIDDEN,
    MODES,
    NOT_AUTHENTICATED,
    Sessions,
    bearer,
    build_authorizer,
    build_session_manager,
    create_session,
    revoke_session,
)
from tests.fakes import FakeTime

# Required by ROOT_URLCONF. Each test installs its own URL patterns.
urlpatterns: list[URLPattern] = []


def _sync_views(masoon: MasoonDjango, sessions: Sessions) -> list[URLPattern]:  # noqa: C901
    @masoon.login_required
    def me(request: HttpRequest) -> HttpResponse:
        return JsonResponse({"id": masoon.current_identity(request).id})

    @masoon.login_required
    def token(request: HttpRequest) -> HttpResponse:
        return JsonResponse({"token": masoon.current_token(request)})

    @masoon.require_permission("posts:edit")
    def edit(request: HttpRequest) -> HttpResponse:
        return JsonResponse({"id": masoon.current_identity(request).id})

    @masoon.require_permission("posts:delete")
    def delete(_request: HttpRequest) -> HttpResponse:
        return JsonResponse({})

    @masoon.require_permission("posts:edit")
    def post(request: HttpRequest, post_id: int) -> HttpResponse:
        return JsonResponse({"id": masoon.current_identity(request).id, "post_id": post_id})

    @masoon.require_permission("posts:edit")
    @masoon.login_required
    def both(request: HttpRequest) -> HttpResponse:
        identity = masoon.current_identity(request)
        return JsonResponse({"id": identity.id, "token": masoon.current_token(request)})

    @masoon.login_required
    def logout(request: HttpRequest) -> HttpResponse:
        revoke_session(sessions, masoon.current_token(request))
        response = HttpResponse(status=204)
        response.delete_cookie(masoon.cookie_name)
        return response

    @masoon.login_required
    def denied(request: HttpRequest) -> HttpResponse:
        enforce(lambda _identity, _resource: False, masoon.current_identity(request), None)
        return JsonResponse({})

    def validate(_request: HttpRequest) -> HttpResponse:
        sync_sessions = sessions
        assert isinstance(sync_sessions, SessionManager)
        sync_sessions.validate("not-a-real-token")
        return JsonResponse({})

    def broken(_request: HttpRequest) -> HttpResponse:
        username = "apple"
        raise UserAlreadyExistsError(username)

    def unprotected(request: HttpRequest) -> HttpResponse:
        return JsonResponse({"id": masoon.current_identity(request).id})

    return [
        path("me", me),
        path("token", token),
        path("posts/edit", edit),
        path("posts/delete", delete),
        path("posts/<int:post_id>", post),
        path("both", both),
        path("logout", logout),
        path("denied", denied),
        path("validate", validate),
        path("broken", broken),
        path("unprotected", unprotected),
    ]


def _async_views(masoon: MasoonDjango, sessions: Sessions) -> list[URLPattern]:  # noqa: C901
    @masoon.login_required
    async def me(request: HttpRequest) -> HttpResponse:
        return JsonResponse({"id": masoon.current_identity(request).id})

    @masoon.login_required
    async def token(request: HttpRequest) -> HttpResponse:
        return JsonResponse({"token": masoon.current_token(request)})

    @masoon.require_permission("posts:edit")
    async def edit(request: HttpRequest) -> HttpResponse:
        return JsonResponse({"id": masoon.current_identity(request).id})

    @masoon.require_permission("posts:delete")
    async def delete(_request: HttpRequest) -> HttpResponse:
        return JsonResponse({})

    @masoon.require_permission("posts:edit")
    async def post(request: HttpRequest, post_id: int) -> HttpResponse:
        return JsonResponse({"id": masoon.current_identity(request).id, "post_id": post_id})

    @masoon.require_permission("posts:edit")
    @masoon.login_required
    async def both(request: HttpRequest) -> HttpResponse:
        identity = masoon.current_identity(request)
        return JsonResponse({"id": identity.id, "token": masoon.current_token(request)})

    @masoon.login_required
    async def logout(request: HttpRequest) -> HttpResponse:
        token = masoon.current_token(request)
        if isinstance(sessions, AsyncSessionManager):
            await sessions.revoke(token)
        else:
            sessions.revoke(token)
        response = HttpResponse(status=204)
        response.delete_cookie(masoon.cookie_name)
        return response

    @masoon.login_required
    async def denied(request: HttpRequest) -> HttpResponse:
        enforce(lambda _identity, _resource: False, masoon.current_identity(request), None)
        return JsonResponse({})

    async def validate(_request: HttpRequest) -> HttpResponse:
        if isinstance(sessions, AsyncSessionManager):
            await sessions.validate("not-a-real-token")
        else:
            sessions.validate("not-a-real-token")
        return JsonResponse({})

    async def broken(_request: HttpRequest) -> HttpResponse:
        username = "apple"
        raise UserAlreadyExistsError(username)

    async def unprotected(request: HttpRequest) -> HttpResponse:
        return JsonResponse({"id": masoon.current_identity(request).id})

    return [
        path("me", me),
        path("token", token),
        path("posts/edit", edit),
        path("posts/delete", delete),
        path("posts/<int:post_id>", post),
        path("both", both),
        path("logout", logout),
        path("denied", denied),
        path("validate", validate),
        path("broken", broken),
        path("unprotected", unprotected),
    ]


class _URLConf:
    """A URL configuration object, used in place of a urls.py module."""

    def __init__(self, patterns: list[URLPattern]) -> None:
        self.urlpatterns = patterns


def _urlconf(patterns: list[URLPattern]) -> _URLConf:
    return _URLConf(patterns)


def body(response: HttpResponse) -> Any:  # noqa: ANN401
    return json.loads(response.content)


@dataclass(frozen=True)
class App:
    mode: str
    masoon: MasoonDjango
    sessions: Sessions
    clock: FakeTime
    client: Client
    editor_token: str
    viewer_token: str


@contextlib.contextmanager
def _build_app(
    view_mode: str,
    session_mode: str,
    authorizer_mode: str,
    *,
    use_cookie: bool = True,
) -> Generator[App]:
    clock = FakeTime()
    sessions = build_session_manager(session_mode, clock)
    masoon = MasoonDjango(
        sessions,
        build_authorizer(authorizer_mode),
        cookie_name=COOKIE_NAME,
        use_cookie=use_cookie,
    )
    views = _async_views if view_mode == "async" else _sync_views

    with override_settings(ROOT_URLCONF=_urlconf(views(masoon, sessions))):
        yield App(
            mode=view_mode,
            masoon=masoon,
            sessions=sessions,
            clock=clock,
            client=Client(raise_request_exception=False),
            editor_token=create_session(sessions, Identity(id="1", username="apple")),
            viewer_token=create_session(sessions, Identity(id="2", username="banana")),
        )


@pytest.fixture(params=MODES)
def app(request: pytest.FixtureRequest) -> Iterator[App]:
    mode = request.param
    with _build_app(mode, mode, mode) as built:
        yield built


def assert_not_authenticated(response: HttpResponse) -> None:
    assert response.status_code == 401
    assert body(response) == NOT_AUTHENTICATED
    assert response.headers["WWW-Authenticate"] == "Bearer"


# Reading the token


def test_bearer_token_authenticates(app: App) -> None:
    response = app.client.get("/me", headers=bearer(app.editor_token))

    assert response.status_code == 200
    assert body(response) == {"id": "1"}


def test_cookie_token_authenticates(app: App) -> None:
    app.client.cookies[COOKIE_NAME] = app.editor_token

    response = app.client.get("/me")

    assert response.status_code == 200
    assert body(response) == {"id": "1"}


def test_bearer_header_takes_priority_over_cookie(app: App) -> None:
    app.client.cookies[COOKIE_NAME] = app.viewer_token

    response = app.client.get("/me", headers=bearer(app.editor_token))

    assert body(response) == {"id": "1"}


def test_invalid_bearer_header_does_not_fall_back_to_cookie(app: App) -> None:
    app.client.cookies[COOKIE_NAME] = app.editor_token

    response = app.client.get("/me", headers=bearer("not-a-real-token"))

    assert_not_authenticated(response)


def test_non_bearer_header_falls_back_to_cookie(app: App) -> None:
    app.client.cookies[COOKIE_NAME] = app.viewer_token

    response = app.client.get("/me", headers={"Authorization": "Basic Zm9vOmJhcg=="})

    assert body(response) == {"id": "2"}


def test_whitespace_around_bearer_token_is_ignored(app: App) -> None:
    response = app.client.get("/me", headers={"Authorization": f"Bearer  {app.editor_token}  "})

    assert body(response) == {"id": "1"}


def test_bearer_scheme_is_case_insensitive(app: App) -> None:
    response = app.client.get("/me", headers={"Authorization": f"bearer {app.editor_token}"})

    assert response.status_code == 200


# Authentication failures


def test_missing_token_returns_401(app: App) -> None:
    assert_not_authenticated(app.client.get("/me"))


def test_invalid_token_returns_401(app: App) -> None:
    assert_not_authenticated(app.client.get("/me", headers=bearer("not-a-real-token")))


def test_empty_cookie_returns_401(app: App) -> None:
    app.client.cookies[COOKIE_NAME] = ""

    assert_not_authenticated(app.client.get("/me"))


def test_expired_token_returns_401(app: App) -> None:
    app.clock.now += timedelta(hours=1)

    assert_not_authenticated(app.client.get("/me", headers=bearer(app.editor_token)))


def test_token_is_valid_until_it_expires(app: App) -> None:
    app.clock.now += timedelta(hours=1) - timedelta(seconds=1)

    assert app.client.get("/me", headers=bearer(app.editor_token)).status_code == 200


def test_revoked_token_returns_401(app: App) -> None:
    revoke_session(app.sessions, app.editor_token)

    assert_not_authenticated(app.client.get("/me", headers=bearer(app.editor_token)))


def test_every_authentication_failure_looks_the_same(app: App) -> None:
    revoke_session(app.sessions, app.viewer_token)
    responses = [
        app.client.get("/me"),
        app.client.get("/me", headers=bearer("not-a-real-token")),
        app.client.get("/me", headers=bearer(app.viewer_token)),
        app.client.get("/posts/edit"),
    ]

    for response in responses:
        assert_not_authenticated(response)
    assert len({response.content for response in responses}) == 1


# Permissions


def test_user_with_permission_is_allowed(app: App) -> None:
    response = app.client.get("/posts/edit", headers=bearer(app.editor_token))

    assert response.status_code == 200
    assert body(response) == {"id": "1"}


def test_user_without_permission_gets_403(app: App) -> None:
    response = app.client.get("/posts/edit", headers=bearer(app.viewer_token))

    assert response.status_code == 403
    assert body(response) == FORBIDDEN


def test_403_does_not_reveal_the_permission(app: App) -> None:
    response = app.client.get("/posts/delete", headers=bearer(app.editor_token))

    assert response.status_code == 403
    assert b"posts:delete" not in response.content


def test_permission_view_without_token_returns_401(app: App) -> None:
    assert_not_authenticated(app.client.get("/posts/edit"))


def test_url_arguments_are_passed_to_the_view(app: App) -> None:
    response = app.client.get("/posts/7", headers=bearer(app.editor_token))

    assert body(response) == {"id": "1", "post_id": 7}


def test_require_permission_without_authorizer_fails_at_setup() -> None:
    masoon = MasoonDjango(build_session_manager("sync", FakeTime()))

    with pytest.raises(ValueError, match="needs an Authorizer"):
        masoon.require_permission("posts:edit")


# Errors raised inside views


def test_enforce_in_view_returns_403(app: App) -> None:
    response = app.client.get("/denied", headers=bearer(app.editor_token))

    assert response.status_code == 403
    assert body(response) == FORBIDDEN


def test_invalid_session_in_view_returns_401(app: App) -> None:
    assert_not_authenticated(app.client.get("/validate"))


def test_other_errors_are_not_handled(app: App) -> None:
    assert app.client.get("/broken").status_code == 500


def test_errors_inside_views_need_the_middleware(app: App) -> None:
    with override_settings(MIDDLEWARE=[]):
        client = Client(raise_request_exception=False)
        denied = client.get("/denied", headers=bearer(app.editor_token))
        invalid = client.get("/validate")

    assert denied.status_code == 500
    assert invalid.status_code == 500


@pytest.mark.parametrize(
    ("view_mode", "session_mode", "authorizer_mode"),
    [
        ("sync", "sync", "sync"),
        ("async", "sync", "sync"),
        ("async", "async", "async"),
        ("async", "sync", "async"),
        ("async", "async", "sync"),
    ],
)
def test_decorators_work_without_the_middleware(
    view_mode: str,
    session_mode: str,
    authorizer_mode: str,
) -> None:
    with _build_app(view_mode, session_mode, authorizer_mode) as app:
        revoked = create_session(app.sessions, Identity(id="1", username="apple"))
        revoke_session(app.sessions, revoked)

        with override_settings(MIDDLEWARE=[]):
            client = Client(raise_request_exception=False)
            missing = client.get("/me")
            invalid = client.get("/me", headers=bearer("not-a-real-token"))
            revoked_response = client.get("/me", headers=bearer(revoked))
            invalid_on_permission_view = client.get(
                "/posts/edit",
                headers=bearer("not-a-real-token"),
            )
            forbidden = client.get("/posts/edit", headers=bearer(app.viewer_token))
            allowed = client.get("/posts/edit", headers=bearer(app.editor_token))

            app.clock.now += timedelta(hours=2)
            expired = client.get("/me", headers=bearer(app.editor_token))

    for response in (missing, invalid, revoked_response, invalid_on_permission_view, expired):
        assert_not_authenticated(response)
    assert forbidden.status_code == 403
    assert body(forbidden) == FORBIDDEN
    assert allowed.status_code == 200


def test_middleware_ignores_other_exceptions() -> None:
    middleware = MasoonMiddleware(lambda _request: HttpResponse())

    assert middleware.process_exception(HttpRequest(), RuntimeError("boom")) is None


# Validating once, current identity and token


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

    response = app.client.get("/both", headers=bearer(app.editor_token))

    assert body(response) == {"id": "1", "token": app.editor_token}
    assert calls == [app.editor_token]


def test_current_token_from_bearer_header(app: App) -> None:
    response = app.client.get("/token", headers=bearer(app.editor_token))

    assert body(response) == {"token": app.editor_token}


def test_current_token_from_cookie(app: App) -> None:
    app.client.cookies[COOKIE_NAME] = app.editor_token

    assert body(app.client.get("/token")) == {"token": app.editor_token}


def test_logout_revokes_the_session_and_clears_the_cookie(app: App) -> None:
    app.client.cookies[COOKIE_NAME] = app.editor_token

    response = app.client.post("/logout")

    assert response.status_code == 204
    assert response.cookies[COOKIE_NAME].value == ""
    assert_not_authenticated(app.client.get("/me", headers=bearer(app.editor_token)))


def test_current_identity_in_unprotected_view_raises(app: App) -> None:
    assert app.client.get("/unprotected").status_code == 500

    with pytest.raises(RuntimeError, match="login_required or require_permission"):
        app.masoon.current_identity(HttpRequest())
    with pytest.raises(RuntimeError, match="login_required or require_permission"):
        app.masoon.current_token(HttpRequest())


def test_protected_views_keep_their_names(app: App) -> None:
    def view(_request: HttpRequest) -> HttpResponse:
        """Return nothing."""
        return HttpResponse()

    if app.mode == "async":

        async def async_view(_request: HttpRequest) -> HttpResponse:
            """Return nothing."""
            return HttpResponse()

        protected: Callable[..., Any] = app.masoon.login_required(async_view)
        assert getattr(protected, "__name__", None) == "async_view"
    else:
        protected = app.masoon.login_required(view)
        assert getattr(protected, "__name__", None) == "view"
    assert protected.__doc__ == "Return nothing."


def test_cookie_name_is_exposed(app: App) -> None:
    assert app.masoon.cookie_name == COOKIE_NAME


# Sync and async combinations


@pytest.mark.parametrize("session_mode", MODES)
@pytest.mark.parametrize("authorizer_mode", MODES)
def test_async_views_work_with_every_combination(session_mode: str, authorizer_mode: str) -> None:
    with _build_app("async", session_mode, authorizer_mode) as app:
        allowed = app.client.get("/posts/edit", headers=bearer(app.editor_token))
        forbidden = app.client.get("/posts/edit", headers=bearer(app.viewer_token))
        fake = app.client.get("/me", headers=bearer("not-a-real-token"))

        assert allowed.status_code == 200
        assert forbidden.status_code == 403
        assert_not_authenticated(fake)


def test_async_client_with_async_managers() -> None:
    with _build_app("async", "async", "async") as app:

        async def requests() -> tuple[HttpResponse, HttpResponse]:
            client = AsyncClient()
            allowed = await client.get("/posts/edit", headers=bearer(app.editor_token))
            fake = await client.get("/posts/edit", headers=bearer("not-a-real-token"))
            return allowed, fake

        allowed, fake = async_to_sync(requests)()

        assert allowed.status_code == 200
        assert_not_authenticated(fake)


def test_sync_managers_run_outside_the_event_loop_in_async_views(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with _build_app("async", "sync", "sync") as app:
        sessions = app.sessions
        assert isinstance(sessions, SessionManager)
        validate = sessions.validate
        threads: list[int] = []

        def recording_validate(token: str) -> Identity:
            threads.append(threading.get_ident())
            return validate(token)

        monkeypatch.setattr(sessions, "validate", recording_validate)

        async def request_in_event_loop() -> int:
            await AsyncClient().get("/me", headers=bearer(app.editor_token))
            return threading.get_ident()

        loop_thread = async_to_sync(request_in_event_loop)()

        assert threads
        assert loop_thread not in threads


def test_sync_view_with_async_session_manager_fails_at_setup() -> None:
    masoon = MasoonDjango(build_session_manager("async", FakeTime()))

    def view(_request: HttpRequest) -> HttpResponse:
        return HttpResponse()

    with pytest.raises(TypeError, match="synchronous"):
        masoon.login_required(view)


def test_sync_view_with_async_authorizer_fails_at_setup() -> None:
    masoon = MasoonDjango(build_session_manager("sync", FakeTime()), build_authorizer("async"))

    def view(_request: HttpRequest) -> HttpResponse:
        return HttpResponse()

    assert masoon.login_required(view) is not None
    with pytest.raises(TypeError, match="synchronous"):
        masoon.require_permission("posts:edit")(view)


# CSRF


def test_csrf_still_protects_cookie_authenticated_posts(app: App) -> None:
    client = Client(enforce_csrf_checks=True)
    client.cookies[COOKIE_NAME] = app.editor_token

    response = client.post("/logout")

    assert response.status_code == 403
    assert app.client.get("/me", headers=bearer(app.editor_token)).status_code == 200


# Importing without Django


def test_import_works_without_django(monkeypatch: pytest.MonkeyPatch) -> None:
    for module_name in list(sys.modules):
        if module_name == "django" or module_name.startswith("django."):
            monkeypatch.setitem(sys.modules, module_name, None)
        elif module_name == "masoon" or module_name.startswith("masoon."):
            monkeypatch.delitem(sys.modules, module_name)

    package = importlib.import_module("masoon")

    assert package.SessionManager is not None
    with pytest.raises(ImportError):
        importlib.import_module("masoon.contrib.django")


# Same responses as the Flask and FastAPI integrations


@dataclass(frozen=True)
class Trio:
    django: Client
    flask: Any
    fastapi: TestClient
    tokens: dict[str, str]


@pytest.fixture
def trio() -> Iterator[Trio]:
    sessions = SessionManager(store=InMemorySessionStore(), validity=timedelta(hours=1))
    authorizer = build_authorizer("sync")
    assert isinstance(authorizer, Authorizer)
    tokens = {
        "editor": sessions.create(Identity(id="1", username="apple")),
        "viewer": sessions.create(Identity(id="2", username="banana")),
    }

    django_masoon = MasoonDjango(sessions, authorizer, cookie_name=COOKIE_NAME, use_cookie=True)

    @django_masoon.require_permission("posts:edit")
    def django_edit(request: HttpRequest) -> HttpResponse:
        return JsonResponse({"id": django_masoon.current_identity(request).id})

    flask_app = Flask(__name__)
    flask_masoon = MasoonFlask(
        sessions, authorizer, cookie_name=COOKIE_NAME, use_cookie=True, app=flask_app
    )

    @flask_app.get("/posts/edit")
    @flask_masoon.require_permission("posts:edit")
    def flask_edit() -> dict[str, str]:
        return {"id": flask_masoon.current_identity.id}

    fastapi_app = FastAPI()
    fastapi_masoon = MasoonFastAPI(sessions, authorizer, cookie_name=COOKIE_NAME, use_cookie=True)

    @fastapi_app.get("/posts/edit")
    def fastapi_edit(
        identity: Identity = Depends(fastapi_masoon.require_permission("posts:edit")),  # noqa: B008, FAST002
    ) -> dict[str, str]:
        return {"id": identity.id}

    with override_settings(ROOT_URLCONF=_urlconf([path("posts/edit", django_edit)])):
        yield Trio(
            django=Client(),
            flask=flask_app.test_client(),
            fastapi=TestClient(fastapi_app),
            tokens=tokens,
        )


@pytest.mark.parametrize(
    ("headers", "cookie"),
    [
        (lambda tokens: bearer(tokens["editor"]), None),
        (lambda tokens: bearer(tokens["viewer"]), None),
        (lambda _tokens: {}, None),
        (lambda _tokens: bearer("not-a-real-token"), None),
        (lambda _tokens: {"Authorization": "Bearer "}, None),
        (lambda _tokens: {"Authorization": "Basic Zm9vOmJhcg=="}, "editor"),
        (lambda _tokens: bearer("not-a-real-token"), "editor"),
    ],
)
def test_responses_match_flask_and_fastapi(
    trio: Trio,
    headers: Callable[[dict[str, str]], dict[str, str]],
    cookie: str | None,
) -> None:
    if cookie is not None:
        trio.django.cookies[COOKIE_NAME] = trio.tokens[cookie]
        trio.flask.set_cookie(COOKIE_NAME, trio.tokens[cookie])
        trio.fastapi.cookies.set(COOKIE_NAME, trio.tokens[cookie])

    django_response = trio.django.get("/posts/edit", headers=headers(trio.tokens))
    flask_response = trio.flask.get("/posts/edit", headers=headers(trio.tokens))
    fastapi_response = trio.fastapi.get("/posts/edit", headers=headers(trio.tokens))

    assert django_response.status_code == flask_response.status_code
    assert django_response.status_code == fastapi_response.status_code
    assert body(django_response) == flask_response.get_json() == fastapi_response.json()
    assert (
        django_response.headers.get("WWW-Authenticate")
        == flask_response.headers.get("WWW-Authenticate")
        == fastapi_response.headers.get("WWW-Authenticate")
    )


def test_sync_authorizer_runs_outside_the_event_loop_in_async_views(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with _build_app("async", "sync", "sync") as app:
        require = Authorizer.require
        threads: list[int] = []

        def recording_require(self: Authorizer, identity: Identity, permission: str) -> None:
            threads.append(threading.get_ident())
            require(self, identity, permission)

        monkeypatch.setattr(Authorizer, "require", recording_require)

        async def request_in_event_loop() -> int:
            await AsyncClient().get("/posts/edit", headers=bearer(app.editor_token))
            return threading.get_ident()

        loop_thread = async_to_sync(request_in_event_loop)()

        assert threads
        assert loop_thread not in threads


# Bearer-only mode


@pytest.mark.parametrize("mode", MODES)
def test_cookie_is_ignored_when_use_cookie_is_false(mode: str) -> None:
    with _build_app(mode, mode, mode, use_cookie=False) as app:
        app.client.cookies[COOKIE_NAME] = app.editor_token

        assert_not_authenticated(app.client.get("/me"))


@pytest.mark.parametrize("mode", MODES)
def test_bearer_header_works_when_use_cookie_is_false(mode: str) -> None:
    with _build_app(mode, mode, mode, use_cookie=False) as app:
        response = app.client.get("/me", headers=bearer(app.editor_token))

        assert response.status_code == 200


# Default cookie name


def test_default_cookie_name_is_masoon_session() -> None:
    sessions = SessionManager(store=InMemorySessionStore(), validity=timedelta(hours=1))

    assert MasoonDjango(sessions).cookie_name == DEFAULT_COOKIE_NAME


@pytest.mark.parametrize("cookie_name", ["sessionid", "csrftoken"])
def test_cookie_names_of_django_are_rejected(cookie_name: str) -> None:
    sessions = SessionManager(store=InMemorySessionStore(), validity=timedelta(hours=1))

    with pytest.raises(ValueError, match="COOKIE_NAME"):
        MasoonDjango(sessions, cookie_name=cookie_name, use_cookie=True)


@pytest.mark.parametrize("cookie_name", ["sessionid", "csrftoken"])
def test_cookie_names_of_django_are_allowed_without_cookies(cookie_name: str) -> None:
    sessions = SessionManager(store=InMemorySessionStore(), validity=timedelta(hours=1))

    MasoonDjango(sessions, cookie_name=cookie_name, use_cookie=False)


@pytest.mark.parametrize(("cookie_name", "error"), [("", ValueError), (None, TypeError)])
def test_invalid_cookie_name_is_rejected(cookie_name: object, error: type[Exception]) -> None:
    sessions = SessionManager(store=InMemorySessionStore(), validity=timedelta(hours=1))

    with pytest.raises(error, match="cookie_name"):
        MasoonDjango(sessions, cookie_name=cookie_name)  # ty: ignore[invalid-argument-type]


# Cookies are off by default


def test_cookie_is_ignored_by_default() -> None:
    sessions = SessionManager(store=InMemorySessionStore(), validity=timedelta(hours=1))
    masoon = MasoonDjango(sessions, build_authorizer("sync"))
    token = sessions.create(Identity(id="1", username="alice"))

    with override_settings(ROOT_URLCONF=_urlconf(_sync_views(masoon, sessions))):
        client = Client()
        client.cookies[DEFAULT_COOKIE_NAME] = token

        response = client.get("/me")
        with_bearer = client.get("/me", headers=bearer(token))

    assert response.status_code == 401
    assert response.json() == {"detail": "Not authenticated"}
    assert with_bearer.json() == {"id": "1"}


# Class-based views

type _Decorator = Callable[[Callable[..., Any]], Any]


def _class_based_views(masoon: MasoonDjango, mode: str, *, wrap: bool) -> list[URLPattern]:
    """Return a class-based view whose methods are protected, with or without method_decorator."""

    def protect(decorator: _Decorator) -> _Decorator:
        return method_decorator(decorator) if wrap else decorator

    login_required = protect(masoon.login_required)
    can_edit = protect(masoon.require_permission("posts:edit"))

    if mode == "async":

        class AsyncProfileView(View):
            @login_required
            async def get(self, request: HttpRequest) -> HttpResponse:
                return JsonResponse({"id": masoon.current_identity(request).id})

            @can_edit
            async def post(self, request: HttpRequest) -> HttpResponse:
                return JsonResponse({"edited": masoon.current_identity(request).id})

        return [path("profile", AsyncProfileView.as_view())]

    class ProfileView(View):
        @login_required
        def get(self, request: HttpRequest) -> HttpResponse:
            return JsonResponse({"id": masoon.current_identity(request).id})

        @can_edit
        def post(self, request: HttpRequest) -> HttpResponse:
            return JsonResponse({"edited": masoon.current_identity(request).id})

    return [path("profile", ProfileView.as_view())]


@contextlib.contextmanager
def _class_based_app(mode: str, *, wrap: bool) -> Generator[App]:
    clock = FakeTime()
    sessions = build_session_manager(mode, clock)
    masoon = MasoonDjango(sessions, build_authorizer(mode))

    with override_settings(ROOT_URLCONF=_urlconf(_class_based_views(masoon, mode, wrap=wrap))):
        yield App(
            mode=mode,
            masoon=masoon,
            sessions=sessions,
            clock=clock,
            client=Client(),
            editor_token=create_session(sessions, Identity(id="1", username="apple")),
            viewer_token=create_session(sessions, Identity(id="2", username="banana")),
        )


@pytest.mark.parametrize("mode", MODES)
def test_method_decorator_protects_class_based_views(mode: str) -> None:
    with _class_based_app(mode, wrap=True) as app:
        assert_not_authenticated(app.client.get("/profile"))
        assert body(app.client.get("/profile", headers=bearer(app.viewer_token))) == {"id": "2"}

        assert_not_authenticated(app.client.post("/profile"))
        forbidden = app.client.post("/profile", headers=bearer(app.viewer_token))
        allowed = app.client.post("/profile", headers=bearer(app.editor_token))

    assert forbidden.status_code == 403
    assert body(forbidden) == FORBIDDEN
    assert body(allowed) == {"edited": "1"}


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("method", ["get", "post"])
def test_decorator_without_method_decorator_raises_a_clear_error(mode: str, method: str) -> None:
    with _class_based_app(mode, wrap=False) as app:
        send = getattr(app.client, method)

        with pytest.raises(TypeError, match=r"class-based view.*method_decorator"):
            send("/profile", headers=bearer(app.editor_token))
        # The error does not depend on the token: it is raised before authentication.
        with pytest.raises(TypeError, match=r"class-based view.*method_decorator"):
            send("/profile")


def test_sync_class_based_view_with_async_managers_is_still_rejected() -> None:
    masoon = MasoonDjango(build_session_manager("async", FakeTime()), build_authorizer("async"))

    class ProfileView(View):
        @method_decorator(masoon.login_required)
        def get(self, request: HttpRequest) -> HttpResponse:
            return JsonResponse({"id": masoon.current_identity(request).id})

    with (
        override_settings(ROOT_URLCONF=_urlconf([path("profile", ProfileView.as_view())])),
        pytest.raises(TypeError, match="is synchronous"),
    ):
        Client().get("/profile")


def test_method_decorator_on_dispatch_protects_every_method_of_a_sync_view() -> None:
    sessions = build_session_manager("sync", FakeTime())
    masoon = MasoonDjango(sessions, build_authorizer("sync"))

    @method_decorator(masoon.login_required, name="dispatch")
    class ProfileView(View):
        def get(self, request: HttpRequest) -> HttpResponse:
            return JsonResponse({"id": masoon.current_identity(request).id})

        def delete(self, request: HttpRequest) -> HttpResponse:
            return JsonResponse({"deleted": masoon.current_identity(request).id})

    token = create_session(sessions, Identity(id="1", username="apple"))
    with override_settings(ROOT_URLCONF=_urlconf([path("profile", ProfileView.as_view())])):
        client = Client()

        assert_not_authenticated(client.get("/profile"))
        assert_not_authenticated(client.delete("/profile"))
        assert body(client.get("/profile", headers=bearer(token))) == {"id": "1"}
        assert body(client.delete("/profile", headers=bearer(token))) == {"deleted": "1"}
