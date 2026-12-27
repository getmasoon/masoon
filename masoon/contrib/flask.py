"""Integrate Masoon sessions and authorization with Flask.

Requires the optional ``flask`` extra: ``pip install 'masoon[flask]'``.
"""

import inspect
from collections.abc import Callable
from dataclasses import dataclass
from functools import wraps
from typing import Any, cast

from flask import Flask, Response, abort, g, jsonify, request

from masoon.authn.sessions import AsyncSessionManager, SessionManager
from masoon.authz.rbac import AsyncAuthorizer, Authorizer
from masoon.contrib._http import (
    DEFAULT_COOKIE_NAME,
    FORBIDDEN,
    NOT_AUTHENTICATED,
    ErrorResponse,
    bearer_token,
    check_cookie_name,
)
from masoon.errors import InvalidSessionError, PermissionDeniedError
from masoon.types import Identity

_EXTENSION_NAME = "masoon"


@dataclass(frozen=True, slots=True)
class _Session:
    """Hold the validated session token and identity of a request."""

    token: str
    identity: Identity


def _json_response(response: ErrorResponse) -> Response:
    """Return a Flask JSON response for the given error response."""
    flask_response = jsonify(response.body)
    flask_response.status_code = response.status_code
    flask_response.headers.update(response.headers)
    return flask_response


class MasoonFlask:
    """Protect Flask views with Masoon sessions and authorization.

    Create one instance for your application, register it with ``init_app``, and
    decorate your views:

    - ``login_required`` responds with 401 unless the request has a valid session
      token.
    - ``require_permission(permission)`` also responds with 403 unless the user has
      the permission.

    Inside a protected view, ``current_identity`` and ``current_token`` give the
    identity and the session token of the request.

    The session token is read from the ``Authorization: Bearer <token>`` header. With
    ``use_cookie=True``, it is also read from a cookie when there is no bearer header.
    The token is validated only once per request. Responses are the same as those of the FastAPI
    integration.

    Only the synchronous ``SessionManager`` and ``Authorizer`` are supported. Flask runs
    each ``async`` view in its own event loop, which does not work with async database
    connections.
    """

    def __init__(
        self,
        sessions: SessionManager,
        authorizer: Authorizer | None = None,
        *,
        cookie_name: str = DEFAULT_COOKIE_NAME,
        use_cookie: bool = False,
        app: Flask | None = None,
    ) -> None:
        """Initialize the integration.

        Args:
            sessions: The session manager used to validate session tokens.
            authorizer: The authorizer used by ``require_permission``. Only needed if
                your views check permissions.
            cookie_name: The name of the cookie that holds the session token. The
                default, ``masoon_session``, does not clash with the session
                cookies of Flask, Starlette, or Django.
            use_cookie: Whether to also read the session token from the cookie when
                there is no bearer header. Defaults to ``False``, so only the
                ``Authorization: Bearer`` header is accepted. Browsers send cookies
                automatically, even with requests started by other sites, so set it to
                ``True`` only together with protection against cross-site request
                forgery (CSRF): set the cookie with ``SameSite=Lax`` or
                ``SameSite=Strict`` and check the ``Origin`` header of requests that
                change data.
            app: The Flask application. If given, ``init_app`` is called with it.
                Leave it out when you use an application factory, and call
                ``init_app`` later.

        Raises:
            TypeError: If an ``AsyncSessionManager`` or ``AsyncAuthorizer`` is given,
                or ``cookie_name`` is not a string.
            ValueError: If ``cookie_name`` is empty, or it is the name of Flask's own
                session cookie (see ``init_app``).

        """
        check_cookie_name(cookie_name)
        if isinstance(sessions, AsyncSessionManager):
            msg = (
                "MasoonFlask needs a SessionManager, not an AsyncSessionManager. Flask "
                "runs each async view in its own event loop, which does not work with "
                "async database connections."
            )
            raise TypeError(msg)
        if isinstance(authorizer, AsyncAuthorizer):
            msg = "MasoonFlask needs an Authorizer, not an AsyncAuthorizer."
            raise TypeError(msg)

        self._sessions = sessions
        self._authorizer = authorizer
        self._cookie_name = cookie_name
        self._use_cookie = use_cookie
        self._g_key = f"_masoon_session_{id(self)}"

        if app is not None:
            self.init_app(app)

    def init_app(self, app: Flask) -> None:
        """Register the integration with a Flask application.

        Afterwards, a ``PermissionDeniedError`` raised inside a view, for example by
        ``enforce``, returns 403 with ``{"detail": "Forbidden"}``, and an
        ``InvalidSessionError`` raised inside a view, for example when the view calls
        ``SessionManager.validate`` itself, returns 401 with
        ``{"detail": "Not authenticated"}`` and a ``WWW-Authenticate: Bearer`` header.
        Without ``init_app``, Flask returns 500 for both errors.

        Raises:
            ValueError: If cookies are used and ``cookie_name`` is the name of Flask's own
                session cookie (``SESSION_COOKIE_NAME``). Flask would overwrite the token
                whenever the application uses ``flask.session``, logging the user out.

        """
        flask_cookie_name = app.config.get("SESSION_COOKIE_NAME")
        if self._use_cookie and self._cookie_name == flask_cookie_name:
            msg = (
                f"cookie_name {self._cookie_name!r} is the name of Flask's session cookie "
                "(SESSION_COOKIE_NAME). Flask would overwrite the session token. Choose "
                "another cookie_name, such as the default 'masoon_session'."
            )
            raise ValueError(msg)

        app.extensions[_EXTENSION_NAME] = self
        app.register_error_handler(PermissionDeniedError, self._handle_permission_denied)
        app.register_error_handler(InvalidSessionError, self._handle_invalid_session)

    @property
    def cookie_name(self) -> str:
        """Return the name of the cookie that holds the session token."""
        return self._cookie_name

    @property
    def current_identity(self) -> Identity:
        """Return the identity of the user who sent the request.

        Raises:
            RuntimeError: If the view is not protected by ``login_required`` or
                ``require_permission``.

        """
        return self._current_session().identity

    @property
    def current_token(self) -> str:
        """Return the validated session token of the request, for example to log out.

        Raises:
            RuntimeError: If the view is not protected by ``login_required`` or
                ``require_permission``.

        """
        return self._current_session().token

    def login_required[**P, R](self, view: Callable[P, R]) -> Callable[P, R]:
        """Decorate a view so that it requires a valid session token.

        The view responds with 401 if the token is missing, invalid, expired, or
        revoked.
        """
        return self._protect(view, self._authenticate)

    def require_permission[**P, R](
        self,
        permission: str,
    ) -> Callable[[Callable[P, R]], Callable[P, R]]:
        """Return a decorator that requires the user to have a permission.

        The view authenticates the request first, then checks the permission. It
        responds with 401 if the session token is not valid, and with 403 if the user
        does not have the permission.

        Raises:
            ValueError: If no authorizer was given to ``MasoonFlask``. This happens
                when the view is defined, not during a request.

        """
        if self._authorizer is None:
            msg = "require_permission needs an Authorizer. Pass one to MasoonFlask."
            raise ValueError(msg)

        authorizer = self._authorizer

        def check() -> None:
            identity = self._authenticate()
            try:
                authorizer.require(identity, permission)
            except PermissionDeniedError:
                abort(_json_response(FORBIDDEN))

        def decorator(view: Callable[P, R]) -> Callable[P, R]:
            return self._protect(view, check)

        return decorator

    def _protect[**P, R](self, view: Callable[P, R], check: Callable[[], object]) -> Callable[P, R]:
        """Wrap a view so that ``check`` runs before it.

        The wrapper keeps the view's name, so several protected views can be registered
        in one application, and stays ``async`` if the view is ``async``.
        """
        if inspect.iscoroutinefunction(view):
            async_view = cast("Callable[..., Any]", view)

            @wraps(view)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:  # noqa: ANN401
                check()
                return await async_view(*args, **kwargs)

            return cast("Callable[P, R]", async_wrapper)

        @wraps(view)
        def wrapper(*args: P.args, **kwargs: P.kwargs) -> R:
            check()
            return view(*args, **kwargs)

        return wrapper

    def _authenticate(self) -> Identity:
        """Validate the session token of the request once and return its identity.

        Responds with 401 if the token is missing, invalid, expired, or revoked.
        """
        session: _Session | None = g.get(self._g_key)
        if session is not None:
            return session.identity

        token = bearer_token(request.headers.get("Authorization"))
        if token is None and self._use_cookie:
            token = request.cookies.get(self._cookie_name) or None
        if token is None:
            abort(_json_response(NOT_AUTHENTICATED))

        try:
            identity = self._sessions.validate(token)
        except InvalidSessionError:
            abort(_json_response(NOT_AUTHENTICATED))

        setattr(g, self._g_key, _Session(token=token, identity=identity))
        return identity

    def _current_session(self) -> _Session:
        """Return the validated session of the request.

        Raises:
            RuntimeError: If the view is not protected.

        """
        session: _Session | None = g.get(self._g_key)
        if session is None:
            msg = (
                "No validated session for this request. Protect the view with "
                "login_required or require_permission."
            )
            raise RuntimeError(msg)
        return session

    @staticmethod
    def _handle_permission_denied(_error: PermissionDeniedError) -> Response:
        """Return the 403 response used when a permission or policy check fails."""
        return _json_response(FORBIDDEN)

    @staticmethod
    def _handle_invalid_session(_error: InvalidSessionError) -> Response:
        """Return the 401 response used when a session token is not valid."""
        return _json_response(NOT_AUTHENTICATED)
