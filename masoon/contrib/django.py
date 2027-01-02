"""Integrate Masoon sessions and authorization with Django.

Requires the optional ``django`` extra: ``pip install 'masoon[django]'``.
"""

import inspect
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from functools import wraps
from typing import Any, Concatenate, cast

from asgiref.sync import sync_to_async
from django.conf import settings
from django.core.exceptions import ImproperlyConfigured
from django.http import HttpRequest, HttpResponse, JsonResponse
from django.utils.deprecation import MiddlewareMixin
from django.views import View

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

type _View[**P, R] = Callable[Concatenate[HttpRequest, P], R]


@dataclass(frozen=True, slots=True)
class _Session:
    """Hold the validated session token and identity of a request."""

    token: str
    identity: Identity


def _json_response(response: ErrorResponse) -> JsonResponse:
    """Return a Django JSON response for the given error response."""
    return JsonResponse(
        response.body,
        status=response.status_code,
        headers=dict(response.headers),
    )


def _check_not_a_django_cookie(cookie_name: str) -> None:
    """Raise if the cookie name is used by Django's own session or CSRF cookie.

    The check is skipped if Django's settings are not configured yet.

    Raises:
        ValueError: If the name is ``SESSION_COOKIE_NAME`` or ``CSRF_COOKIE_NAME``.

    """
    try:
        django_cookies = {
            "SESSION_COOKIE_NAME": settings.SESSION_COOKIE_NAME,
            "CSRF_COOKIE_NAME": settings.CSRF_COOKIE_NAME,
        }
    except ImproperlyConfigured:
        return
    for setting, name in django_cookies.items():
        if cookie_name == name:
            msg = (
                f"cookie_name {cookie_name!r} is the name of Django's {setting}. Django "
                "would overwrite the session token. Choose another cookie_name, such as "
                "the default 'masoon_session'."
            )
            raise ValueError(msg)


def _check_is_request(request: object, view: object) -> None:
    """Raise a clear error if a decorator was put directly on a class-based view method.

    Django calls such a method with the view instance first, so the wrapper would get
    ``self`` where it expects the request.
    """
    if isinstance(request, View):
        name = getattr(view, "__qualname__", repr(view))
        msg = (
            f"{name} is a method of a class-based view. Masoon's decorators expect the "
            "request as the first argument, so wrap them with Django's method_decorator: "
            "@method_decorator(masoon.login_required)."
        )
        raise TypeError(msg)


def _is_method_decorator_dummy(view: object) -> bool:
    """Return whether ``view`` is the placeholder function of Django's ``method_decorator``.

    ``method_decorator`` applies the decorator once to a synchronous placeholder named
    ``dummy``, only to copy its attributes, and never calls it. It must not be rejected
    as a synchronous view, or ``method_decorator`` would not work with async session
    managers and authorizers.
    """
    return (
        getattr(view, "__module__", None) == "django.utils.decorators"
        and getattr(view, "__qualname__", None) == "_update_method_wrapper.<locals>.dummy"
    )


class MasoonDjango:
    """Protect Django views with Masoon sessions and authorization.

    Create one instance for your project and decorate your views:

    - ``login_required`` responds with 401 unless the request has a valid session
      token.
    - ``require_permission(permission)`` also responds with 403 unless the user has
      the permission.

    Inside a protected view, ``current_identity(request)`` and
    ``current_token(request)`` give the identity and the session token of the request.

    The session token is read from the ``Authorization: Bearer <token>`` header. With
    ``use_cookie=True``, it is also read from a cookie when there is no bearer header.
    The token is validated only once per request. Responses are the same as those of the FastAPI
    and Flask integrations.

    Both the synchronous and the async session managers and authorizers are supported.
    Async views can use either: synchronous managers are called in a worker thread so
    they do not block the event loop. Synchronous views need synchronous managers.
    """

    def __init__(
        self,
        sessions: SessionManager | AsyncSessionManager,
        authorizer: Authorizer | AsyncAuthorizer | None = None,
        *,
        cookie_name: str = DEFAULT_COOKIE_NAME,
        use_cookie: bool = False,
    ) -> None:
        """Initialize the integration.

        Args:
            sessions: The session manager used to validate session tokens, either
                ``SessionManager`` or ``AsyncSessionManager``.
            authorizer: The authorizer used by ``require_permission``, either
                ``Authorizer`` or ``AsyncAuthorizer``. Only needed if your views check
                permissions.
            cookie_name: The name of the cookie that holds the session token. The
                default, ``masoon_session``, does not clash with the session
                cookies of Flask, Starlette, or Django.
            use_cookie: Whether to also read the session token from the cookie when
                there is no bearer header. Defaults to ``False``, so only the
                ``Authorization: Bearer`` header is accepted. Browsers send cookies
                automatically, even with requests started by other sites, so set it to
                ``True`` only together with protection against cross-site request
                forgery (CSRF): keep Django's ``CsrfViewMiddleware`` enabled and do not
                exempt the views from it.

        Raises:
            TypeError: If ``cookie_name`` is not a string.
            ValueError: If ``cookie_name`` is empty, or cookies are used and it is the
                name of Django's session or CSRF cookie.

        """
        check_cookie_name(cookie_name)
        if use_cookie:
            _check_not_a_django_cookie(cookie_name)
        self._sessions = sessions
        self._authorizer = authorizer
        self._cookie_name = cookie_name
        self._use_cookie = use_cookie
        self._request_attr = f"_masoon_session_{id(self)}"

    @property
    def cookie_name(self) -> str:
        """Return the name of the cookie that holds the session token."""
        return self._cookie_name

    def current_identity(self, request: HttpRequest) -> Identity:
        """Return the identity of the user who sent the request.

        Raises:
            RuntimeError: If the view is not protected by ``login_required`` or
                ``require_permission``.

        """
        return self._current_session(request).identity

    def current_token(self, request: HttpRequest) -> str:
        """Return the validated session token of the request, for example to log out.

        Raises:
            RuntimeError: If the view is not protected by ``login_required`` or
                ``require_permission``.

        """
        return self._current_session(request).token

    def login_required[**P, R](self, view: _View[P, R]) -> _View[P, R]:
        """Decorate a view so that it requires a valid session token.

        The view responds with 401 if the token is missing, invalid, expired, or
        revoked.

        To protect a method of a class-based view, wrap the decorator with Django's
        ``method_decorator``::

            class ProfileView(View):
                @method_decorator(masoon.login_required)
                def get(self, request: HttpRequest) -> HttpResponse: ...

        ``@method_decorator(masoon.login_required, name="dispatch")`` on the class
        protects every method of a synchronous class-based view. For an async one,
        decorate each method, because Django's ``dispatch`` is synchronous.

        Raises:
            TypeError: If a synchronous view is used with an ``AsyncSessionManager``.
                This happens when the view is defined, not during a request. Also if
                it decorates a method of a class-based view without
                ``method_decorator``, on the first request to the view.

        """
        return self._protect(view, permission=None)

    def require_permission[**P, R](
        self,
        permission: str,
    ) -> Callable[[_View[P, R]], _View[P, R]]:
        """Return a decorator that requires the user to have a permission.

        The view authenticates the request first, then checks the permission. It
        responds with 401 if the session token is not valid, and with 403 if the user
        does not have the permission.

        To protect a method of a class-based view, wrap the decorator with Django's
        ``method_decorator``, as shown in ``login_required``::

            class PostView(View):
                @method_decorator(masoon.require_permission("posts:edit"))
                def put(self, request: HttpRequest, post_id: int) -> HttpResponse: ...

        Raises:
            ValueError: If no authorizer was given to ``MasoonDjango``.
            TypeError: If a synchronous view is used with an async session manager or
                authorizer.

            Both happen when the view is defined, not during a request. The decorator
            also raises ``TypeError`` if it decorates a method of a class-based view
            without ``method_decorator``, on the first request to the view.

        """
        if self._authorizer is None:
            msg = "require_permission needs an Authorizer. Pass one to MasoonDjango."
            raise ValueError(msg)

        def decorator(view: _View[P, R]) -> _View[P, R]:
            return self._protect(view, permission=permission)

        return decorator

    def _protect[**P, R](self, view: _View[P, R], *, permission: str | None) -> _View[P, R]:
        """Wrap a view so that the request is checked before the view runs.

        The wrapper keeps the view's name and docstring, and stays ``async`` if the view
        is ``async``. If the check fails, the error response is returned and the view is
        not called.
        """
        if inspect.iscoroutinefunction(view):
            async_view = cast("Callable[..., Any]", view)

            @wraps(view)
            async def async_wrapper(request: HttpRequest, *args: Any, **kwargs: Any) -> Any:  # noqa: ANN401
                _check_is_request(request, view)
                error = await self._check_async(request, permission)
                if error is not None:
                    return error
                return await async_view(request, *args, **kwargs)

            return cast("_View[P, R]", async_wrapper)

        if not _is_method_decorator_dummy(view) and (
            isinstance(self._sessions, AsyncSessionManager)
            or (permission is not None and isinstance(self._authorizer, AsyncAuthorizer))
        ):
            name = getattr(view, "__qualname__", repr(view))
            msg = (
                f"The view {name} is synchronous, but MasoonDjango was given "
                "an AsyncSessionManager or AsyncAuthorizer. Make the view async, or use "
                "SessionManager and Authorizer."
            )
            raise TypeError(msg)

        @wraps(view)
        def wrapper(request: HttpRequest, *args: P.args, **kwargs: P.kwargs) -> R:
            _check_is_request(request, view)
            error = self._check_sync(request, permission)
            if error is not None:
                return cast("R", error)
            return view(request, *args, **kwargs)

        return wrapper

    def _token(self, request: HttpRequest) -> str | None:
        """Return the session token of the request: the bearer header first, then the cookie."""
        # Django defines headers as a cached_property, which some type checkers, such as
        # pyright, do not see through, so say what it holds.
        headers = cast("Mapping[str, str]", request.headers)
        token = bearer_token(headers.get("Authorization"))
        if token is None and self._use_cookie:
            token = request.COOKIES.get(self._cookie_name) or None
        return token

    def _cached_session(self, request: HttpRequest) -> _Session | None:
        """Return the session already validated for this request, if any."""
        return getattr(request, self._request_attr, None)

    def _check_sync(self, request: HttpRequest, permission: str | None) -> JsonResponse | None:
        """Authenticate the request and check the permission, with synchronous managers.

        Return the error response if a check fails, or ``None`` if the request may
        continue.
        """
        sessions = cast("SessionManager", self._sessions)

        session = self._cached_session(request)
        if session is None:
            token = self._token(request)
            if token is None:
                return _json_response(NOT_AUTHENTICATED)
            try:
                identity = sessions.validate(token)
            except InvalidSessionError:
                return _json_response(NOT_AUTHENTICATED)
            session = _Session(token=token, identity=identity)
            setattr(request, self._request_attr, session)

        if permission is not None:
            authorizer = cast("Authorizer", self._authorizer)
            try:
                authorizer.require(session.identity, permission)
            except PermissionDeniedError:
                return _json_response(FORBIDDEN)

        return None

    async def _check_async(
        self, request: HttpRequest, permission: str | None
    ) -> JsonResponse | None:
        """Authenticate the request and check the permission, for an async view.

        Async managers are awaited. Synchronous managers are called in a worker thread
        so they do not block the event loop. Return the error response if a check fails,
        or ``None`` if the request may continue.
        """
        session = self._cached_session(request)
        if session is None:
            token = self._token(request)
            if token is None:
                return _json_response(NOT_AUTHENTICATED)
            try:
                if isinstance(self._sessions, AsyncSessionManager):
                    identity = await self._sessions.validate(token)
                else:
                    identity = await sync_to_async(self._sessions.validate)(token)
            except InvalidSessionError:
                return _json_response(NOT_AUTHENTICATED)
            session = _Session(token=token, identity=identity)
            setattr(request, self._request_attr, session)

        if permission is not None:
            try:
                if isinstance(self._authorizer, AsyncAuthorizer):
                    await self._authorizer.require(session.identity, permission)
                else:
                    authorizer = cast("Authorizer", self._authorizer)
                    await sync_to_async(authorizer.require)(session.identity, permission)
            except PermissionDeniedError:
                return _json_response(FORBIDDEN)

        return None

    def _current_session(self, request: HttpRequest) -> _Session:
        """Return the validated session of the request.

        Raises:
            RuntimeError: If the view is not protected.

        """
        session = self._cached_session(request)
        if session is None:
            msg = (
                "No validated session for this request. Protect the view with "
                "login_required or require_permission."
            )
            raise RuntimeError(msg)
        return session


class MasoonMiddleware(MiddlewareMixin):
    """Turn Masoon errors raised inside views into HTTP responses.

    Add ``"masoon.contrib.django.MasoonMiddleware"`` to ``MIDDLEWARE`` in your settings.
    Afterwards, a ``PermissionDeniedError`` raised inside a view, for example by
    ``enforce``, returns 403 with ``{"detail": "Forbidden"}``, and an
    ``InvalidSessionError`` raised inside a view, for example when the view calls
    ``SessionManager.validate`` itself, returns 401 with
    ``{"detail": "Not authenticated"}`` and a ``WWW-Authenticate: Bearer`` header.
    Without the middleware, Django returns 500 for both errors.

    The middleware works with both synchronous and async views.
    """

    def process_exception(
        self,
        request: HttpRequest,  # noqa: ARG002
        exception: Exception,
    ) -> HttpResponse | None:
        """Return the error response for a Masoon error, or ``None`` for any other error."""
        if isinstance(exception, PermissionDeniedError):
            return _json_response(FORBIDDEN)
        if isinstance(exception, InvalidSessionError):
            return _json_response(NOT_AUTHENTICATED)
        return None
