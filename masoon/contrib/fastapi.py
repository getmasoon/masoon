"""Integrate Masoon sessions and authorization with FastAPI.

Requires the optional ``fastapi`` extra: ``pip install 'masoon[fastapi]'``.
"""

import contextlib
from collections.abc import Awaitable, Callable, Generator
from dataclasses import dataclass
from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from fastapi.security import APIKeyCookie, HTTPAuthorizationCredentials, HTTPBearer

from masoon.authn.sessions import AsyncSessionManager, SessionManager
from masoon.authz.rbac import AsyncAuthorizer, Authorizer
from masoon.contrib._http import (
    DEFAULT_COOKIE_NAME,
    FORBIDDEN,
    NOT_AUTHENTICATED,
    ErrorResponse,
    check_cookie_name,
)
from masoon.errors import InvalidSessionError, PermissionDeniedError
from masoon.types import Identity

type _IdentityDependency = Callable[..., Identity] | Callable[..., Awaitable[Identity]]
type _TokenDependency = Callable[..., str] | Callable[..., Awaitable[str]]


def _http_exception(response: ErrorResponse) -> HTTPException:
    """Return an ``HTTPException`` that produces the given error response."""
    return HTTPException(
        status_code=response.status_code,
        detail=response.detail,
        headers=dict(response.headers) or None,
    )


def _json_response(response: ErrorResponse) -> JSONResponse:
    """Return a ``JSONResponse`` with the given error response."""
    return JSONResponse(
        status_code=response.status_code,
        content=response.body,
        headers=dict(response.headers),
    )


def _not_authenticated() -> HTTPException:
    """Return the 401 error used for every authentication failure."""
    return _http_exception(NOT_AUTHENTICATED)


def _forbidden() -> HTTPException:
    """Return the 403 error used for every permission failure."""
    return _http_exception(FORBIDDEN)


def _token_from(credentials: HTTPAuthorizationCredentials | None, cookie_token: str | None) -> str:
    """Return the session token of the request.

    The ``Authorization: Bearer`` header is used if present, otherwise the cookie.

    Raises:
        HTTPException: 401 if the request has no session token.

    """
    token = credentials.credentials if credentials is not None else cookie_token
    if not token:
        raise _not_authenticated()
    return token


@contextlib.contextmanager
def _session_errors() -> Generator[None]:
    """Turn an ``InvalidSessionError`` raised in the block into the 401 error."""
    try:
        yield
    except InvalidSessionError:
        raise _not_authenticated() from None


@contextlib.contextmanager
def _permission_errors() -> Generator[None]:
    """Turn a ``PermissionDeniedError`` raised in the block into the 403 error."""
    try:
        yield
    except PermissionDeniedError:
        raise _forbidden() from None


def _no_cookie() -> None:
    """Return no cookie token. Used when ``use_cookie`` is ``False``."""


type _CookieDependency = APIKeyCookie | Callable[[], None]


@dataclass(frozen=True, slots=True)
class _Session:
    """Hold the validated session token and identity of a request."""

    token: str
    identity: Identity


class MasoonFastAPI:
    """Provide FastAPI dependencies that authenticate and authorize requests.

    Create one instance for your application and use its dependencies in your routes:

    - ``current_identity`` returns the identity of the logged-in user, or responds
      with 401 if the session token is missing, invalid, expired, or revoked.
    - ``current_token`` returns the validated session token of the request, for
      example to revoke it when the user logs out. It responds with 401 in the same
      cases as ``current_identity``.
    - ``require_permission(permission)`` also responds with 403 unless the user has
      the permission.

    The session token is read from the ``Authorization: Bearer <token>`` header. With
    ``use_cookie=True``, it is also read from a cookie when the header is not present.
    The token is validated only once per request, even if a route uses several of these
    dependencies.

    Both the synchronous and the async session managers and authorizers are
    supported, in any combination. With async ones, the dependencies are ``async``
    functions and run on the event loop; with synchronous ones, FastAPI runs them in
    a worker thread.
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
                ``Authorizer`` or ``AsyncAuthorizer``. Only needed if your routes
                check permissions.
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

        Raises:
            TypeError: If ``cookie_name`` is not a string.
            ValueError: If ``cookie_name`` is empty.

        """
        check_cookie_name(cookie_name)
        self._authorizer = authorizer
        self._cookie_name = cookie_name

        bearer = HTTPBearer(auto_error=False)
        cookie: _CookieDependency = (
            APIKeyCookie(name=cookie_name, auto_error=False) if use_cookie else _no_cookie
        )

        self.current_identity: _IdentityDependency
        self.current_token: _TokenDependency

        if isinstance(sessions, AsyncSessionManager):
            self._build_async_dependencies(sessions, bearer, cookie)
        else:
            self._build_sync_dependencies(sessions, bearer, cookie)

    def _build_async_dependencies(
        self,
        sessions: AsyncSessionManager,
        bearer: HTTPBearer,
        cookie: _CookieDependency,
    ) -> None:
        """Create the session dependencies for an async session manager."""

        async def current_session(
            credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
            cookie_token: Annotated[str | None, Depends(cookie)],
        ) -> _Session:
            """Return the validated session of the request.

            Raises:
                HTTPException: 401 if the session token is missing or not valid.

            """
            token = _token_from(credentials, cookie_token)

            with _session_errors():
                identity = await sessions.validate(token)

            return _Session(token=token, identity=identity)

        async def current_identity(
            session: Annotated[_Session, Depends(current_session)],
        ) -> Identity:
            """Return the identity of the user who sent the request.

            Raises:
                HTTPException: 401 if the session token is missing or not valid.

            """
            return session.identity

        async def current_token(
            session: Annotated[_Session, Depends(current_session)],
        ) -> str:
            """Return the validated session token of the request.

            Raises:
                HTTPException: 401 if the session token is missing or not valid.

            """
            return session.token

        self.current_identity = current_identity
        self.current_token = current_token

    def _build_sync_dependencies(
        self,
        sessions: SessionManager,
        bearer: HTTPBearer,
        cookie: _CookieDependency,
    ) -> None:
        """Create the session dependencies for a synchronous session manager."""

        def current_session(
            credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
            cookie_token: Annotated[str | None, Depends(cookie)],
        ) -> _Session:
            """Return the validated session of the request.

            Raises:
                HTTPException: 401 if the session token is missing or not valid.

            """
            token = _token_from(credentials, cookie_token)

            with _session_errors():
                identity = sessions.validate(token)

            return _Session(token=token, identity=identity)

        def current_identity(
            session: Annotated[_Session, Depends(current_session)],
        ) -> Identity:
            """Return the identity of the user who sent the request.

            Raises:
                HTTPException: 401 if the session token is missing or not valid.

            """
            return session.identity

        def current_token(
            session: Annotated[_Session, Depends(current_session)],
        ) -> str:
            """Return the validated session token of the request.

            Raises:
                HTTPException: 401 if the session token is missing or not valid.

            """
            return session.token

        self.current_identity = current_identity
        self.current_token = current_token

    @property
    def cookie_name(self) -> str:
        """Return the name of the cookie that holds the session token."""
        return self._cookie_name

    def require_permission(self, permission: str) -> _IdentityDependency:
        """Return a dependency that requires the user to have a permission.

        The dependency authenticates the request first, then checks the
        permission, and returns the identity of the user.

        Raises:
            ValueError: If no authorizer was given to ``MasoonFastAPI``. This
                happens when the route is defined, not during a request.

        """
        if self._authorizer is None:
            msg = "require_permission needs an Authorizer. Pass one to MasoonFastAPI."
            raise ValueError(msg)

        authorizer = self._authorizer

        if isinstance(authorizer, AsyncAuthorizer):

            async def async_permission_dependency(
                identity: Annotated[Identity, Depends(self.current_identity)],
            ) -> Identity:
                """Return the identity if it has the permission.

                Raises:
                    HTTPException: 403 if the identity does not have the permission.

                """
                with _permission_errors():
                    await authorizer.require(identity, permission)

                return identity

            return async_permission_dependency

        def permission_dependency(
            identity: Annotated[Identity, Depends(self.current_identity)],
        ) -> Identity:
            """Return the identity if it has the permission.

            Raises:
                HTTPException: 403 if the identity does not have the permission.

            """
            with _permission_errors():
                authorizer.require(identity, permission)

            return identity

        return permission_dependency


async def _permission_denied_handler(_request: Request, _exc: Exception) -> JSONResponse:
    """Return the 403 response used when a permission or policy check fails."""
    return _json_response(FORBIDDEN)


async def _invalid_session_handler(_request: Request, _exc: Exception) -> JSONResponse:
    """Return the 401 response used when a session token is not valid."""
    return _json_response(NOT_AUTHENTICATED)


def add_exception_handlers(app: FastAPI) -> None:
    """Register handlers that turn Masoon errors raised in routes into HTTP responses.

    Call this once after creating your application. Afterwards:

    - A ``PermissionDeniedError`` raised inside a route, for example by ``enforce``,
      returns 403 with ``{"detail": "Forbidden"}``, the same response as
      ``require_permission``.
    - An ``InvalidSessionError`` raised inside a route, for example when the route
      calls ``SessionManager.validate`` itself, returns 401 with
      ``{"detail": "Not authenticated"}`` and a ``WWW-Authenticate: Bearer`` header,
      the same response as ``current_identity``.

    Without these handlers, FastAPI returns 500 for both errors. The responses do not
    reveal which permission or policy rule failed, or why a session was rejected.
    """
    app.add_exception_handler(PermissionDeniedError, _permission_denied_handler)
    app.add_exception_handler(InvalidSessionError, _invalid_session_handler)
