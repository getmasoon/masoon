"""Masoon: framework-agnostic authN and authZ for Python."""

from importlib.metadata import version as _version
from typing import TYPE_CHECKING

from masoon.authn.authenticator import AsyncAuthenticator, Authenticator
from masoon.authn.multi_hasher import MultiHasher
from masoon.authn.passwords import PasswordHasher
from masoon.authn.scrypt_hasher import ScryptPasswordHasher
from masoon.authn.sessions import AsyncSessionManager, SessionManager
from masoon.authz.policies import (
    Policy,
    all_of,
    any_of,
    enforce,
    has_permission,
    is_owner,
    not_,
)
from masoon.authz.rbac import AsyncAuthorizer, Authorizer
from masoon.errors import (
    AuthenticationError,
    AuthorizationError,
    InvalidCredentialsError,
    InvalidHashError,
    InvalidSessionError,
    MasoonError,
    PermissionDeniedError,
    UserAlreadyExistsError,
)
from masoon.storage.memory import (
    AsyncInMemoryRoleAssignmentStore,
    AsyncInMemorySessionStore,
    AsyncInMemoryUserStore,
    InMemoryRoleAssignmentStore,
    InMemorySessionStore,
    InMemoryUserStore,
    StoredSession,
    StoredUser,
)
from masoon.storage.protocols import (
    AsyncRoleAssignmentStore,
    AsyncSessionStore,
    AsyncUserStore,
    RoleAssignmentStore,
    SessionRecord,
    SessionStore,
    UserRecord,
    UserStore,
)
from masoon.types import Identity, Role

if TYPE_CHECKING:
    from masoon.authn.argon2_hasher import Argon2PasswordHasher

__version__ = _version("masoon")
"""The installed version of Masoon, for example ``"0.11.0"``."""

__all__ = [
    "Argon2PasswordHasher",
    "AsyncAuthenticator",
    "AsyncAuthorizer",
    "AsyncInMemoryRoleAssignmentStore",
    "AsyncInMemorySessionStore",
    "AsyncInMemoryUserStore",
    "AsyncRoleAssignmentStore",
    "AsyncSessionManager",
    "AsyncSessionStore",
    "AsyncUserStore",
    "AuthenticationError",
    "Authenticator",
    "AuthorizationError",
    "Authorizer",
    "Identity",
    "InMemoryRoleAssignmentStore",
    "InMemorySessionStore",
    "InMemoryUserStore",
    "InvalidCredentialsError",
    "InvalidHashError",
    "InvalidSessionError",
    "MasoonError",
    "MultiHasher",
    "PasswordHasher",
    "PermissionDeniedError",
    "Policy",
    "Role",
    "RoleAssignmentStore",
    "ScryptPasswordHasher",
    "SessionManager",
    "SessionRecord",
    "SessionStore",
    "StoredSession",
    "StoredUser",
    "UserAlreadyExistsError",
    "UserRecord",
    "UserStore",
    "__version__",
    "all_of",
    "any_of",
    "enforce",
    "has_permission",
    "is_owner",
    "not_",
]


def __getattr__(name: str) -> object:
    """Import optional components only when they are first accessed.

    ``Argon2PasswordHasher`` needs the optional ``argon2`` extra, so it is
    imported lazily. This keeps ``import masoon`` working without the extra.
    """
    if name == "Argon2PasswordHasher":
        try:
            from masoon.authn.argon2_hasher import Argon2PasswordHasher  # noqa: PLC0415
        except ModuleNotFoundError as error:
            msg = (
                "Argon2PasswordHasher requires the 'argon2' extra. "
                "Install it with: pip install 'masoon[argon2]'"
            )
            raise ImportError(msg) from error
        return Argon2PasswordHasher

    msg = f"module {__name__!r} has no attribute {name!r}"
    raise AttributeError(msg)
