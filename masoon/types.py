"""Define shared types used throughout Masoon."""

from dataclasses import dataclass

from masoon._text import require_string


@dataclass(frozen=True, slots=True)
class Identity:
    """Represent the identity of an authenticated user."""

    id: str
    username: str


@dataclass(frozen=True, slots=True)
class Role:
    """Represent a named role and the permissions it grants.

    The name is a non-empty string and is matched exactly against the role names that
    a role assignment store returns, so it is stored unchanged, without stripping
    spaces or changing case.

    Permissions are plain strings, such as ``"posts:edit"``, and are matched exactly.
    They are always stored as a ``frozenset``, so the permissions of a role cannot
    change after it is created, even if another collection was passed in.
    """

    name: str
    permissions: frozenset[str]

    def __post_init__(self) -> None:
        """Check the name, then store the permissions as a frozenset of strings.

        The name is checked first, so a role with a bad name and bad permissions
        reports the name.

        Raises:
            TypeError: If the name is not a string, if the permissions are a single
                string instead of a collection, or if any permission is not a string.
            ValueError: If the name is empty or contains only whitespace. Such a role
                could never be assigned on purpose.

        """
        require_string(self.name, "Role name")

        if not self.name.strip():
            msg = "Role name must not be empty or only whitespace."
            raise ValueError(msg)

        if isinstance(self.permissions, str):
            msg = "Role permissions must be a collection of strings, not a single string."
            raise TypeError(msg)

        permissions = frozenset(self.permissions)
        if not all(isinstance(permission, str) for permission in permissions):
            msg = "Every role permission must be a string."
            raise TypeError(msg)

        object.__setattr__(self, "permissions", permissions)
