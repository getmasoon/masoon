"""Define the error responses shared by Masoon's web framework integrations.

This module must not import any web framework, so that every integration can use it
and all of them return exactly the same responses.
"""

from dataclasses import dataclass
from http import HTTPStatus
from types import MappingProxyType
from typing import Final


@dataclass(frozen=True, slots=True)
class ErrorResponse:
    """Describe an HTTP error response: its status code, JSON detail, and headers."""

    status_code: int
    detail: str
    headers: MappingProxyType[str, str]

    @property
    def body(self) -> dict[str, str]:
        """Return the JSON body of the response."""
        return {"detail": self.detail}


NOT_AUTHENTICATED: Final = ErrorResponse(
    status_code=HTTPStatus.UNAUTHORIZED,
    detail="Not authenticated",
    headers=MappingProxyType({"WWW-Authenticate": "Bearer"}),
)
"""The response for every authentication failure: missing, invalid, expired, or revoked."""

FORBIDDEN: Final = ErrorResponse(
    status_code=HTTPStatus.FORBIDDEN,
    detail="Forbidden",
    headers=MappingProxyType({}),
)
"""The response for every permission or policy failure."""
