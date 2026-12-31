"""Check text input before it is hashed or stored.

Usernames, passwords, session tokens, and user IDs pass through these checks before
Masoon hashes them or hands them to a store, so every entry point treats bad input the
same way.
"""


def is_valid_text(*values: str) -> bool:
    """Return whether every value can be encoded as UTF-8.

    A string can contain lone surrogates, such as U+D800, for example when a JSON
    request escapes one. They cannot be encoded as UTF-8, so password hashers and
    databases fail on them. Such credentials can never match a stored user and are
    treated as invalid.
    """
    try:
        for value in values:
            value.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def require_string(value: object, value_name: str) -> None:
    """Raise TypeError unless the value is a string.

    Args:
        value: The value to check.
        value_name: The name of the parameter, used in the error message.

    Raises:
        TypeError: If the value is not a string.

    """
    if not isinstance(value, str):
        msg = f"{value_name} must be a string, not {type(value).__name__}."
        raise TypeError(msg)
