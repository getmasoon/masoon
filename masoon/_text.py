"""Check text input before it is hashed or stored.

Usernames, passwords, session tokens, and user IDs pass through these checks before
Masoon hashes them or hands them to a store, so every entry point treats bad input the
same way.
"""

import unicodedata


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


def password_forms(password: str) -> tuple[str, ...]:
    """Return the forms of a password to check against a stored hash, in order.

    Some characters can be written in more than one way: "é" is either one character
    (U+00E9) or "e" followed by a combining accent (U+0065 U+0301). Both look the same,
    but keyboards and operating systems differ in which one they send, so the same
    password typed on two devices can arrive as different strings. Passwords are
    therefore hashed in Unicode normalization form NFC, where both ways become the
    single character.

    The NFC form comes first. If it differs from the password as given, the password as
    given comes second, so that hashes created before passwords were normalized still
    verify. Most passwords, including every ASCII password, are already in NFC and have
    only one form.

    Args:
        password: The password as the user typed it.

    Returns:
        The NFC form of the password, followed by the password as given if it differs.

    """
    normalized = unicodedata.normalize("NFC", password)
    if normalized == password:
        return (normalized,)
    return (normalized, password)
