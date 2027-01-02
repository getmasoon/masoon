# Changelog

All notable changes to Masoon are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this
project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html). While Masoon
is below 1.0.0, minor releases may include breaking changes.

## [Unreleased]

### Changed (breaking)

- The default `cookie_name` of `MasoonFastAPI`, `MasoonFlask`, and `MasoonDjango` is now
  `masoon_session` instead of `session`. `session` is also the name of Flask's session
  cookie and Starlette's `SessionMiddleware` cookie, so an application that used them
  overwrote the Masoon token and logged its users out.

  **Upgrading:** if your application sets the Masoon token in a cookie, set it under
  `masoon_session`, or pass the old name with `cookie_name="session"` if you do not use
  Flask's or Starlette's sessions. Applications that only use the `Authorization: Bearer`
  header are not affected.
- `MasoonFastAPI`, `MasoonFlask`, and `MasoonDjango` now default to `use_cookie=False`
  and read the session token only from the `Authorization: Bearer` header. Browsers send
  cookies with every request, including requests started by other websites, and FastAPI
  and Flask have no protection against cross-site request forgery (CSRF) of their own, so
  reading cookies by default let other websites act as a logged-in user.

  **Upgrading:** if your clients send the token in a cookie, pass `use_cookie=True`, and
  protect the routes against CSRF: with Django, keep `CsrfViewMiddleware` enabled; with
  FastAPI and Flask, set the cookie with `SameSite=Lax` or `SameSite=Strict` and check the
  `Origin` header of requests that change data. Applications that already pass
  `use_cookie=False`, or only use the `Authorization: Bearer` header, are not affected.
- `SessionStore` and `AsyncSessionStore` have two new methods, `delete_for_user(user_id)`
  and `delete_expired(now)`, used by the new `revoke_all` and `purge_expired`.

  **Upgrading:** if you wrote your own session store, add both methods. `delete_for_user`
  deletes every session of the user. `delete_expired` deletes every session whose
  `expires_at` is at or before `now` and returns how many it deleted. See "Sessions in
  your own database" in the README. The in-memory stores and the SQLite examples already
  have them.
- `Authorizer` and `AsyncAuthorizer` raise `TypeError` when `get_roles` of the role
  assignment store returns a single string, bytes, something that is not a collection,
  or a role name that is not a string. This also applies to `has_permission`, `require`,
  and the policies that use them. Before, a single string was read one character at a
  time, so `"editor"` was checked as the roles `e`, `d`, `i`, `t`, `o`, and `r` and could
  grant the permissions of an unrelated role.

  **Upgrading:** make `get_roles` return a collection of role names, such as a set, even
  when the user has only one role.
- `SessionManager` and `AsyncSessionManager` raise `TypeError` when the clock returns a
  datetime without a timezone (a naive datetime) or a value that is not a datetime, and
  when the session store returns such an `expires_at`. The message says whether the
  clock or the store is wrong. Before, a naive `expires_at` failed with Python's own
  comparison error on every request, and a naive clock silently stored naive times.

  **Upgrading:** return timezone-aware datetimes from custom clocks, for example
  `datetime.now(UTC)`, and make your session store save and return `expires_at` with its
  timezone. Any timezone works, not only UTC.
- `SessionManager` and `AsyncSessionManager` accept a `validity` of at most 3650 days,
  about 10 years, available as `masoon.authn.sessions.MAX_SESSION_VALIDITY`. A longer
  validity raises `ValueError` when the manager is created.

  **Upgrading:** use a validity of at most 3650 days. For users who should stay logged
  in for a long time, create a new session when they come back instead of making one
  session last for years.
- The `PasswordHasher` protocol has a new method, `needs_rehash(hashed_password)`, which
  tells whether a stored hash should be replaced at the next login.

  **Upgrading:** if you wrote your own password hasher, add `needs_rehash`. Return
  `True` if the hash was created with other settings than the hasher's current ones or is
  not a usable hash of this hasher, and never raise for a bad hash. It receives only the
  stored hash, not the password. The built-in hashers already have it.
- `Authenticator` and `AsyncAuthenticator` run at most `max_concurrent_hashes` password
  hashes at the same time, by default as many as the server has CPU cores. Further logins
  wait for a free slot instead of running at once; they are not rejected.

  **Upgrading:** nothing to do for most applications. If logins now wait too long under
  load, raise the limit with `max_concurrent_hashes`, and create one authenticator for
  the application instead of one for each request, because the limit applies to each
  authenticator.

### Added

- `SessionManager.revoke_all(user_id)` and `AsyncSessionManager.revoke_all(user_id)`
  revoke every session of a user, for example after a password change. Before, a
  session stayed valid until it expired, even after the user was deleted.
- `SessionManager.purge_expired()` and `AsyncSessionManager.purge_expired()` delete every
  expired session and return how many were deleted. Before, an expired session was only
  deleted when its token was used again, so the store grew forever.
- `InMemorySessionStore` is safe to use from several threads.
- `MasoonFlask` raises `ValueError` when cookies are used and `cookie_name` is Flask's
  `SESSION_COOKIE_NAME`, and `MasoonDjango` when it is Django's `SESSION_COOKIE_NAME` or
  `CSRF_COOKIE_NAME`.
- All three integrations raise `TypeError` for a `cookie_name` that is not a string, and
  `ValueError` for an empty one.
- Runnable examples in `examples/` for login, sessions, roles, policies, SQLite and
  aiosqlite stores, and complete FastAPI, Flask, and Django apps. Every example runs in
  the test suite.
- `MultiHasher(primary, *legacy)` combines password hashers: new hashes use `primary`,
  and hashes created by the `legacy` hashers still verify. It lets an application switch
  hashers, for example from scrypt to Argon2, without resetting any password.
- `Authenticator` and `AsyncAuthenticator` take an `on_rehash` callback. After a
  successful login whose stored hash needs rehashing, it receives the user's identity and
  a new hash, so the application can save it. If it raises, the login still succeeds and
  a warning is logged. With `AsyncAuthenticator`, it can be an `async` function. See
  "Upgrading password hashes" in the README and `examples/basics/upgrading_hashes.py`.
- `ScryptPasswordHasher.needs_rehash` and `Argon2PasswordHasher.needs_rehash` return
  `True` for hashes created with other settings, and for hashes they cannot use.
- The `max_concurrent_hashes` option of `Authenticator` and `AsyncAuthenticator`, and a
  read-only property of the same name.
- `masoon.__version__`, the installed version of Masoon as a string, such as `"0.11.0"`.

### Fixed

- `MasoonDjango` decorators work with Django's `method_decorator` on the methods of
  async class-based views when the session manager or authorizer is async. Before,
  `method_decorator` failed with a `TypeError` saying the view is synchronous.
- `MasoonDjango` decorators put directly on a method of a class-based view, without
  `method_decorator`, raise a `TypeError` that says to use `method_decorator`. Before,
  the request failed with an unclear `AttributeError`.
- `SessionManager.validate` and `AsyncSessionManager.validate` raise
  `InvalidSessionError` for a token that cannot be encoded as UTF-8, such as one with a
  lone surrogate sent in a JSON body, instead of crashing with `UnicodeEncodeError`.
  `revoke` ignores such a token, and `revoke_all` raises `ValueError` for such a user ID.
- The authenticators and session managers raise `TypeError` for a username, password, or
  token that is not a string, with a message that names the parameter, instead of
  `AttributeError`.
- `Authenticator` and `AsyncAuthenticator` treat a stored password hash that is corrupted
  or cannot be used as a failed login: they raise `InvalidCredentialsError`, the same
  error as for a wrong password, instead of letting the hasher's error become a 500. A
  dummy hash is still verified, so the login takes as long as any other, and a warning
  with the user ID, but never the hash, is logged to the `masoon` logger. See "Logging"
  in the README.
- `Argon2PasswordHasher.verify_password` raises Masoon's `InvalidHashError` for a hash
  that is not an Argon2 hash, cannot be decoded, or has parameters Argon2 cannot use,
  instead of argon2's own `InvalidHashError` or `VerificationError`.
- `SessionManager` and `AsyncSessionManager` raise `ValueError` when they are created
  with a validity too long to add to the current time, such as `timedelta.max`, instead
  of creating the manager and then raising `OverflowError` at the first login. A
  `validity` that is not a `timedelta`, such as `3600` meant as seconds, raises
  `TypeError` that names its type and shows an example, instead of Python's own
  comparison error.
- `Role` raises `TypeError` for a name that is not a string and `ValueError` for a name
  that is empty or only whitespace. Before, such a role was accepted, but it could never
  match a role name from a role assignment store.
- Both password hashers normalize passwords to Unicode NFC. Before, a password with a
  character such as "é" could be rejected when it was typed on a device that sends the
  character as "e" followed by an accent. Hashes created before this change still verify.
- Many logins at the same time could exhaust the server's memory, because every password
  hash needs a lot of memory and nothing limited how many ran at once. With the default
  scrypt settings on 2 CPU cores, 8 logins at once now need about 150 MiB instead of
  530 MiB, and finish in the same time.
- A user whose stored hash had cheaper settings than the current ones was rejected faster
  for a wrong password than an unknown username was, which could reveal that the
  username exists. With `on_rehash`, such hashes are replaced at the next login, after
  which both take the same time.

## [0.10.0] - 2026-12-14

### Added

- `ScryptPasswordHasher`, a password hasher built on `hashlib.scrypt` from Python's
  standard library. It needs no extra packages, so `pip install masoon` is enough to log
  users in.
  - Defaults are one of OWASP's recommended settings for scrypt: N = 2^16, `r=8`, `p=2`.
    They are as strong as N = 2^17, `r=8`, `p=1` but need about 64 MiB of memory per hash
    instead of 128 MiB.
  - Hashes are stored as `$scrypt$ln=16,r=8,p=2$<salt>$<hash>`, so hashes created with
    other parameters keep verifying after the defaults change.
  - A new random salt for every hash, and a constant-time comparison when verifying.
  - Stored parameters are capped at 1 GiB of memory, so a corrupted hash cannot exhaust
    the server's memory.
- `InvalidHashError`, raised by `ScryptPasswordHasher` when a stored hash is malformed or
  uses parameters outside the allowed limits.

### Fixed

- `Authenticator` and `AsyncAuthenticator` raise `InvalidCredentialsError` when the
  username or password cannot be encoded as UTF-8, for example a lone surrogate such as
  `"\ud800"` sent in a JSON request. Previously, the password hasher raised
  `UnicodeEncodeError` and web frameworks returned a 500 error. A dummy password is still
  verified, so these logins take as long as any other failed login.

### Changed

- The README examples use `ScryptPasswordHasher`, so they run with a plain
  `pip install masoon`. A new section explains how to choose between scrypt and Argon2.

## [0.9.0] - 2026-12-12

### Added

- Django integration in `masoon.contrib.django`, available with the `django` extra:
  `pip install 'masoon[django]'`. It needs Django 5.2 or newer.
- `MasoonDjango` with `login_required` and `require_permission(permission)` decorators, and
  `current_identity(request)` and `current_token(request)` for protected views.
- `MasoonDjango` supports synchronous and async views. Async views work with both the
  synchronous and the async session managers and authorizers; synchronous managers are
  called in a worker thread. A synchronous view with an async manager raises `TypeError`
  when it is decorated.
- `MasoonMiddleware`, which turns a `PermissionDeniedError` or `InvalidSessionError` raised
  inside a view into the 403 or 401 response instead of a 500 error.
- The Django integration returns the same responses as the FastAPI and Flask integrations
  and reads the session token by the same rules. It never turns off Django's CSRF
  protection.
- `use_cookie=False` for `MasoonDjango`, `MasoonFlask`, and `MasoonFastAPI` accepts only the
  `Authorization: Bearer` header and ignores cookies, so bearer-only views can safely be
  exempt from CSRF protection. With FastAPI, `/docs` then shows only the bearer header.

### Changed

- The bearer token parsing is shared by all web framework integrations.

## [0.8.0] - 2026-12-11

### Added

- Flask integration in `masoon.contrib.flask`, available with the `flask` extra:
  `pip install 'masoon[flask]'`.
- `MasoonFlask` with `login_required` and `require_permission(permission)` decorators, and
  `current_identity` and `current_token` for protected views. Register it with
  `init_app(app)` or `MasoonFlask(..., app=app)`.
- The Flask integration returns the same 401 and 403 responses as the FastAPI integration
  and reads the session token by the same rules. After registration, a
  `PermissionDeniedError` or `InvalidSessionError` raised inside a view returns 403 or 401
  instead of 500.
- `async def` views can be protected; this needs Flask's `async` extra.

### Changed

- The FastAPI and Flask integrations build their error responses from one shared module,
  so both always return identical responses.

## [0.7.0] - 2026-12-05

### Added

- `MasoonFastAPI` accepts `AsyncSessionManager` and `AsyncAuthorizer`, in any
  combination with the synchronous versions. With async managers, `current_identity`,
  `current_token`, and the `require_permission` dependencies are `async` functions that
  run on the event loop. Responses and behavior are identical in both modes.

## [0.6.0] - 2026-12-03

### Added

- Async support for applications that use async database drivers:
  - `AsyncAuthenticator`, `AsyncSessionManager`, and `AsyncAuthorizer`, with the same
    behavior as their synchronous versions and `async` methods.
  - `AsyncUserStore`, `AsyncSessionStore`, and `AsyncRoleAssignmentStore` protocols for
    async storage backends.
  - `AsyncInMemoryUserStore`, `AsyncInMemorySessionStore`, and
    `AsyncInMemoryRoleAssignmentStore` for tests and examples.
- `AsyncAuthenticator` verifies passwords in a worker thread with `asyncio.to_thread`, so
  Argon2 hashing does not block the event loop.

### Changed

- The session, role, and authentication logic is shared between the synchronous and async
  classes, so both follow exactly the same rules. Behavior of the synchronous classes is
  unchanged.

## [0.5.1] - 2026-11-28

### Fixed

- `add_exception_handlers(app)` in `masoon.contrib.fastapi` now also turns an
  `InvalidSessionError` raised inside a route, for example when the route calls
  `SessionManager.validate` itself, into the standard 401 response with
  `{"detail": "Not authenticated"}` and a `WWW-Authenticate: Bearer` header. Previously,
  FastAPI returned a 500 error.

## [0.5.0] - 2026-11-26

### Added

- Composable authorization policies in `masoon.authz.policies`, for decisions that depend
  on the resource being accessed:
  - `Policy[R]` type for any function that takes an identity and a resource and returns
    a `bool`.
  - `all_of`, `any_of`, and `not_` to combine policies. Checking stops as soon as the
    result is known.
  - `has_permission` to use role-based permissions inside a policy.
  - `is_owner` to allow access to the owner of a resource. Resources whose owner ID is
    `None` or an empty string are denied, as are identities with an empty ID. Integer
    owner IDs are converted to strings, and `bool` owner IDs raise `TypeError`.
  - `enforce` to raise `PermissionDeniedError` when a policy denies access.
- `add_exception_handlers(app)` in `masoon.contrib.fastapi`, which turns a
  `PermissionDeniedError` raised inside a route, for example by `enforce`, into a 403
  response with `{"detail": "Forbidden"}` instead of a 500 error.
- Policies that return anything other than a `bool` raise `TypeError` instead of being
  treated as allowed.
- `all_of()` and `any_of()` without policies raise `ValueError`.
- Python 3.12, 3.13, and 3.14 classifiers.

### Changed

- `PermissionDeniedError` can be raised without a permission name. Its message is then
  `Permission denied.`.
- `.gitignore` covers tool caches, coverage files, environment files, and macOS files.
- CI now runs the test suite on Python 3.12, 3.13, and 3.14, with both the highest and the
  lowest supported versions of every dependency.
- Dependabot keeps GitHub Actions and `uv.lock` up to date monthly, without raising the
  minimum supported dependency versions.

## [0.4.0] - 2026-11-19

### Added

- FastAPI integration in `masoon.contrib.fastapi`, available with the `fastapi` extra:
  `pip install 'masoon[fastapi]'`.
- `MasoonFastAPI` with three dependencies:
  - `current_identity` returns the identity of the logged-in user.
  - `current_token` returns the validated session token, for logout routes.
  - `require_permission(permission)` requires the user to have a permission.
- Session tokens are read from the `Authorization: Bearer` header, or from a cookie when no
  bearer header is present. The cookie name is configurable.
- Every authentication failure returns the same 401 response with a
  `WWW-Authenticate: Bearer` header. A missing permission returns 403 without naming the
  permission.

## [0.3.0] - 2026-11-13

### Added

- Role-based access control with `Authorizer`, which provides `has_permission`, `require`,
  and `permissions_for`.
- `Role` type with a name and a set of permissions. Permissions are always stored as a
  `frozenset`, so a role cannot change after it is created.
- `RoleAssignmentStore` protocol for storing which roles each user has, and
  `InMemoryRoleAssignmentStore` for tests and examples.
- `AuthorizationError` and `PermissionDeniedError`.
- Access is denied by default, role names that are not defined in code grant nothing, and
  permissions match exactly.

## [0.2.0] - 2026-11-11

### Added

- Session tokens with `SessionManager`, which creates, validates, and revokes sessions.
- Sessions expire after a configurable validity period. Expired sessions are deleted when
  they are validated.
- Only SHA-256 hashes of session tokens are stored, never the tokens themselves.
- `SessionRecord` and `SessionStore` protocols for storing sessions in any database, and
  `InMemorySessionStore` for tests and examples.
- `InvalidSessionError` for unknown, expired, and revoked tokens.

## [0.1.0] - 2026-11-08

### Added

- Username and password authentication with `Authenticator`.
- `PasswordHasher` protocol and `Argon2PasswordHasher`, available with the `argon2` extra:
  `pip install 'masoon[argon2]'`.
- `UserRecord` and `UserStore` protocols for using any database, and `InMemoryUserStore`
  for tests and examples.
- `Identity` type for authenticated users.
- Error hierarchy: `MasoonError`, `AuthenticationError`, `InvalidCredentialsError`, and
  `UserAlreadyExistsError`.
- A wrong password and an unknown username raise the same error and take about the same
  time, so attackers cannot discover which usernames exist.

[Unreleased]: https://github.com/getmasoon/masoon/compare/v0.10.0...HEAD
[0.10.0]: https://github.com/getmasoon/masoon/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/getmasoon/masoon/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/getmasoon/masoon/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/getmasoon/masoon/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/getmasoon/masoon/compare/v0.5.1...v0.6.0
[0.5.1]: https://github.com/getmasoon/masoon/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/getmasoon/masoon/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/getmasoon/masoon/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/getmasoon/masoon/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/getmasoon/masoon/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/getmasoon/masoon/releases/tag/v0.1.0
