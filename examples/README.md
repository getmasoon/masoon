# Masoon examples

Runnable examples for every part of Masoon. Each file explains what it shows in its
docstring, and the scripts print their results with the expected output written next to
each `print` call. Every example runs in the test suite, so they always match the current
version of Masoon.

Run them from the root of the repository after `uv sync`.

## Basics

These need no extras: they use `ScryptPasswordHasher` from Python's standard library.

| Example | What it shows | Run |
|---|---|---|
| [`basics/login.py`](basics/login.py) | Log users in with a username and password | `uv run python examples/basics/login.py` |
| [`basics/sessions.py`](basics/sessions.py) | Keep users logged in with session tokens, and log them out | `uv run python examples/basics/sessions.py` |
| [`basics/roles.py`](basics/roles.py) | Define roles in code, assign them to users, and check permissions | `uv run python examples/basics/roles.py` |
| [`basics/policies.py`](basics/policies.py) | Decisions that depend on the resource, such as "authors can edit their own posts" | `uv run python examples/basics/policies.py` |
| [`basics/argon2_hasher.py`](basics/argon2_hasher.py) | Use Argon2 instead of the built-in scrypt hasher (needs the `argon2` extra) | `uv run python examples/basics/argon2_hasher.py` |
| [`basics/upgrading_hashes.py`](basics/upgrading_hashes.py) | Move users from scrypt to Argon2 at their next login, without resetting passwords (needs the `argon2` extra) | `uv run python examples/basics/upgrading_hashes.py` |

## Storage

| Example | What it shows | Run |
|---|---|---|
| [`storage/sqlite_stores.py`](storage/sqlite_stores.py) | Store users, sessions, and role assignments in SQLite | `uv run python examples/storage/sqlite_stores.py` |

## Async

| Example | What it shows | Run |
|---|---|---|
| [`async_examples/basics.py`](async_examples/basics.py) | Log in, keep users logged in, and check permissions with the async classes | `uv run python examples/async_examples/basics.py` |
| [`async_examples/aiosqlite_stores.py`](async_examples/aiosqlite_stores.py) | The SQLite stores with async code, using `aiosqlite` | `uv run python examples/async_examples/aiosqlite_stores.py` |

## Web frameworks

Complete APIs with login, logout, sessions, roles, and policies. Each file's docstring lists
the demo users and `curl` commands to try it.

| Example | Run |
|---|---|
| [`fastapi_app/app.py`](fastapi_app/app.py) | `uv run --with uvicorn uvicorn examples.fastapi_app.app:app --reload` |
| [`fastapi_app/async_app.py`](fastapi_app/async_app.py) (async classes) | `uv run --with uvicorn uvicorn examples.fastapi_app.async_app:app --reload` |
| [`flask_app/app.py`](flask_app/app.py) | `uv run flask --app examples.flask_app.app run` |
| [`django_app/`](django_app/views.py) | `uv run python -m django runserver --settings=examples.django_app.settings` |

The examples keep their data in memory or in a local SQLite database, and the Django
settings are for local use only. Do not deploy them as they are.
