# Contributing to Masoon

Thank you for your interest in contributing to Masoon. This guide explains how to set up
the project, the conventions the code follows, and how to submit changes.

To report a security vulnerability, do not open an issue. Follow the instructions in
[SECURITY.md](/.github/SECURITY.md) instead.

## Development setup

Masoon uses [uv](https://docs.astral.sh/uv/) to manage dependencies and requires
Python 3.12 or newer.

```bash
git clone https://github.com/getmasoon/masoon.git
cd masoon
uv sync
uv run pre-commit install
```

`uv sync` installs Masoon and all development tools. `pre-commit install` sets up a git
hook that checks every commit.

## Checks

Every commit and pull request must pass these checks:

| Check | Tool | Command |
|---|---|---|
| Spelling | typos | `uv run typos` |
| Workflow security | zizmor | `uv run zizmor --offline .github/` |
| Formatting | ruff | `uv run ruff format --check` |
| Linting | ruff (all rules) | `uv run ruff check` |
| Type checking | ty | `uv run ty check` |
| Tests | pytest | `uv run pytest` |

The pre-commit hook runs all of them automatically. To run them on every file at once:

```bash
uv run pre-commit run --all-files
```

The checks only report problems. They never change your code. Ruff can fix many issues
for you if you run it yourself:

```bash
uv run ruff check --fix
uv run ruff format
```

Review the changes with `git diff` before committing.

The same checks run in GitHub Actions on every push and pull request.

## Workflow

1. Create a branch from `main` using a type prefix and a short, hyphenated description:

   | Prefix | Use for |
   |---|---|
   | `feat/` | New functionality |
   | `fix/` | Bug fixes |
   | `docs/` | Documentation |
   | `test/` | Tests only |
   | `chore/` | Tooling, configuration, dependencies |
   | `ci/` | GitHub Actions workflows |

   For example: `feat/session-tokens` or `fix/empty-username`.

2. Make your changes, with tests.
3. Commit using the commit message format below.
4. Push your branch and open a pull request against `main`.

## Commit messages

Start each commit message with the type in square brackets, followed by a short
description in the imperative mood:

```text
[feat] add session token support
[fix] reject empty usernames
[test] add tests for the in-memory store
[docs] explain custom user stores
```

Use the same types as the branch prefixes. Keep each commit focused on one change, and
put source changes and their tests in separate commits where that keeps the history
clearer.

## Code guidelines

- **Type every function.** All parameters and return values need type annotations.
- **Document public code.** Every public module, class, and function needs a docstring.
- **Use protocols for extension points.** Storage backends and password hashers are
  described with `typing.Protocol`, so users can plug in their own implementations without
  inheriting from Masoon classes.
- **Keep the core dependency-free.** Anything that needs a third-party package goes behind
  an optional extra and must not be imported by `import masoon`.
- **Use keyword arguments** when calling functions that take several values of the same
  type, such as `verify_password(password=..., hashed_password=...)`.
- **Raise specific exceptions** that inherit from `MasoonError`.

## Tests

- Every change needs tests. Bug fixes need a test that fails without the fix.
- Tests mirror the package. The tests for a module go in the folder of the same name, in
  a file named `test_<module>.py`, and test functions start with `test_`:

  | Folder | Tests for |
  |---|---|
  | `tests/authn/` | `masoon/authn/`: password hashers, authenticators, and sessions |
  | `tests/authz/` | `masoon/authz/`: roles, the authorizers, and policies |
  | `tests/storage/` | `masoon/storage/`: the in-memory stores |
  | `tests/contrib/` | `masoon/contrib/`: the FastAPI, Flask, and Django integrations |
  | `tests/examples/` | The apps and scripts in `examples/` |
  | `tests/` | Top-level modules, such as `masoon/errors.py` and `masoon/types.py` |

  A new folder needs an empty `__init__.py`, so that test files with the same name in
  different folders do not clash.
- Use the shared helpers instead of writing your own: `FakeTime` in `tests/fakes.py` is a
  clock a test can move forward, and `tests/contrib/helpers.py` has the users, roles,
  cookie names, and sync and async helpers that the integration tests share.
- Use the in-memory stores rather than real databases, and a cheap hasher such as
  `ScryptPasswordHasher(ln=4)` so the tests stay fast. Test with the Argon2 hasher only
  where the behavior depends on it.
- Run one folder or one file while you work, and the whole suite before you push:

  ```bash
  uv run pytest tests/contrib
  uv run pytest tests/authn/test_sessions.py
  uv run pytest
  ```

## Security-sensitive changes

Masoon handles credentials, so changes to authentication need extra care:

- Never log, print, or include passwords or hashes in error messages.
- A wrong password and an unknown username must keep raising the same error and taking
  about the same time.
- Never implement cryptography directly. Use established libraries such as argon2-cffi.

## Pull requests

- Describe what the change does and why.
- Make sure all checks pass.
- Keep pull requests focused. Several small pull requests are easier to review than one
  large one.

## License

By contributing, you agree that your contributions will be licensed under the
[Apache License 2.0](/LICENSE)
