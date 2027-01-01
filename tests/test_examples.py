import re
import subprocess
import sys
from pathlib import Path

import pytest

EXAMPLES = Path(__file__).parent.parent / "examples"
SCRIPTS = sorted(
    script
    for folder in ("basics", "storage", "async_examples")
    for script in (EXAMPLES / folder).glob("*.py")
    if script.name != "__init__.py"
)

# Matches the comment after a print call, for example:  print(x)  # expected output
EXPECTED_OUTPUT = re.compile(r"^\s*print\(.*\)\s*#\s*(.+)$")

NEEDS_ARGON2 = {"argon2_hasher.py", "upgrading_hashes.py"}
NEEDS_AIOSQLITE = {"aiosqlite_stores.py"}


def expected_output(script: Path) -> list[str]:
    """Return the expected output written as comments after the print calls."""
    lines = script.read_text(encoding="utf-8").splitlines()
    return [match.group(1).strip() for line in lines if (match := EXPECTED_OUTPUT.match(line))]


def example_id(script: Path) -> str:
    """Return the test ID of an example: its folder and name, such as ``storage/sqlite_stores``."""
    return f"{script.parent.name}/{script.stem}"


@pytest.mark.parametrize("script", SCRIPTS, ids=example_id)
def test_example_prints_its_expected_output(script: Path) -> None:
    if script.name in NEEDS_ARGON2:
        pytest.importorskip("argon2")

    if script.name in NEEDS_AIOSQLITE:
        pytest.importorskip("aiosqlite")

    result = subprocess.run(  # noqa: S603
        [sys.executable, str(script)],
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode == 0, result.stderr
    assert not result.stderr, f"{script.name} wrote to stderr:\n{result.stderr}"
    assert result.stdout.splitlines() == expected_output(script)


def test_every_example_has_expected_output() -> None:
    assert SCRIPTS
    for script in SCRIPTS:
        assert expected_output(script), f"{script.name} has no print() with an expected comment"
