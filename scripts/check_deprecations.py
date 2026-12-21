"""Fail when a deprecation is due for removal in the version of pyproject.toml.

A deprecated feature (prompt, tool argument, variable, Docker tag...) carries, in a comment next
to its code, the marker ``DEPRECATED(remove-in=<major>.<minor>.<patch>)`` followed by what to
remove. Once the version of ``pyproject.toml`` reaches that version, this script lists the
markers and exits with 1: run by the tests (``tests/test_check_deprecations.py``) and on the
Release Please pull request, it blocks a release that still ships them.

Usage: ``python3 scripts/check_deprecations.py [root]`` (standard library only).
"""

from __future__ import annotations

import os
import re
import sys
import tomllib
from pathlib import Path

MARKER_RE = re.compile(r"DEPRECATED\(remove-in=(\d+)\.(\d+)\.(\d+)\)")
# Generated, installed or vendored trees: never the source of a marker
SKIPPED_DIRS = {
    ".git",
    ".venv",
    "node_modules",
    "site",
    "dist",
    "build",
    "webui",
    ".angular",
    "__pycache__",
    ".ruff_cache",
    ".pytest_cache",
}


def project_version(root: Path) -> tuple[int, ...]:
    """Return the version of ``pyproject.toml`` as a tuple of integers."""
    data = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    return tuple(int(part) for part in data["project"]["version"].split(".")[:3])


def find_markers(root: Path) -> list[tuple[tuple[int, ...], str]]:
    """Return every marker of the tree: its removal version and ``path:line: text``."""
    markers = []
    for directory, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIPPED_DIRS)
        for name in sorted(files):
            path = Path(directory, name)
            try:
                text = path.read_text(encoding="utf-8")
            # Two clauses: the runner's python3 may predate the Python 3.14 syntax
            except UnicodeDecodeError:
                continue
            except OSError:
                continue
            if "DEPRECATED(" not in text:
                continue
            for number, line in enumerate(text.splitlines(), start=1):
                if match := MARKER_RE.search(line):
                    version = tuple(int(x) for x in match.groups())
                    where = f"{path.relative_to(root)}:{number}: {line.strip()}"
                    markers.append((version, where))
    return markers


def expired_markers(root: Path) -> list[str]:
    """Return the markers whose removal version is reached by the project version."""
    current = project_version(root)
    return [where for version, where in find_markers(root) if version <= current]


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    root = Path(args[0] if args else Path(__file__).resolve().parent.parent)
    expired = expired_markers(root)
    if not expired:
        return 0
    version = ".".join(map(str, project_version(root)))
    print(f"Deprecations due for removal in {version}:", file=sys.stderr)
    for where in expired:
        print(f"  {where}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
