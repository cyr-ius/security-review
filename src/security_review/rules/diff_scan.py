"""Content of a unified diff, ready to be scanned (the scan_diff tool).

For an agent that cannot run ``security-review-ci``: it sends the output of ``git diff`` once,
instead of a copy of every changed file. The new side of each file is rebuilt from its hunks
(added and context lines), scanned like a fragment, and the line numbers of the matches are those
of the file. The diff is only text: no file is ever read.
"""

import re
from dataclasses import dataclass, field

from ..ci_client import _HUNK_RE, _diff_path

# Files of one diff: each one is scanned on its own
MAX_DIFF_FILES = 50
_EXPECTED = "send the unchanged output of git diff"


@dataclass
class DiffFile:
    """New side of a changed file: its lines in the hunks, with their number in the file."""

    path: str
    lines: list[str] = field(default_factory=list)
    numbers: list[int] = field(default_factory=list)
    added: set[int] = field(default_factory=set)

    @property
    def content(self) -> str:
        """Text to scan."""
        return "\n".join(self.lines) + "\n"

    def locate(self, match: dict) -> dict:
        """The match with the line numbers of the file, and whether it is on an added line."""

        def number(line: int) -> int:
            return self.numbers[min(max(line, 1), len(self.numbers)) - 1]

        first = number(match["line"])
        located = match | {"line": first}
        last = first
        if match.get("line_end") is not None:
            last = located["line_end"] = max(first, number(match["line_end"]))
        located["added"] = any(line in self.added for line in range(first, last + 1))
        return located


def parse(diff: str) -> list[DiffFile]:
    """Files of a unified diff that have a new side, in order (deleted and binary files, and
    renames without a change, have none).

    Raises:
        ValueError: If the text is not a complete unified diff, or has too many files.
    """
    files: list[DiffFile] = []
    current: DiffFile | None = None
    old_left = new_left = number = 0
    hunks = 0
    for line in re.split(r"\r?\n", diff):
        if old_left or new_left:
            kind, text = line[:1], line[1:]
            if kind == "\\":  # "\ No newline at end of file"
                continue
            if kind == "-" and old_left:
                old_left -= 1
                continue
            # An empty context line may have lost its leading space
            if kind not in ("+", " ", "") or not new_left or (kind != "+" and not old_left):
                raise ValueError(f"Truncated or altered diff: {_EXPECTED}")
            new_left -= 1
            if kind != "+":
                old_left -= 1
            if current is not None:
                current.lines.append(text)
                current.numbers.append(number)
                if kind == "+":
                    current.added.add(number)
            number += 1
        elif line.startswith("diff --git "):
            current = None
        elif line.startswith("+++ "):
            path = _diff_path(line, "b/")
            current = DiffFile(path) if path else None
            if current is not None:
                files.append(current)
                if len(files) > MAX_DIFF_FILES:
                    raise ValueError(
                        f"Too many files in the diff (the limit is {MAX_DIFF_FILES}): send it in "
                        "several calls (git diff ... -- <paths>)"
                    )
        elif line.startswith("@@ "):
            header = _HUNK_RE.match(line)
            if header is None:
                raise ValueError(f"Unsupported diff hunk: {_EXPECTED}")
            hunks += 1
            old_left, new_left = int(header[2] or "1"), int(header[4] or "1")
            number = int(header[3])
            if current is not None and current.lines:
                # A blank line keeps two distant hunks from reading as one block
                current.lines.append("")
                current.numbers.append(current.numbers[-1])
    if old_left or new_left:
        raise ValueError(f"Truncated or altered diff: {_EXPECTED}")
    if not hunks and diff.strip() and "diff --git " not in diff:
        raise ValueError(f"Not a unified diff: {_EXPECTED}")
    return [entry for entry in files if entry.lines]
