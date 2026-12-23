"""Files of ``scan-codebase --changed``: those changed since a commit, and their neighbours.

A value followed from one file to another needs the files in between, not the whole repository:
the imports are read on the workstation (names only, no parser), and only the files that call the
changed ones or that they call are sent with them, nearest first, within a bound. A file taken by
mistake only costs its scan: the controller reports nothing about a context file unless a data
flow goes through a changed one.

Standard library only, like the rest of the client.
"""

import re
from collections.abc import Callable, Iterable, Sequence
from pathlib import PurePosixPath

# Neighbours sent with the changed files: number, total characters, and imports followed from a
# changed file (2: a route, its service and its data access, whichever of them changed). Small on
# purpose: the scan runs while the developer waits; the pipeline scans the whole repository
MAX_RELATED_FILES = 30
MAX_RELATED_CHARS = 300_000
MAX_DEPTH = 2
# A name shared by more files than this says nothing about which one is meant
MAX_HOMONYMS = 20

# Languages that import each other
_FAMILIES = {
    "python": "python",
    "typescript": "web",
    "javascript": "web",
    "angular": "web",
    "java": "jvm",
    "kotlin": "jvm",
    "go": "go",
    "csharp": "csharp",
    "php": "php",
    "ruby": "ruby",
    "rust": "rust",
}
# Families whose files use a class of the same package, or autoloaded, without an import
_CLASS_FAMILIES = frozenset({"jvm", "csharp", "php", "ruby"})
# Files that stand for their directory
_INDEX_NAMES = frozenset({"__init__", "index", "mod"})
_TEST_DIRS = frozenset({"test", "tests", "__tests__", "spec", "specs", "e2e"})
_TEST_NAME = re.compile(r"^test_|_test\.|\.(?:spec|test)\.|Tests?\.\w+$")

_IMPORT_LINE = re.compile(r"^[ \t]*(?:from|import|use|using|mod|pub)\b([^\n]{1,500})", re.M)
_PYTHON_BLOCK = re.compile(r"^[ \t]*from[ \t]+[\w.]+[ \t]+import[ \t]*\(([^)]{1,5000})\)", re.M)
_QUOTED = re.compile(
    r"(?:\bfrom|\bimport|\brequire(?:_relative|_once)?|\binclude(?:_once)?|\btemplateUrl:)"
    r"[ \t]*\(?[ \t]*['\"]([^'\"\n]{1,300})['\"]"
)
_GO_IMPORT = re.compile(
    r"^[ \t]*(?:import[ \t]+)?(?:[\w.]+[ \t]+)?\"([\w./-]{1,300})\"[ \t]*$", re.M
)
_WORD = re.compile(r"\w+")
_CLASS_NAME = re.compile(r"\b[A-Z]\w+")


def _stem(name: str) -> str:
    """File name without its last extension (``user.service.ts``: ``user.service``)."""
    return PurePosixPath(name).stem


def _is_test(path: str) -> bool:
    """Whether a file is a test: it calls the code, but no user input enters there."""
    parts = PurePosixPath(path).parts
    return bool(_TEST_DIRS & set(parts[:-1]) or _TEST_NAME.search(parts[-1]))


def _names(path: str, family: str) -> set[str]:
    """Names other files use to import this one."""
    pure = PurePosixPath(path)
    if family == "go":
        return {pure.parent.name}  # a Go package is a directory
    if pure.stem in _INDEX_NAMES:
        return {pure.parent.name}
    names = {pure.stem}
    if family == "ruby":
        names.add("".join(part.capitalize() for part in pure.stem.split("_")))
    return names


def _references(path: str, content: str, family: str) -> set[str]:
    """Names a file imports, or may use without an import."""
    if family == "go":
        found = {PurePosixPath(name).name for name in _GO_IMPORT.findall(content)}
        return found | {PurePosixPath(path).parent.name}
    found = set()
    for quoted in _QUOTED.findall(content):
        name = PurePosixPath(quoted).name
        found |= {name, _stem(name)}
    if family != "web":
        for text in [*_IMPORT_LINE.findall(content), *_PYTHON_BLOCK.findall(content)]:
            found.update(_WORD.findall(text))
    if family in _CLASS_FAMILIES:
        found.update(_CLASS_NAME.findall(content))
    return found


def _import_graph(
    files: Sequence[dict], language_of: Callable[[str], str | None]
) -> dict[str, set[str]]:
    """Files each file seems to import."""
    families = {
        entry["path"]: family
        for entry in files
        if (family := _FAMILIES.get(language_of(entry["path"]) or "")) is not None
    }
    index: dict[tuple[str, str], list[str]] = {}
    for path, family in families.items():
        for name in _names(path, family):
            index.setdefault((family, name), []).append(path)
    graph: dict[str, set[str]] = {}
    for entry in files:
        path = entry["path"]
        family = families.get(path)
        if family is None:
            continue
        references = _references(path, entry["content"], family)
        parent = PurePosixPath(path).parent
        targets = graph.setdefault(path, set())
        for name in references:
            found = index.get((family, name), [])
            if len(found) > 1:
                # Homonyms: the one of the same directory, or whose directory is imported too
                near = [
                    other
                    for other in found
                    if PurePosixPath(other).parent == parent
                    or PurePosixPath(other).parent.name in references
                ]
                found = near or found
            if len(found) <= MAX_HOMONYMS:
                targets.update(found)
        targets.discard(path)
    return graph


def related_files(
    files: Sequence[dict], changed: Iterable[str], language_of: Callable[[str], str | None]
) -> tuple[list[str], bool]:
    """Neighbours of the ``changed`` files among ``files`` (``path`` and ``content``).

    The callers of a changed file are followed up, and what it calls is followed down, never up
    then down: a file only used by the same caller is on no data flow of the change.

    Returns:
        Their paths, nearest first, and whether a bound left some out.
    """
    graph = _import_graph(files, language_of)
    callers: dict[str, set[str]] = {}
    for path, targets in graph.items():
        for target in targets:
            callers.setdefault(target, set()).add(path)
    sizes = {entry["path"]: len(entry["content"]) for entry in files}
    start = {path for path in changed if path in sizes}
    selected: list[str] = []
    seen = set(start)
    total = 0
    truncated = False
    down, up = set(start), set(start)
    for _ in range(MAX_DEPTH):
        down = {t for path in down for t in graph.get(path, ()) if not _is_test(t)}
        up = {t for path in up for t in callers.get(path, ()) if not _is_test(t)}
        for path in [*sorted(down - seen), *sorted(up - seen - down)]:
            if len(selected) >= MAX_RELATED_FILES or total + sizes[path] > MAX_RELATED_CHARS:
                truncated = True
                continue
            selected.append(path)
            total += sizes[path]
        seen |= down | up
    return selected, truncated
