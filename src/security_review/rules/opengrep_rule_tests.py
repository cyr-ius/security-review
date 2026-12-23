"""Test of an OpenGrep rule proposed by an agent against its own test code (Controller server).

The MCP server never runs OpenGrep: the tool propose_opengrep_rule sends the rule and its test
code to ``POST /api/v1/scan/rule-tests`` before it stores the proposal, so that the agent
corrects a rule that misses its ``ruleid:`` cases or matches its ``ok:`` cases. Nothing is
stored nor installed here, and the decision stays with a person (see opengrep_proposals).

The rule comes from an agent and no person has read it yet. Only the plain search and taint
modes run: the other ones can load other rules or files. The test runs within the time and
memory limits of a scan_code fragment, one test at a time in each process.
"""

import logging
import re
import tempfile
import threading
from pathlib import Path
from typing import Any

import yaml

from ..config import get_settings
from ..engines import opengrep
from . import opengrep_proposals, opengrep_rule_store

logger = logging.getLogger(__name__)

PASSED, FAILED, UNTESTED = "passed", "failed", "untested"
MAX_DETAIL_CHARS = 2000
# Lines named in the detail of a failed test
_MAX_LINES = 20
_MODES = frozenset({None, "search", "taint"})
_REFUSED_KEYS = frozenset({"join", "validators"})
# Name of the file that holds the test code: OpenGrep picks its rules from it
_FILE_NAMES = {
    "python": "fragment.py",
    "java": "Fragment.java",
    "typescript": "fragment.ts",
    "javascript": "fragment.js",
    "go": "fragment.go",
    "csharp": "Fragment.cs",
    "rust": "fragment.rs",
    "php": "fragment.php",
    "ruby": "fragment.rb",
    "kotlin": "Fragment.kt",
    "terraform": "fragment.tf",
    "yaml": "fragment.yaml",
    "json": "fragment.json",
    "dockerfile": "Dockerfile",
    "html": "fragment.html",
    "xml": "fragment.xml",
    "bash": "fragment.sh",
    "generic": "fragment.txt",
    "regex": "fragment.txt",
}
_ALIASES = {
    "py": "python",
    "python3": "python",
    "ts": "typescript",
    "js": "javascript",
    "golang": "go",
    "c#": "csharp",
    "rs": "rust",
    "rb": "ruby",
    "kt": "kotlin",
    "tf": "terraform",
    "hcl": "terraform",
    "docker": "dockerfile",
    "sh": "bash",
}
_ANNOTATION = re.compile(r"(?:#|//|--|/\*|<!--|\{#)\s*(ruleid|ok)\s*:(.*)")
_IDS = re.compile(r"[\w.-]+")
_running = threading.Lock()


def _result(status: str, detail: str) -> dict[str, str]:
    """Outcome of a test, its detail bounded."""
    return {"status": status, "detail": detail[:MAX_DETAIL_CHARS]}


def annotated_lines(rule_id: str, test_code: str) -> tuple[set[int], set[int]]:
    """Lines the rule must match and lines it must not match, from the ``ruleid:`` and ``ok:``
    comments that name it: each applies to the next line that is not such a comment."""
    expected: set[int] = set()
    safe: set[int] = set()
    waiting: set[str] = set()
    for number, line in enumerate(test_code.split("\n"), 1):
        if match := _ANNOTATION.match(line.strip()):
            if rule_id in _IDS.findall(match.group(2)):
                waiting.add(match.group(1))
            continue
        if "ruleid" in waiting:
            expected.add(number)
        if "ok" in waiting:
            safe.add(number)
        waiting.clear()
    return expected, safe


def _file_name(rule: dict[str, Any]) -> str | None:
    """File name of the test code for the first known language of the rule."""
    languages = rule.get("languages")
    for language in languages if isinstance(languages, list) else []:
        name = str(language).lower()
        if name := _FILE_NAMES.get(_ALIASES.get(name, name)):
            return name
    return None


def _untestable(rule: dict[str, Any], content: str) -> str | None:
    """Why the rule is not run before a person has read it (None: it can be)."""
    if rule.get("mode") not in _MODES or _REFUSED_KEYS & set(rule):
        return "Only the rules of the search and taint modes are tested"
    # Nested aliases can grow a small file to gigabytes once OpenGrep expands them
    if any(isinstance(token, yaml.AliasToken) for token in yaml.scan(content)):
        return "A rule with YAML aliases is not tested"
    if _file_name(rule) is None:
        return "The language of the rule is not tested"
    return None


def _lines(numbers: set[int]) -> str:
    """Line numbers in order, bounded."""
    ordered = sorted(numbers)
    more = ", ..." if len(ordered) > _MAX_LINES else ""
    return ", ".join(map(str, ordered[:_MAX_LINES])) + more


def run_test(rule_id: str, content: str, test_code: str) -> dict[str, str]:
    """Run a proposed rule on its test code.

    Returns:
        ``status`` (``passed``, ``failed``, or ``untested`` for a rule that is not run) and
        ``detail``, with line numbers of the test code but never its text.

    Raises:
        opengrep.OpenGrepError: If OpenGrep is disabled, unavailable or busy.
    """
    settings = get_settings()
    if not settings.opengrep_enabled or not settings.opengrep_max_concurrent_fragment_scans:
        raise opengrep.OpenGrepError("OpenGrep is not enabled on the Controller server")
    if len(test_code) > settings.max_content_chars:
        return _result(FAILED, f"The test code exceeds {settings.max_content_chars} characters")
    try:
        rule = opengrep_proposals.check_rule(rule_id, content)
    except ValueError as exc:
        return _result(FAILED, str(exc))
    if reason := _untestable(rule, content):
        return _result(UNTESTED, reason)
    expected, safe = annotated_lines(rule_id, test_code)
    if not expected or not safe:
        return _result(
            FAILED,
            f"The test code needs at least one `ruleid: {rule_id}` case and one `ok: {rule_id}` "
            "case, each comment on the line before the code",
        )
    if not _running.acquire(blocking=False):
        raise opengrep.OpenGrepBusyError("Another OpenGrep rule is being tested; retry later")
    try:
        found = _matched_lines(rule_id, content, rule, test_code)
    except ValueError as exc:
        return _result(FAILED, f"OpenGrep refuses the rule: {exc}")
    finally:
        _running.release()
    problems = []
    if missed := expected - found:
        problems.append(f"no match on the `ruleid:` line(s) {_lines(missed)}")
    if wrong := safe & found:
        problems.append(f"match on the `ok:` line(s) {_lines(wrong)}")
    if problems:
        return _result(FAILED, "On the test code: " + "; ".join(problems))
    return _result(PASSED, f"{len(expected)} `ruleid:` and {len(safe)} `ok:` case(s) checked")


def _matched_lines(rule_id: str, content: str, rule: dict[str, Any], test_code: str) -> set[int]:
    """First line of each match of the rule in the test code.

    Raises:
        ValueError: If OpenGrep refuses the rule.
        opengrep.OpenGrepError: If OpenGrep cannot run.
    """
    try:
        opengrep_rule_store.validate_rule(rule_id, content)
    except RuntimeError as exc:
        raise opengrep.OpenGrepError(str(exc)) from exc
    if "paths" in rule:
        # The file name of the test code is ours: it must not decide whether the rule runs
        tested = {key: value for key, value in rule.items() if key != "paths"}
        content = yaml.safe_dump({"rules": [tested]}, allow_unicode=True, sort_keys=False)
    name = _file_name(rule) or ""
    with tempfile.TemporaryDirectory(prefix="secreview-opengrep-test-") as temporary:
        (Path(temporary) / "rule.yaml").write_text(content, encoding="utf-8")
        matches = opengrep.scan_files([(name, test_code)], True, Path(temporary))
    return {match["line"] for match in matches.get(name, [])}
