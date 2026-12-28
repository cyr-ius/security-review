"""OpenGrep adapter for controller-side whole-codebase scans.

The adapter writes the already bounded source payload to a private temporary workspace,
executes OpenGrep without a shell, and returns normalized matches. It never executes scanned
source files. Rule packs are supplied by the operator in the configured rules directory.
"""

import json
import logging
import os
import re
import shutil
import signal
import subprocess
import tempfile
import threading
from collections import Counter
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from pathlib import Path, PurePosixPath
from typing import Any

from ..config import get_settings
from ..rules.scanner import redact_secrets
from ..storage.models import MAX_INCOMPLETE_RULES

logger = logging.getLogger(__name__)

_SEVERITY = {
    "ERROR": "high",
    "WARNING": "medium",
    "INFO": "low",
    "INVENTORY": "info",
}
_CWE = re.compile(r"CWE-?([0-9]+)", re.IGNORECASE)
# Scans running in this process, bounded by SECREVIEW_OPENGREP_MAX_CONCURRENT_SCANS
# Scans running per pool: the codebase scans and the fragments of scan_code have their own slots
_running = {"codebase": 0, "fragment": 0}
_running_lock = threading.Lock()


class OpenGrepError(RuntimeError):
    """OpenGrep could not complete a scan or returned invalid output."""


class ScanMatches(dict[str, list[dict[str, Any]]]):
    """Matches of a scan by relative path, whether OpenGrep ran every rule to its end, and the
    rules it gave up (see storage.models.IncompleteRule). A scan without any may still not be
    ``complete``: the interfile analysis failed or stopped."""

    complete = True

    def __init__(self) -> None:
        super().__init__()
        self.incomplete_rules: list[dict[str, Any]] = []


class OpenGrepBusyError(OpenGrepError):
    """Every OpenGrep scan slot is taken: the caller should retry later."""


def subprocess_env(home: str) -> dict[str, str]:
    """Minimal environment of an OpenGrep process, with a private ``HOME``.

    The locale is UTF-8: without it, OpenGrep 1.x reads the rule files as ASCII and a single
    non-ASCII character in one rule fails every scan (exit 2).
    """
    return {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": home,
        "NO_COLOR": "1",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
    }


def free_slots() -> tuple[int, int]:
    """Free OpenGrep slots of this process: codebase scans and scan_code fragments."""
    settings = get_settings()
    with _running_lock:
        return (
            max(0, settings.opengrep_max_concurrent_scans - _running["codebase"]),
            max(0, settings.opengrep_max_concurrent_fragment_scans - _running["fragment"]),
        )


@contextmanager
def _scan_slot(limit: int, pool: str = "codebase") -> Iterator[None]:
    """Hold one of the ``limit`` scan slots of ``pool``, refusing the scan when none is free."""
    with _running_lock:
        if _running[pool] >= limit:
            raise OpenGrepBusyError("OpenGrep is busy with other scans; retry later")
        _running[pool] += 1
    try:
        yield
    finally:
        with _running_lock:
            _running[pool] -= 1


def _run(
    command: list[str], *, cwd: Path, env: dict[str, str], timeout: int
) -> subprocess.CompletedProcess[str]:
    """Run OpenGrep in its own process group, killing the whole group on timeout.

    OpenGrep forks workers (``--jobs``): killing only the main process would leave them running.
    """
    with subprocess.Popen(
        command,
        cwd=cwd,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        start_new_session=True,
    ) as process:
        try:
            stdout, stderr = process.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            # The group may already be gone if OpenGrep ended right at the deadline
            with suppress(ProcessLookupError):
                os.killpg(process.pid, signal.SIGKILL)
            process.communicate()
            raise
    return subprocess.CompletedProcess(command, process.returncode, stdout, stderr)


def _safe_relative_path(value: str) -> PurePosixPath:
    """Validate a client-provided source path before writing it into the workspace."""
    path = PurePosixPath(value.replace("\\", "/"))
    if path.is_absolute() or not path.parts or any(part in ("", ".", "..") for part in path.parts):
        raise ValueError("Invalid source path in code scan")
    if path.parts[0].endswith(":"):
        raise ValueError("Invalid source path in code scan")
    return path


def _cwe(metadata: Any) -> str | None:
    """Extract one CWE identifier from OpenGrep rule metadata."""
    if not isinstance(metadata, dict):
        return None
    value = metadata.get("cwe")
    values = value if isinstance(value, list) else [value]
    for item in values:
        if isinstance(item, str):
            match = _CWE.search(item)
            if match:
                return f"CWE-{match.group(1)}"
    return None


def _check_id_prefix(rules_dir: Path) -> str:
    """Prefix OpenGrep adds to the rule ids of a ``--config`` directory: its path, dotted.

    ``/var/lib/secreview/rules/opengrep`` turns rule ``x`` into
    ``var.lib.secreview.rules.opengrep.x``, which would hide the rule id once truncated.
    """
    return ".".join(rules_dir.parts[1:]) + "."


def _dataflow_evidence(extra: dict[str, Any]) -> dict[str, Any] | None:
    """Extract taint source, intermediate and sink locations without retaining code snippets."""
    trace = extra.get("dataflow_trace")
    if not isinstance(trace, (dict, list)):
        return None

    locations: list[dict[str, Any]] = []

    def visit(value: Any, role: str = "intermediate") -> None:
        if len(locations) >= 128:
            return
        if isinstance(value, list):
            for item in value:
                visit(item, role)
            return
        if not isinstance(value, dict):
            return

        # OpenGrep 2.x JSON traces are ordered steps with kind, location and nested children.
        # Keep the older Semgrep-compatible object shape as a migration fallback.
        kind = value.get("kind")
        if isinstance(kind, str):
            step_role = {
                "source": "source",
                "source_in_call": "source",
                "sink": "sink",
                "sink_in_call": "sink",
            }.get(kind, role)
            location = value.get("location")
            if isinstance(location, dict):
                path = location.get("path")
                start = location.get("start")
                line = start.get("line") if isinstance(start, dict) else None
                if (
                    isinstance(path, str)
                    and isinstance(line, int)
                    and not isinstance(line, bool)
                    and line > 0
                ):
                    locations.append({"path": path, "line": line, "role": step_role})
            visit(value.get("children", []), "intermediate")
            return

        location = value.get("location")
        if isinstance(location, dict):
            path = location.get("path")
            start = location.get("start")
            line = start.get("line") if isinstance(start, dict) else None
            if (
                isinstance(path, str)
                and isinstance(line, int)
                and not isinstance(line, bool)
                and line > 0
            ):
                locations.append({"path": path, "line": line, "role": role})
        for key, child in value.items():
            child_role = {
                "taint_source": "source",
                "intermediate_vars": "intermediate",
                "taint_sink": "sink",
            }.get(key, role)
            if key != "location":
                visit(child, child_role)

    visit(trace)
    if not locations:
        return None
    # Preserve order while removing duplicate locations emitted by nested trace nodes.
    unique = list({(node["path"], node["line"], node["role"]): node for node in locations}.values())
    return {"schema_version": 1, "engine": "opengrep", "trace": unique[:128]}


def _relative_trace_paths(
    evidence: dict[str, Any] | None, workspace: Path
) -> dict[str, Any] | None:
    """Keep only safe, repository-relative paths that belong to the scan workspace."""
    if evidence is None:
        return None
    trace = []
    for node in evidence["trace"]:
        try:
            candidate = Path(node["path"])
            if candidate.is_absolute():
                path = candidate.resolve().relative_to(workspace.resolve()).as_posix()
            else:
                path = _safe_relative_path(node["path"]).as_posix()
                if not workspace.joinpath(*PurePosixPath(path).parts).is_file():
                    continue
        except OSError, ValueError:
            continue
        trace.append({"path": path, "line": node["line"], "role": node["role"]})
    return {**evidence, "trace": trace} if trace else None


def _normalize_result(
    item: dict[str, Any], rule_prefix: str = ""
) -> tuple[str, dict[str, Any]] | None:
    """Convert one OpenGrep JSON result to the internal per-file match format."""
    path = item.get("path")
    extra = item.get("extra")
    start = item.get("start")
    end = item.get("end")
    if not isinstance(path, str) or not isinstance(extra, dict) or not isinstance(start, dict):
        return None
    line = start.get("line")
    if not isinstance(line, int) or line < 1:
        return None
    message = extra.get("message")
    check_id = item.get("check_id")
    if not isinstance(message, str) or not isinstance(check_id, str):
        return None
    if rule_prefix and check_id.startswith(rule_prefix):
        check_id = check_id[len(rule_prefix) :]
    severity_name = str(extra.get("severity", "WARNING")).upper()
    severity = _SEVERITY.get(severity_name, "medium")
    metadata = extra.get("metadata")
    lines = extra.get("lines")
    evidence = redact_secrets(lines) if isinstance(lines, str) else ""
    end_line = end.get("line") if isinstance(end, dict) else line
    if not isinstance(end_line, int) or end_line < line:
        end_line = line
    finding = {
        "title": message[:200],
        "description": message,
        "severity": severity,
        "rule_id": f"OPENGREP:{check_id}"[:60],
        "cwe": _cwe(metadata),
        "line": line,
        "line_end": end_line,
        "excerpt": evidence[:2000],
        "advice": (
            "Review the matched code and apply the remediation described by the OpenGrep rule."
        ),
    }
    if dataflow := _dataflow_evidence(extra):
        finding["analysis_evidence"] = dataflow
    return path, finding


def _interfile_options(settings: Any) -> list[str]:
    """Options of a codebase scan that follows taint from one file to another, if enabled.

    The depth is always given: it overrides the taint_interfile_depth of every rule, so that a
    rule cannot ask for an unbounded search (-1).
    """
    if not settings.opengrep_interfile:
        return []
    return [
        "--enable-interfile",
        "--interfile-depth",
        str(settings.opengrep_interfile_depth),
        "--interfile-timeout",
        str(settings.opengrep_interfile_timeout_seconds),
    ]


# Errors of the JSON output that mean a rule was given up, on a file or on the whole project
_GIVEN_UP = {"Out of memory": "out_of_memory", "Timeout": "timeout"}
_LOGGABLE_RULE_ID = re.compile(r"[a-zA-Z0-9._-]{1,80}")
# Rule ids named in one log line
_MAX_LOGGED_RULES = 20


# Errors after which another scan of the same files may find more: a limit of time or memory
_LIMIT_REACHED = re.compile(r"time.?out|memory|overflow", re.IGNORECASE)
# The depth of the interfile search is a setting: another scan stops at the same place
_STOPPED_AT_DEPTH = "interfile search stopped at depth"


def _is_complete(payload: dict[str, Any]) -> bool:
    """False when the output reports rules given up for lack of time or memory, or an interfile
    analysis that failed or ran out of time.

    A file left out of the interfile graph does not count: the second pass covers it.
    """
    errors = payload.get("errors")
    for error in errors if isinstance(errors, list) else []:
        if not isinstance(error, dict):
            continue
        if _LIMIT_REACHED.search(str(error.get("type", ""))):
            return False
        message = str(error.get("message", ""))
        if (
            "interfile" in message.lower()
            and not _ABSENT_FROM_GRAPH.search(message)
            and _STOPPED_AT_DEPTH not in message
        ):
            return False
    return True


def _given_up_rules(payloads: list[dict[str, Any]], rule_prefix: str) -> list[dict[str, Any]]:
    """Log and return the rules OpenGrep gave up for lack of memory or time in the passes of a
    scan, whose findings may be missing (see storage.models.IncompleteRule).

    OpenGrep still exits with status 0: only the ``errors`` of its output tell it. The counts
    and the rule ids are logged, never the messages nor the paths of the scanned code. An id
    without ``rule_prefix`` is only counted: it may hold the path of the rules directory.
    """
    counts: Counter[tuple[str, str]] = Counter()
    for payload in payloads:
        errors = payload.get("errors")
        for error in errors if isinstance(errors, list) else []:
            kind = error.get("type") if isinstance(error, dict) else None
            if not isinstance(kind, str) or kind not in _GIVEN_UP:
                continue
            rule_id = error.get("rule_id")
            name = ""
            if isinstance(rule_id, str) and rule_id.startswith(rule_prefix):
                name = rule_id.removeprefix(rule_prefix)
            counts[kind, name if _LOGGABLE_RULE_ID.fullmatch(name) else ""] += 1
    for kind in _GIVEN_UP:
        given_up = {name: count for (reason, name), count in counts.items() if reason == kind}
        if not given_up:
            continue
        names = sorted(name for name in given_up if name)
        shown = names[:_MAX_LOGGED_RULES]
        if len(names) > len(shown):
            shown.append(f"and {len(names) - len(shown)} more")
        logger.warning(
            "OpenGrep scan incomplete, findings may be missing: %s x %s (rules: %s)",
            kind,
            sum(given_up.values()),
            ", ".join(shown) or "not named",
        )
    return [
        {"reason": _GIVEN_UP[kind], "rule_id": name, "count": count}
        for (kind, name), count in sorted(counts.items())
    ][:MAX_INCOMPLETE_RULES]


_ABSENT_FROM_GRAPH = re.compile(r"(\d+) (\w+) targets under .* absent from the interfile graph")


def _log_interfile_warnings(payload: dict[str, Any]) -> bool:
    """Log what the interfile analysis could not cover, as counts only.

    OpenGrep reports two kinds of warnings. A search stopped at its depth or time limit keeps
    its matches, but a longer flow may have been missed. A file left out of the interfile graph
    (a TypeScript project of its own, for example) is worse: the interfile taint rules do not
    run on it at all, so findings of a scan without the interfile analysis may be missing.
    Only counts and languages are logged, not the messages, which carry paths of the scanned
    code.

    Returns:
        Whether files were left out of the interfile graph.
    """
    errors = payload.get("errors")
    if not isinstance(errors, list):
        return False
    incomplete = 0
    absent: dict[str, int] = {}
    for error in errors:
        if not isinstance(error, dict):
            continue
        message = str(error.get("message", ""))
        if match := _ABSENT_FROM_GRAPH.search(message):
            language = match.group(2)
            absent[language] = absent.get(language, 0) + int(match.group(1))
        elif "interfile" in message.lower():
            incomplete += 1
    if incomplete:
        logger.info("OpenGrep interfile analysis was incomplete for %s rule(s)", incomplete)
    for language, count in sorted(absent.items()):
        logger.info(
            "OpenGrep left %s %s file(s) out of the interfile graph; scanning again without "
            "the interfile analysis",
            count,
            language,
        )
    return bool(absent)


def _run_pass(
    binary: str,
    rules_dir: Path,
    workspace: Path,
    temporary: str,
    fragment: bool,
    interfile: bool,
) -> dict[str, Any]:
    """Run one OpenGrep scan of the workspace and return its parsed JSON output.

    Raises:
        OpenGrepError: If the scan times out, fails or returns an unexpected output.
    """
    settings = get_settings()
    command = [
        binary,
        "scan",
        "--json",
        "--config",
        str(rules_dir),
        "--jobs",
        "1" if fragment else str(settings.opengrep_jobs),
        "--max-memory",
        str(
            settings.opengrep_fragment_max_memory_mb
            if fragment
            else settings.opengrep_max_memory_mb
        ),
        *(["--taint-intrafile"] if settings.opengrep_taint_intrafile else []),
        *(_interfile_options(settings) if interfile else []),
        str(workspace),
    ]
    try:
        process = _run(
            command,
            cwd=workspace,
            timeout=settings.opengrep_timeout_seconds,
            env=subprocess_env(temporary),
        )
    except subprocess.TimeoutExpired as exc:
        raise OpenGrepError("OpenGrep scan exceeded its configured time limit") from exc
    if process.returncode not in (0, 1):
        logger.warning("OpenGrep exited with status %s", process.returncode)
        raise OpenGrepError("OpenGrep scan failed; see controller logs")
    try:
        payload = json.loads(process.stdout)
    except json.JSONDecodeError as exc:
        raise OpenGrepError("OpenGrep returned invalid JSON") from exc
    results = payload.get("results") if isinstance(payload, dict) else None
    if not isinstance(results, list):
        raise OpenGrepError("OpenGrep JSON output has no results list")
    return payload


def scan_files(
    files: list[tuple[str, str]], fragment: bool = False, rules_dir: Path | None = None
) -> ScanMatches:
    """Run OpenGrep on bounded source files and return matches indexed by relative path.

    The rules are the files of ``rules_dir``, a copy of the rules of the database (see
    engines.opengrep_snapshots); without it, OpenGrep has no rule to run.

    A ``fragment`` of scan_code takes a slot of SECREVIEW_OPENGREP_MAX_CONCURRENT_FRAGMENT_SCANS,
    so that the agents never use the slots of the codebase scans of the pipelines. It is one
    small file: it runs on one core and within SECREVIEW_OPENGREP_FRAGMENT_MAX_MEMORY_MB, so
    that the fragments scanned at the same time fit beside a codebase scan.

    Without any YAML rule installed there is nothing to run: the engine is skipped, so that it
    can be enabled before an administrator adds rules.

    The matches are not ``complete`` when OpenGrep gave up rules, or when its interfile analysis
    failed: another scan of the same files may find more.

    Raises:
        OpenGrepError: If rules are installed but the executable or scan output is unavailable.
    """
    settings = get_settings()
    if not settings.opengrep_enabled:
        return ScanMatches()
    if rules_dir is None:
        return ScanMatches()
    rules_dir = rules_dir.resolve()
    if not rules_dir.is_dir() or not any(rules_dir.rglob("*.y*ml")):
        return ScanMatches()
    binary = shutil.which(settings.opengrep_binary)
    if not binary or not Path(binary).is_file():
        raise OpenGrepError("OpenGrep rules are installed but its executable is unavailable")

    matches = ScanMatches()
    try:
        with (
            _scan_slot(
                settings.opengrep_max_concurrent_fragment_scans
                if fragment
                else settings.opengrep_max_concurrent_scans,
                "fragment" if fragment else "codebase",
            ),
            tempfile.TemporaryDirectory(prefix="secreview-opengrep-") as temporary,
        ):
            workspace = Path(temporary) / "source"
            workspace.mkdir(mode=0o700)
            for name, content in files:
                relative = _safe_relative_path(name)
                destination = workspace.joinpath(*relative.parts)
                destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                destination.write_text(content, encoding="utf-8", errors="replace")
            interfile = settings.opengrep_interfile and not fragment
            payloads: list[dict[str, Any]] = []
            if interfile:
                try:
                    payloads.append(
                        _run_pass(binary, rules_dir, workspace, temporary, fragment, True)
                    )
                except OpenGrepError as exc:
                    # The interfile analysis must never cost the scan: same scan without it
                    logger.warning("%s with the interfile analysis; scanning without it", exc)
                    matches.complete = False
            # A file left out of the interfile graph got no taint rule: the scan without the
            # interfile analysis covers it, so that enabling the option never loses a finding
            if not payloads or _log_interfile_warnings(payloads[0]):
                payloads.append(_run_pass(binary, rules_dir, workspace, temporary, fragment, False))
            rule_prefix = _check_id_prefix(rules_dir)
            matches.incomplete_rules = _given_up_rules(payloads, rule_prefix)
            for payload in payloads:
                matches.complete = matches.complete and _is_complete(payload)
            seen: set[tuple[str, str, Any, Any]] = set()
            for item in (item for payload in payloads for item in payload["results"]):
                if not isinstance(item, dict):
                    continue
                normalized = _normalize_result(item, rule_prefix)
                if normalized is None:
                    continue
                result_path, finding = normalized
                absolute = Path(result_path)
                try:
                    if absolute.is_absolute():
                        relative_path = (
                            absolute.resolve().relative_to(workspace.resolve()).as_posix()
                        )
                    else:
                        relative_path = _safe_relative_path(result_path).as_posix()
                        if not workspace.joinpath(*PurePosixPath(relative_path).parts).is_file():
                            continue
                except OSError, ValueError:
                    continue
                if "analysis_evidence" in finding:
                    finding["analysis_evidence"] = _relative_trace_paths(
                        finding["analysis_evidence"], workspace
                    )
                    if finding["analysis_evidence"] is None:
                        finding.pop("analysis_evidence")
                key = (relative_path, finding["rule_id"], finding["line"], finding["line_end"])
                if key in seen:
                    continue
                seen.add(key)
                matches.setdefault(relative_path, []).append(finding)
    except (OSError, ValueError) as exc:
        raise OpenGrepError("Could not prepare the OpenGrep scan workspace") from exc
    return matches
