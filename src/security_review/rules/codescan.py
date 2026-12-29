"""Whole-codebase pattern scan, run by the controller on the files sent by ``security-review-ci``.

The client (``ci_client.collect_sources``) lists and reads the files of a directory chosen by the
operator and sends their content to ``POST /api/v1/ci/scan/code``; this module scans that
content with the active rules and stores the matches as a report. It never reads the disk: the
paths are only labels, and the language of each file is detected again from its name.
Like ``scan_code``, the matches are leads to verify, not confirmed vulnerabilities.
"""

from collections.abc import Collection, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime

from ..ci_client import detect_language
from ..config import get_settings
from ..engines import backend
from ..engines.local import Source
from ..reports import sarif, services
from ..storage.models import (
    SEVERITY_RANK,
    FindingCreate,
    FindingPublic,
    FindingStatus,
    IncompleteRule,
    ReviewType,
    ScannedFile,
    Severity,
)
from . import scanner

# Files not scanned listed in the scope of a stored report
MAX_SKIPPED_IN_SCOPE = 50
REVIEWER = "security-review-ci scan-codebase"
# Steps of a data flow shown with a match
MAX_FLOW_STEPS = 20


@dataclass(frozen=True)
class SourceFile:
    """A file sent by the client: its relative path (a label) and its content."""

    path: str
    content: str


def _trace(match: dict) -> list[dict]:
    """Locations of the data flow of an OpenGrep match (empty without one)."""
    return (match.get("analysis_evidence") or {}).get("trace") or []


def _show_flows(files: list[dict]) -> None:
    """Add to each match the steps of a data flow that goes through several files."""
    for entry in files:
        for match in entry["matches"]:
            steps = _trace(match)
            if len({step["path"] for step in steps}) > 1:
                labels = dict.fromkeys(f"{step['path']}:{step['line']}" for step in steps)
                match["flow"] = list(labels)[:MAX_FLOW_STEPS]


def _without_context(files: list[dict], context: Collection[str]) -> list[dict]:
    """The scanned files, and among the ``context`` ones only the matches whose data flow goes
    through a file that is not one of them."""
    kept = []
    for entry in files:
        if entry["file"] in context:
            matches = [
                match
                for match in entry["matches"]
                if any(step["path"] not in context for step in _trace(match))
            ]
            if not matches:
                continue
            entry = entry | {"matches": matches, "suppressed": []}
        kept.append(entry)
    return kept


def _with_reasons(content: str, suppressed: list[dict]) -> list[dict]:
    """The suppressed matches with the reason their ``secreview:ignore`` marker gives (copies:
    the matches may come from the result cache)."""
    if not suppressed:
        return []
    lines = content.splitlines()
    return [
        match | {"reason": scanner.marker_reason("".join(lines[match["line"] - 1 : match["line"]]))}
        for match in suppressed
    ]


def scan_files(
    files: Sequence[SourceFile],
    skipped: Sequence[tuple[str, str]] = (),
    listing: str = "git",
    root: str = ".",
    excluded: int = 0,
    unsupported: int = 0,
    context: Collection[str] = (),
) -> dict:
    """Scan the files sent by the client with the active rules.

    Args:
        files: Files read by the client.
        skipped: Files the client could not send, with the reason (binary, too large...).
        listing: How the client listed the files (``git`` or ``walk``).
        root: Scanned directory, as given to the client (only shown in the report).
        excluded: Files skipped by an exclusion glob of the client (counted only).
        unsupported: Files of a type the scan does not support, counted by the client.
        context: Paths of the files only sent to follow the data flows of the others.

    Returns:
        The matches per file, the suppressed matches, the files skipped with their reason,
        and totals.

    Raises:
        ValueError: If there are more files than SECREVIEW_MAX_SCAN_FILES.
    """
    settings = get_settings()
    if len(files) + len(skipped) > settings.max_scan_files:
        raise ValueError(
            f"Too many files ({len(files) + len(skipped)}); the limit is "
            f"{settings.max_scan_files} (SECREVIEW_MAX_SCAN_FILES): exclude some of them"
        )
    sources: list[Source] = []
    not_scanned = [{"file": path, "reason": reason} for path, reason in skipped]
    for source in files:
        language = detect_language(source.path)
        if language is None:
            unsupported += 1
            continue
        if len(source.content) > settings.max_scan_file_chars:
            reason = f"larger than {settings.max_scan_file_chars} characters on the controller"
            not_scanned.append({"file": source.path, "reason": reason})
            continue
        sources.append(Source(source.path, language, source.content))
    # The rules, then OpenGrep when enabled, here or on the scan engines (engines.backend)
    scanned = backend.scan(sources)
    results = [
        {
            "file": source.path,
            "language": source.language,
            "lines": len(source.content.splitlines()),
            **entry,
            "suppressed": _with_reasons(source.content, entry["suppressed"]),
        }
        for source, entry in zip(sources, scanned["files"], strict=True)
    ]
    _show_flows(results)
    context = frozenset(context)
    own = [entry for entry in results if entry["file"] not in context]
    context_files = len(results) - len(own)
    results = _without_context(results, context)

    by_severity = {s.value: 0 for s in Severity}
    for entry in results:
        for match in entry["matches"]:
            by_severity[match["severity"]] += 1
    return {
        "root": root,
        "listing": listing,
        "files_scanned": len(own),
        "context_files": context_files,
        "files_skipped": len(not_scanned) + excluded,
        "files_unsupported": unsupported,
        "lines_scanned": sum(f["lines"] for f in own),
        "matches_count": sum(len(f["matches"]) for f in results),
        "suppressed_count": sum(len(f["suppressed"]) for f in results),
        "by_severity": by_severity,
        "files": results,
        "skipped": not_scanned,
        # Absent from the answer of an older scan engine
        "incomplete_rules": scanned.get("incomplete_rules") or [],
    }


# Name of the temporary file OpenGrep scans for a fragment of each language: OpenGrep picks its
# rules from the file name, never shown to the caller
_FRAGMENT_NAMES = {
    "python": "fragment.py",
    "java": "Fragment.java",
    "typescript": "fragment.ts",
    "javascript": "fragment.js",
    "angular": "fragment.component.ts",
    "go": "fragment.go",
    "csharp": "Fragment.cs",
    "rust": "fragment.rs",
    "php": "fragment.php",
    "ruby": "fragment.rb",
    "kotlin": "Fragment.kt",
    "android": "AndroidManifest.xml",
    "terraform": "fragment.tf",
    "config": "fragment.conf",
    "yaml": "fragment.yaml",
    "docker": "Dockerfile",
    "gitlab-ci": ".gitlab-ci.yml",
    "jenkins": "Jenkinsfile",
    "agent-instructions": "AGENTS.md",
}


def scan_content(content: str, language: str) -> dict:
    """Scan one fragment sent by the MCP server (scan_code) with the active rules, then with the
    OpenGrep rules when the engine is enabled and SECREVIEW_OPENGREP_MAX_CONCURRENT_FRAGMENT_SCANS
    is not 0, here or on the scan engines (engines.backend).

    Raises:
        ValueError: If the content is above SECREVIEW_MAX_CONTENT_CHARS or the language unknown.
        opengrep.OpenGrepError: If OpenGrep is enabled with rules but cannot run, or no scan
            engine scanned the fragment.
    """
    settings = get_settings()
    limit = settings.max_content_chars
    if len(content) > limit:
        raise ValueError(f"Content too large ({len(content)} chars); the limit is {limit}")
    language = scanner.normalize_language(language)
    scanned = backend.scan([Source(_FRAGMENT_NAMES[language], language, content)], fragment=True)
    matches, suppressed = scanned["files"][0]["matches"], scanned["files"][0]["suppressed"]
    engines = scanned["engines"]
    return {
        "language": language,
        "lines_scanned": len(content.splitlines()),
        "matches": matches,
        "suppressed": suppressed,
        "engines": engines,
    }


def blocking_count(result: dict, fail_on: Severity) -> int:
    """Count the matches whose severity reaches the threshold (without a project: see
    services.scan_verdict for the verdict of a project scan)."""
    threshold = SEVERITY_RANK[fail_on]
    return sum(
        1
        for entry in result["files"]
        for match in entry["matches"]
        if SEVERITY_RANK[Severity(match["severity"])] >= threshold
    )


_SECRET_CWES = frozenset({"CWE-259", "CWE-321", "CWE-798"})


def _category(language: str, cwe: str | None) -> str:
    """Pick the finding category from the file language and the rule CWE."""
    if cwe in _SECRET_CWES:
        return "secret"
    if language in ("config", "yaml", "docker", "gitlab-ci", "jenkins", "agent-instructions"):
        return "configuration"
    return "code"


def _to_finding(entry: dict, match: dict) -> FindingCreate:
    """Convert a match of a file to a finding."""
    return FindingCreate(
        title=match["title"],
        severity=Severity(match["severity"]),
        rule_id=match["rule_id"],
        category=_category(entry["language"], match["cwe"]),
        cwe=match["cwe"] or None,
        file_path=entry["file"],
        line_start=match["line"],
        line_end=match.get("line_end", match["line"]),
        description=match.get(
            "description",
            f"{match['title']}: pattern match found by the codebase scan. "
            "It is a lead: confirm it by reading the surrounding code.",
        ),
        evidence=match["excerpt"],
        analysis_evidence=match.get("analysis_evidence"),
        recommendation=match["advice"],
    )


def to_findings(result: dict) -> list[FindingCreate]:
    """Convert the matches to findings, most severe first (ready for ``save_report``)."""
    findings = [
        _to_finding(entry, match) for entry in result["files"] for match in entry["matches"]
    ]
    findings.sort(key=lambda f: -SEVERITY_RANK[f.severity])
    return findings


def _marked_findings(result: dict) -> list[tuple[FindingCreate, str]]:
    """The suppressed matches as findings, with the reason of their marker. A rule that still
    matches elsewhere in the file is left out: its new findings replace the previous ones."""
    marked = []
    for entry in result["files"]:
        reported = {match["rule_id"] for match in entry["matches"]}
        marked += [
            (_to_finding(entry, match), match["reason"])
            for match in entry["suppressed"]
            if match["rule_id"] not in reported
        ]
    return marked


def incomplete_rules(result: dict) -> list[IncompleteRule]:
    """The rules OpenGrep gave up during the scan (their findings may be missing)."""
    return [IncompleteRule.model_validate(rule) for rule in result.get("incomplete_rules") or []]


def to_public(findings: list[FindingCreate]) -> list[FindingPublic]:
    """Give unsaved findings temporary ids so that they can be exported as SARIF."""
    return [
        FindingPublic(**f.model_dump(), id=index, report_id=0, status=FindingStatus.OPEN)
        for index, f in enumerate(findings, start=1)
    ]


def to_sarif(
    result: dict,
    project: str,
    saved: dict | None = None,
    repository: str | None = None,
    branch: str | None = None,
    commit_sha: str | None = None,
) -> dict:
    """Return the matches as a SARIF 2.1.0 log: the stored findings when the scan was saved
    (their ids are those of the database), the unsaved matches otherwise."""
    if saved:
        name, items = services.collect_sarif_items(saved["report_id"], None)
    else:
        name, now = project, datetime.now(UTC)
        items = [
            sarif.SarifItem(f, 0, name, repository, branch, commit_sha, now)
            for f in to_public(to_findings(result))
        ]
    return sarif.build_sarif(items, name, incomplete_rules=incomplete_rules(result))


def save(
    result: dict,
    project: str,
    repository: str | None = None,
    branch: str | None = None,
    commit_sha: str | None = None,
    author: str | None = None,
    submitted_by: str | None = None,
    review_group: str | None = None,
    exact: bool | None = None,
    excludes: list[str] | None = None,
    started_at: datetime | None = None,
) -> dict:
    """Store the matches as a report; keep the most severe ones when there are too many.
    ``review_group`` is the id of the scan ticket that sent the files, if any; ``exact`` and
    ``excludes`` are what the client declared of the scanned tree (see ScanSummary);
    ``started_at`` is the start of the scan, for its duration.

    Raises:
        ValueError: Invalid report fields (author...).
    """
    findings = to_findings(result)
    limit = get_settings().max_findings_per_report
    summary = (
        f"Pattern scan of the whole codebase: {result['files_scanned']} file(s), "
        f"{result['matches_count']} match(es) to verify, {result['suppressed_count']} suppressed."
    )
    if len(findings) > limit:
        summary += f" Only the {limit} most severe matches are stored."
        findings = findings[:limit]
    given_up = incomplete_rules(result)
    if given_up:
        summary += (
            f" Incomplete scan: OpenGrep gave up rules for lack of memory or time "
            f"({sum(rule.count for rule in given_up)} time(s)), findings may be missing."
        )
    skipped = [s["file"] for s in result["skipped"]]
    scope = f"Codebase {result['root']} ({result['files_scanned']} files scanned)"
    if skipped:
        scope += f"; not scanned: {', '.join(skipped[:MAX_SKIPPED_IN_SCOPE])}"
        if len(skipped) > MAX_SKIPPED_IN_SCOPE:
            scope += f" and {len(skipped) - MAX_SKIPPED_IN_SCOPE} more"
    return services.save_report(
        project=project,
        summary=summary,
        findings=findings,
        repository=repository,
        branch=branch,
        commit_sha=commit_sha,
        reviewer=REVIEWER,
        scope=scope,
        review_type=ReviewType.SCAN_CODEBASE,
        author=author,
        submitted_by=submitted_by,
        from_scan=True,
        scanned_files=scanned_files(result),
        review_group=review_group,
        snapshot_exact=exact,
        scan_excludes=excludes,
        incomplete_rules=given_up,
        started_at=started_at,
        marked=_marked_findings(result),
    )


def scanned_files(result: dict) -> list[ScannedFile]:
    """List the files of a scan for its report: the scanned ones, then the ones not scanned."""
    scanned = [
        ScannedFile(
            path=entry["file"],
            language=entry["language"],
            lines=entry["lines"],
            matches=len(entry["matches"]),
        )
        for entry in result["files"]
    ]
    skipped = [ScannedFile(path=s["file"], reason=s["reason"]) for s in result["skipped"]]
    return sorted(scanned, key=lambda f: f.path) + sorted(skipped, key=lambda f: f.path)
