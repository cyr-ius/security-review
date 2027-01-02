"""Search of the advisory database, and projects that use a vulnerable component.

The projects are matched with the inventory kept by their last dependency scan, against the
current database: an advisory published after the scan is found without scanning again.
"""

import csv
import io
import json
from collections import defaultdict
from collections.abc import Collection, Iterable, Sequence
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from typing import Any, Literal

from sqlalchemy import ColumnElement, and_, case, func, or_
from sqlmodel import Session, col, select

from ..reports import services
from ..reports.new_code_deps import parse_inventory
from ..storage.database import session_scope
from ..storage.models import SEVERITY_RANK, Advisory, AdvisoryAffected, SecurityReport, Severity
from ..storage.projects import known_projects
from .advisories import (
    BATCH_SIZE,
    STALE_AFTER_DAYS,
    SUPPORTED_ECOSYSTEMS,
    Query,
    cvss_scores,
    find_vulnerabilities,
    is_affected,
    last_imported_at,
    normalize_package,
    recommended_upgrade,
    severity_or_default,
)
from .exploits import Signal, signals
from .versions import sort_versions

MAX_SEARCH_CHARS = 200
# Bounds of one advisory in an answer (the totals are always given)
MAX_PACKAGES = 20
MAX_FIXED_VERSIONS = 10
MAX_IMPACTS = 200
# Bounds of a CSV export
MAX_EXPORT_ADVISORIES = 5000
MAX_EXPORT_ROWS = 50_000
CSV_COLUMNS = (
    "status",
    "project",
    "advisory_id",
    "aliases",
    "severity",
    "cvss_score",
    "published",
    "ecosystem",
    "package",
    "version",
    "recommended_upgrade",
    "file",
    "branch",
    "report_id",
    "scanned_at",
    "summary",
    "exploited_since",
    "epss",
)
# First characters a spreadsheet reads as a formula
_FORMULA_STARTS = ("=", "+", "-", "@", "\t", "\r", "\n")

SortKey = Literal["published", "severity", "epss"]
Component = tuple[str, str]  # ecosystem, normalized package name


@dataclass(frozen=True)
class ComponentUse:
    """A component version found in a dependency file of a project."""

    project: str
    file: str
    version: str
    report_id: int
    branch: str | None
    scanned_at: datetime


@dataclass(frozen=True)
class Inventories:
    """Components used by the projects of the caller."""

    uses: dict[Component, list[ComponentUse]]
    checked: int
    # Projects whose dependencies are unknown: never scanned, or too many components to keep
    unchecked: list[str]


@dataclass(frozen=True)
class _Match:
    """An advisory to list: its place among the results (0 first) and its sort keys."""

    advisory_id: str
    rank: int
    severity: str | None
    date: str
    signal: Signal = Signal()


def load_inventories(session: Session, projects: Collection[str] | None) -> Inventories:
    """Read the current inventory of the projects (``None``: every project)."""
    visible = {p for p in known_projects(session) if projects is None or p in projects}
    current = services.current_inventory_reports(session, visible)
    project_of = {report_id: name for name, ids in current.items() for report_id in ids}
    uses: dict[Component, list[ComponentUse]] = defaultdict(list)
    seen: set[tuple[str, str]] = set()
    incomplete: set[str] = set()
    report_ids = list(project_of)
    rows: dict[int, tuple] = {}
    for start in range(0, len(report_ids), BATCH_SIZE):
        query = select(
            SecurityReport.id,
            SecurityReport.branch,
            SecurityReport.created_at,
            SecurityReport.dependency_inventory,
        ).where(col(SecurityReport.id).in_(report_ids[start : start + BATCH_SIZE]))
        rows |= {row[0]: tuple(row[1:]) for row in session.exec(query).all()}
    for report_id in report_ids:  # newest first in each project: its version of a file wins
        project = project_of[report_id]
        branch, created_at, raw = rows[report_id]
        inventory = parse_inventory(raw)
        if inventory is None or not inventory.complete:
            incomplete.add(project)
            continue
        for path, components in inventory.files.items():
            if (project, path) in seen:
                continue
            seen.add((project, path))
            for component, versions in components.items():
                uses[component] += [
                    ComponentUse(project, path, version, report_id, branch, created_at)
                    for version in sort_versions(list(versions))
                ]
    unchecked = (visible - set(current)) | incomplete
    return Inventories(uses, len(visible - unchecked), sorted(unchecked))


def parse_package(text: str) -> tuple[str, str | None]:
    """Split ``name@version`` (``@scope/name@version`` for npm); no version without it."""
    name, at, version = text.rpartition("@")
    if at and name.strip() and version.strip() and "/" not in version:
        return name.strip(), version.strip()
    return text, None


def _name_conditions(name: str) -> tuple[ColumnElement, ColumnElement, ColumnElement]:
    """Conditions on AdvisoryAffected: the package has this name, ends with it as the artifact
    of a group, a scope or a path (Maven, npm, Go...), or contains it."""
    spellings: dict[str, list[str]] = defaultdict(list)
    for ecosystem in SUPPORTED_ECOSYSTEMS.values():
        spellings[normalize_package(ecosystem, name)].append(ecosystem)
    package = col(AdvisoryAffected.package)
    exact, artifact, contains = [], [], []
    for spelling, ecosystems in spellings.items():
        of_ecosystem = col(AdvisoryAffected.ecosystem).in_(ecosystems)
        exact.append(and_(of_ecosystem, package == spelling))
        ends = [package.endswith(sep + spelling, autoescape=True) for sep in (":", "/")]
        artifact.append(and_(of_ecosystem, or_(*ends)))
        contains.append(and_(of_ecosystem, package.contains(spelling, autoescape=True)))
    return or_(*exact), or_(*artifact), or_(*contains)


def _date(advisory_date: tuple[str | None, str | None]) -> str:
    """Publication date of an advisory, else its last change (imported by an older version)."""
    published, modified = advisory_date
    return published or modified or ""


def _search(session: Session, text: str, exploits: bool) -> list[_Match]:
    """Advisories of a package (``name`` or ``name@version``), or of this id or alias."""
    name, version = parse_package(text)
    exact, artifact, contains = _name_conditions(name)
    rank = case((exact, 0), (artifact, 1), else_=2)
    ranks: dict[str, int] = {}
    if version is None:
        query = (
            select(AdvisoryAffected.advisory_id, func.min(rank))
            .where(contains)
            .group_by(AdvisoryAffected.advisory_id)  # type: ignore[arg-type]
        )
        ranks = dict(session.exec(query).all())
    else:
        rows = session.exec(
            select(
                AdvisoryAffected.advisory_id,
                rank,
                AdvisoryAffected.ranges,
                AdvisoryAffected.versions,
            ).where(or_(exact, artifact))
        ).all()
        for advisory_id, place, ranges, versions in rows:
            if is_affected(version, json.loads(ranges), json.loads(versions)):
                ranks[advisory_id] = min(place, ranks.get(advisory_id, place))
    # The aliases are a JSON list: the quotes keep CVE-2026-1 from matching CVE-2026-10
    lowered = text.lower()
    by_id = session.exec(
        select(Advisory.id).where(
            or_(
                func.lower(Advisory.id) == lowered,
                func.lower(Advisory.aliases).contains(json.dumps(lowered), autoescape=True),
            )
        )
    ).all()
    ranks |= dict.fromkeys(by_id, 0)
    return _matches(session, ranks, exploits)


def vulnerable_components(inventories: Inventories) -> list[dict]:
    """The advisories of each component of the inventories (merged by alias)."""
    queries = {
        Query(ecosystem, package, use.version)
        for (ecosystem, package), uses in inventories.uses.items()
        for use in uses
    }
    ordered = sorted(queries, key=lambda q: (q.ecosystem, q.name, q.version))
    return find_vulnerabilities(ordered)


@dataclass(frozen=True)
class UrgentExposure:
    """A critical or exploited vulnerability of a project."""

    project: str
    advisory_id: str
    # Aliases included
    ids: frozenset[str]
    exploited: bool


def urgent_exposures(inventories: Inventories) -> list[UrgentExposure]:
    """The critical vulnerabilities of the projects, and those known to be exploited.

    The worst severity of the aliases counts, whichever of them the merge kept.
    """
    found = vulnerable_components(inventories)
    ids = sorted({i for item in found for i in (item["advisory_id"], *item["also_known_as"])})
    critical: set[str] = set()
    with session_scope() as session:
        for start in range(0, len(ids), BATCH_SIZE):
            query = select(Advisory.id).where(
                col(Advisory.id).in_(ids[start : start + BATCH_SIZE]),
                Advisory.severity == Severity.CRITICAL.value,
            )
            critical.update(session.exec(query).all())
        known = signals(session, {item["advisory_id"]: item["also_known_as"] for item in found})
    exposures = []
    for item in found:
        keys = {item["advisory_id"], *item["also_known_as"]}
        exploited = known.get(item["advisory_id"], Signal()).exploited_since is not None
        if critical.isdisjoint(keys) and not exploited:
            continue
        uses = inventories.uses[item["ecosystem"], item["package"]]
        projects = {use.project for use in uses if use.version == item["version"]}
        exposures += [
            UrgentExposure(project, item["advisory_id"], frozenset(keys), exploited)
            for project in sorted(projects)
        ]
    return exposures


def _exposed(inventories: Inventories) -> set[str]:
    """Ids of the advisories that affect a component of the inventories."""
    return {item["advisory_id"] for item in vulnerable_components(inventories)}


def _affecting(session: Session, matches: list[_Match], inventories: Inventories) -> list[_Match]:
    """The matches that affect a component of the inventories."""
    known: set[str] = set()
    for item in vulnerable_components(inventories):
        known |= {item["advisory_id"], *item["also_known_as"]}
    # An alias may not affect the same versions: each candidate is checked
    candidates = [m.advisory_id for m in matches if m.advisory_id in known]
    kept: set[str] = set()
    for start in range(0, len(candidates), BATCH_SIZE):
        described = _describe(session, candidates[start : start + BATCH_SIZE], inventories, 1)
        kept |= {item["advisory_id"] for item in described if item["projects_affected"]}
    return [m for m in matches if m.advisory_id in kept]


def _matches(session: Session, ranks: dict[str, int], exploits: bool) -> list[_Match]:
    """Read the sort keys of the advisories, those of their exploitation only with ``exploits``."""
    ids = list(ranks)
    found: list[_Match] = []
    for start in range(0, len(ids), BATCH_SIZE):
        query = select(
            Advisory.id, Advisory.severity, Advisory.published, Advisory.modified, Advisory.aliases
        ).where(col(Advisory.id).in_(ids[start : start + BATCH_SIZE]))
        rows = session.exec(query).all()
        known = signals(session, {row[0]: json.loads(row[4]) for row in rows}) if exploits else {}
        found += [
            _Match(
                advisory_id,
                ranks[advisory_id],
                severity,
                _date((published, modified)),
                known.get(advisory_id, Signal()),
            )
            for advisory_id, severity, published, modified, _ in rows
        ]
    return found


def _sorted(matches: Iterable[_Match], sort_by: SortKey, descending: bool) -> list[_Match]:
    """Closest names first, then by date, severity or probability of exploitation (the newest
    first when equal). An unknown probability always comes last."""
    items = sorted(matches, key=lambda m: m.advisory_id)
    items.sort(key=lambda m: m.date, reverse=descending if sort_by == "published" else True)
    if sort_by == "severity":
        items.sort(key=lambda m: SEVERITY_RANK[severity_or_default(m.severity)], reverse=descending)
    if sort_by == "epss":
        sign = -1 if descending else 1
        items.sort(
            key=lambda m: (
                m.signal.epss is None,
                0 if m.signal.epss is None else sign * m.signal.epss,
            )
        )
    items.sort(key=lambda m: m.rank)
    return items


def _describe(
    session: Session, ids: list[str], inventories: Inventories, max_impacts: int = MAX_IMPACTS
) -> list[dict]:
    """The advisories of a page, with their packages and the projects they affect."""
    advisories = {
        row.id: row for row in session.exec(select(Advisory).where(col(Advisory.id).in_(ids)))
    }
    affected: dict[str, list[AdvisoryAffected]] = defaultdict(list)
    rows = session.exec(
        select(AdvisoryAffected)
        .where(col(AdvisoryAffected.advisory_id).in_(ids))
        .order_by(col(AdvisoryAffected.id))
    )
    for row in rows:
        affected[row.advisory_id].append(row)
    scores = cvss_scores(session, advisories)
    known = signals(session, {i: json.loads(row.aliases) for i, row in advisories.items()})
    return [
        _describe_one(advisories[i], affected[i], inventories, max_impacts)
        | {"cvss_score": scores[i]}
        | asdict(known.get(i, Signal()))
        for i in ids
        if i in advisories
    ]


def _describe_one(
    advisory: Advisory,
    affected: list[AdvisoryAffected],
    inventories: Inventories,
    max_impacts: int,
) -> dict[str, Any]:
    """One advisory of an answer."""
    fixed: dict[Component, set[str]] = {}
    impacts: dict[ComponentUse, dict[str, Any]] = {}
    for row in affected:
        component = (row.ecosystem, row.package)
        fixes = json.loads(row.fixed)
        fixed.setdefault(component, set()).update(fixes)
        uses = inventories.uses.get(component, [])
        if not uses:
            continue
        ranges, versions = json.loads(row.ranges), json.loads(row.versions)
        for use in uses:
            if use not in impacts and is_affected(use.version, ranges, versions):
                impacts[use] = {
                    "project": use.project,
                    "ecosystem": row.ecosystem,
                    "package": row.package,
                    "version": use.version,
                    "file": use.file,
                    "recommended_upgrade": recommended_upgrade(use.version, fixes),
                    "branch": use.branch,
                    "report_id": use.report_id,
                    "scanned_at": use.scanned_at.isoformat(),
                }
    # The packages used by the projects first, so that the cut never hides them
    used = {(item["ecosystem"], item["package"]) for item in impacts.values()}
    packages = sorted(fixed, key=lambda component: (component not in used, component))
    listed = sorted(impacts.values(), key=lambda i: (i["project"], i["file"], i["package"]))
    return {
        "advisory_id": advisory.id,
        "aliases": json.loads(advisory.aliases),
        "summary": advisory.summary,
        "severity": severity_or_default(advisory.severity),
        "severity_known": advisory.severity is not None,
        "published": advisory.published,
        "modified": advisory.modified,
        "packages": [
            {
                "ecosystem": ecosystem,
                "name": name,
                "fixed_versions": sort_versions(list(fixed[ecosystem, name]))[-MAX_FIXED_VERSIONS:],
            }
            for ecosystem, name in packages[:MAX_PACKAGES]
        ],
        "packages_total": len(packages),
        "projects_affected": len({item["project"] for item in listed}),
        "impacts": listed[:max_impacts],
        "impacts_total": len(listed),
    }


def visible_projects(
    projects: Collection[str] | None, only: Collection[str] | None
) -> Collection[str] | None:
    """The projects to compare: those the caller reads, among ``only`` when it is given."""
    if only:
        return {name for name in only if projects is None or name in projects}
    return projects


def search_text(search: str | None) -> str:
    """A search on one line, bounded."""
    return " ".join((search or "").replace("\x00", "").split())[:MAX_SEARCH_CHARS]


def coverage(inventories: Inventories) -> dict[str, Any]:
    """What an answer was compared with: the projects checked or not, and the database."""
    imported_at = last_imported_at()
    return {
        "projects_checked": inventories.checked,
        "projects_unchecked": inventories.unchecked,
        "last_imported_at": imported_at.isoformat() if imported_at else None,
        "stale": imported_at is not None
        and (datetime.now(UTC) - imported_at).days > STALE_AFTER_DAYS,
    }


def _find(
    projects: Collection[str] | None,
    search: str | None,
    severities: Sequence[Severity] | None,
    sort_by: SortKey,
    descending: bool,
    only: Collection[str] | None,
    exploited: bool,
) -> tuple[list[str], Inventories]:
    """Ids of the advisories found, sorted, and the inventories they are compared with."""
    text = search_text(search)
    with session_scope() as session:
        inventories = load_inventories(session, visible_projects(projects, only))
    exposed = {} if text else dict.fromkeys(_exposed(inventories), 0)
    with session_scope() as session:
        exploits = exploited or sort_by == "epss"
        if text:
            matches = _search(session, text, exploits)
        else:
            matches = _matches(session, exposed, exploits)
        if text and only:
            matches = _affecting(session, matches, inventories)
    if exploited:
        matches = [m for m in matches if m.signal.exploited_since is not None]
    if severities:
        matches = [m for m in matches if severity_or_default(m.severity) in severities]
    return [m.advisory_id for m in _sorted(matches, sort_by, descending)], inventories


def list_vulnerabilities(
    projects: Collection[str] | None,
    search: str | None = None,
    severities: Sequence[Severity] | None = None,
    sort_by: SortKey = "published",
    descending: bool = True,
    limit: int = 50,
    offset: int = 0,
    only: Collection[str] | None = None,
    exploited: bool = False,
) -> dict[str, Any]:
    """Advisories found by ``search``, or without it those that affect a project.

    ``projects`` are those the caller reads (None: every one): no other project is named nor
    counted. ``search`` is a package (``lodash``), one of its versions (``lodash@4.17.20``) or
    the id of an advisory (CVE, GHSA...). ``only`` keeps the advisories that affect one of these
    projects, compared alone, and ``exploited`` those known to be exploited (CISA KEV).
    """
    ids, inventories = _find(projects, search, severities, sort_by, descending, only, exploited)
    with session_scope() as session:
        found = _describe(session, ids[offset : offset + limit], inventories)
    return {"total": len(ids), "advisories": found} | coverage(inventories)


def _cell(value: object) -> str:
    """Text of a CSV cell that a spreadsheet never runs as a formula."""
    text = "" if value is None else str(value)
    return f"'{text}" if text.startswith(_FORMULA_STARTS) else text


def csv_text(columns: Sequence[str], rows: Iterable[dict[str, Any]]) -> str:
    """A CSV file, without any cell a spreadsheet would run."""
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(columns)
    writer.writerows([_cell(row.get(column)) for column in columns] for row in rows)
    return output.getvalue()


def _csv_rows(item: dict[str, Any]) -> list[dict[str, Any]]:
    """Rows of an advisory: one per component affected, or a single one without any."""
    advisory = {
        "advisory_id": item["advisory_id"],
        "aliases": " ".join(item["aliases"]),
        "severity": item["severity"].value,
        "cvss_score": item["cvss_score"],
        "published": item["published"],
        "summary": item["summary"],
        "exploited_since": item["exploited_since"],
        "epss": item["epss"],
    }
    if item["impacts"]:
        return [advisory | impact | {"status": "affected"} for impact in item["impacts"]]
    packages = item["packages"]
    return [
        advisory
        | {
            "status": "none_known",
            "ecosystem": " ".join(dict.fromkeys(p["ecosystem"] for p in packages)),
            "package": " ".join(p["name"] for p in packages),
        }
    ]


def export_csv(
    projects: Collection[str] | None,
    search: str | None = None,
    severities: Sequence[Severity] | None = None,
    sort_by: SortKey = "published",
    descending: bool = True,
    only: Collection[str] | None = None,
    exploited: bool = False,
) -> tuple[str, bool]:
    """Every result of list_vulnerabilities as CSV, and whether the bounds cut it.

    One row per vulnerable component of a project (``affected``), one per advisory that affects
    none (``none_known``), then one per project whose components are unknown (``not_checked``).
    """
    ids, inventories = _find(projects, search, severities, sort_by, descending, only, exploited)
    truncated = len(ids) > MAX_EXPORT_ADVISORIES
    rows: list[dict[str, Any]] = []
    with session_scope() as session:
        for start in range(0, min(len(ids), MAX_EXPORT_ADVISORIES), BATCH_SIZE):
            end = min(start + BATCH_SIZE, MAX_EXPORT_ADVISORIES)
            for item in _describe(session, ids[start:end], inventories, MAX_EXPORT_ROWS):
                rows += _csv_rows(item)
            if len(rows) > MAX_EXPORT_ROWS:
                truncated = True
                break
    rows = rows[:MAX_EXPORT_ROWS]
    rows += [{"status": "not_checked", "project": name} for name in inventories.unchecked]
    return csv_text(CSV_COLUMNS, rows), truncated
