"""Vulnerable packages of the projects: what to upgrade, one row per package version in use.

Same data as exposure, seen from the component instead of the advisory: the packages come from the
inventories of the projects only, each with its advisories, the projects that use it and a single
version to upgrade to.
"""

from collections.abc import Collection, Iterable, Sequence
from dataclasses import dataclass
from typing import Any, Literal

from sqlmodel import Session, col, select

from ..storage.database import session_scope
from ..storage.models import SEVERITY_RANK, Advisory, Severity
from .advisories import (
    BATCH_SIZE,
    Query,
    find_vulnerabilities,
    normalize_package,
    severity_or_default,
)
from .exploits import Signal, signals
from .exposure import (
    MAX_EXPORT_ROWS,
    MAX_IMPACTS,
    ComponentUse,
    Inventories,
    coverage,
    csv_text,
    load_inventories,
    parse_package,
    search_text,
    visible_projects,
    vulnerable_components,
)
from .versions import compare_versions, version_key

# Advisories described in a row (the total is always given)
MAX_ADVISORIES = 100
# Rows of a CSV export
MAX_EXPORT_PACKAGES = 5000
# Versions tried for one package: each one may be affected by advisories of its own
MAX_UPGRADE_STEPS = 10
CSV_COLUMNS = (
    "status",
    "project",
    "ecosystem",
    "package",
    "version",
    "upgrade",
    "unresolved",
    "severity",
    "exploited_since",
    "epss",
    "advisories",
    "file",
    "branch",
    "report_id",
    "scanned_at",
)

PackageSortKey = Literal["severity", "epss", "package", "projects"]


@dataclass(frozen=True)
class _Package:
    """A vulnerable package version, its advisories (the worst first) and its uses."""

    query: Query
    advisories: list[dict[str, Any]]
    uses: list[ComponentUse]
    rank: int  # place among the results of a search

    @property
    def severity(self) -> Severity:
        """Worst severity of the advisories."""
        return self.advisories[0]["severity"]

    @property
    def exploited_since(self) -> str | None:
        """First date one of the advisories was listed as exploited."""
        dates = [item["exploited_since"] for item in self.advisories if item["exploited_since"]]
        return min(dates, default=None)

    @property
    def epss(self) -> float | None:
        """Highest probability of exploitation of the advisories."""
        known = [item["epss"] for item in self.advisories if item["epss"] is not None]
        return max(known, default=None)

    @property
    def projects(self) -> set[str]:
        """Projects that use this version."""
        return {use.project for use in self.uses}


def _severities(session: Session, ids: Iterable[str]) -> dict[str, str]:
    """Severity of the advisories that have one."""
    ordered = sorted(set(ids))
    found: dict[str, str] = {}
    for start in range(0, len(ordered), BATCH_SIZE):
        query = select(Advisory.id, Advisory.severity).where(
            col(Advisory.id).in_(ordered[start : start + BATCH_SIZE])
        )
        found |= {key: severity for key, severity in session.exec(query) if severity}
    return found


def _rank(query: Query, advisories: list[dict[str, Any]], text: str) -> int | None:
    """Place of a package in a search (0: exact name or advisory id, 1: artifact of a group or a
    scope, 2: part of the name), None when it does not match."""
    lowered = text.lower()
    for item in advisories:
        if lowered in (key.lower() for key in (item["advisory_id"], *item["also_known_as"])):
            return 0
    name, version = parse_package(text)
    wanted = normalize_package(query.ecosystem, name)
    if version is not None and compare_versions(version, query.version) != 0:
        return None
    if query.name == wanted:
        return 0
    if query.name.endswith((f":{wanted}", f"/{wanted}")):
        return 1
    return 2 if version is None and wanted in query.name else None


def _packages(inventories: Inventories, text: str) -> list[_Package]:
    """The vulnerable package versions of the inventories that match a search ("": all)."""
    grouped: dict[Query, list[dict[str, Any]]] = {}
    for item in vulnerable_components(inventories):
        query = Query(item["ecosystem"], item["package"], item["version"])
        grouped.setdefault(query, []).append(item)
    ranks = {query: _rank(query, items, text) if text else 0 for query, items in grouped.items()}
    grouped = {query: items for query, items in grouped.items() if ranks[query] is not None}
    names = {
        item["advisory_id"]: item["also_known_as"] for items in grouped.values() for item in items
    }
    with session_scope() as session:
        known = signals(session, names)
        severities = _severities(session, {i for key, also in names.items() for i in (key, *also)})
    packages = []
    for query, items in grouped.items():
        described = [_advisory(item, severities, known) for item in items]
        described.sort(key=lambda item: item["advisory_id"])
        described.sort(key=lambda item: (_urgency(item), item["epss"] or 0), reverse=True)
        # The badge of the row is the worst severity, even when a milder issue is exploited
        described.sort(key=lambda item: SEVERITY_RANK[item["severity"]], reverse=True)
        uses = [
            use
            for use in inventories.uses[query.ecosystem, query.name]
            if use.version == query.version
        ]
        packages.append(_Package(query, described, uses, ranks[query] or 0))
    return packages


def _urgency(item: dict[str, Any]) -> bool:
    """True for an advisory known to be exploited."""
    return item["exploited_since"] is not None


def _advisory(
    item: dict[str, Any], severities: dict[str, str], known: dict[str, Signal]
) -> dict[str, Any]:
    """An advisory of a package; the worst severity of its aliases counts."""
    given = [
        severity_or_default(severities[key])
        for key in (item["advisory_id"], *item["also_known_as"])
        if key in severities
    ]
    signal = known.get(item["advisory_id"], Signal())
    return {
        "advisory_id": item["advisory_id"],
        "aliases": item["also_known_as"],
        "summary": item["summary"],
        "severity": max(
            given, key=lambda value: SEVERITY_RANK[value], default=severity_or_default(None)
        ),
        "severity_known": bool(given),
        "exploited_since": signal.exploited_since,
        "epss": signal.epss,
        "recommended_upgrade": item["recommended_upgrade"],
    }


def _sorted(packages: list[_Package], sort_by: PackageSortKey, descending: bool) -> list[_Package]:
    """Closest names first, then by the key; ``severity`` puts the exploited ones first."""
    items = sorted(
        packages, key=lambda p: (p.query.name, p.query.ecosystem, version_key(p.query.version))
    )
    if sort_by == "package":
        if descending:
            items.reverse()
    elif sort_by == "projects":
        items.sort(key=lambda p: len(p.projects), reverse=descending)
    elif sort_by == "epss":
        # An unknown probability always comes last
        sign = -1 if descending else 1
        items.sort(key=lambda p: (p.epss is None, sign * (p.epss or 0)))
    else:
        items.sort(
            key=lambda p: (p.exploited_since is not None, SEVERITY_RANK[p.severity], p.epss or 0),
            reverse=descending,
        )
    items.sort(key=lambda p: p.rank)
    return items


def _upgrades(packages: list[_Package]) -> dict[Query, tuple[str | None, int]]:
    """The version to upgrade each package to, and the number of advisories that still affect it.

    The lowest version that fixes each advisory may be affected by another one: the next fix is
    then tried, until no advisory with a fix is left.
    """
    target: dict[Query, str | None] = {p.query: None for p in packages}
    left = {p.query: len(p.advisories) for p in packages}
    fixes = {p.query: [item["recommended_upgrade"] for item in p.advisories] for p in packages}
    for _ in range(MAX_UPGRADE_STEPS):
        tried: dict[Query, Query] = {}
        for query, versions in fixes.items():
            if known := [version for version in versions if version]:
                target[query] = highest = max(known, key=version_key)
                tried[query] = Query(query.ecosystem, query.name, highest)
        if not tried:
            break
        affecting: dict[Query, list[str | None]] = {query: [] for query in tried.values()}
        for item in find_vulnerabilities(list(affecting)):
            query = Query(item["ecosystem"], item["package"], item["version"])
            affecting[query].append(item["recommended_upgrade"])
        fixes = {query: affecting[candidate] for query, candidate in tried.items()}
        left |= {query: len(versions) for query, versions in fixes.items()}
    return {query: (version, left[query]) for query, version in target.items()}


def _find(
    projects: Collection[str] | None,
    search: str | None,
    severities: Sequence[Severity] | None,
    sort_by: PackageSortKey,
    descending: bool,
    only: Collection[str] | None,
    exploited: bool,
) -> tuple[list[_Package], Inventories]:
    """The packages found, sorted, and the inventories they come from."""
    with session_scope() as session:
        inventories = load_inventories(session, visible_projects(projects, only))
    packages = _packages(inventories, search_text(search))
    if exploited:
        packages = [p for p in packages if p.exploited_since is not None]
    if severities:
        packages = [p for p in packages if p.severity in severities]
    return _sorted(packages, sort_by, descending), inventories


def _describe(package: _Package, upgrade: tuple[str | None, int]) -> dict[str, Any]:
    """A row: the package version, what to do, its advisories and its uses."""
    uses = sorted(package.uses, key=lambda use: (use.project, use.file))
    return {
        "ecosystem": package.query.ecosystem,
        "name": package.query.name,
        "version": package.query.version,
        "severity": package.severity,
        "exploited_since": package.exploited_since,
        "epss": package.epss,
        "upgrade": upgrade[0],
        "unresolved": upgrade[1],
        "advisories": package.advisories[:MAX_ADVISORIES],
        "advisories_total": len(package.advisories),
        "projects_affected": len(package.projects),
        "uses": [
            {
                "project": use.project,
                "file": use.file,
                "branch": use.branch,
                "report_id": use.report_id,
                "scanned_at": use.scanned_at.isoformat(),
            }
            for use in uses
        ],
        "uses_total": len(uses),
    }


def list_packages(
    projects: Collection[str] | None,
    search: str | None = None,
    severities: Sequence[Severity] | None = None,
    sort_by: PackageSortKey = "severity",
    descending: bool = True,
    limit: int = 50,
    offset: int = 0,
    only: Collection[str] | None = None,
    exploited: bool = False,
) -> dict[str, Any]:
    """Vulnerable package versions used by the projects, each with the version to upgrade to.

    ``projects`` are those the caller reads (None: every one): no other project is named nor
    counted. ``search`` is a package, one of its versions or the id of an advisory, among what
    the projects use only. ``severities`` are compared with the worst one of the package, ``only``
    keeps what these projects use and ``exploited`` the packages with an exploited vulnerability.
    """
    packages, inventories = _find(
        projects, search, severities, sort_by, descending, only, exploited
    )
    page = packages[offset : offset + limit]
    upgrades = _upgrades(page)
    rows = [_describe(package, upgrades[package.query]) for package in page]
    for row in rows:
        row["uses"] = row["uses"][:MAX_IMPACTS]
    return {"total": len(packages), "packages": rows} | coverage(inventories)


def export_csv(
    projects: Collection[str] | None,
    search: str | None = None,
    severities: Sequence[Severity] | None = None,
    sort_by: PackageSortKey = "severity",
    descending: bool = True,
    only: Collection[str] | None = None,
    exploited: bool = False,
) -> tuple[str, bool]:
    """Every result of list_packages as CSV, and whether the bounds cut it.

    One row per file of a project that uses the package (``affected``), then one per project
    whose components are unknown (``not_checked``).
    """
    packages, inventories = _find(
        projects, search, severities, sort_by, descending, only, exploited
    )
    kept = packages[:MAX_EXPORT_PACKAGES]
    upgrades = _upgrades(kept)
    rows: list[dict[str, Any]] = []
    for package in kept:
        item = _describe(package, upgrades[package.query])
        ids = " ".join(advisory["advisory_id"] for advisory in package.advisories)
        shared = item | {
            "status": "affected",
            "package": item["name"],
            "severity": item["severity"].value,
            "advisories": ids,
        }
        rows += [shared | use for use in item["uses"]]
        if len(rows) > MAX_EXPORT_ROWS:
            break
    truncated = len(packages) > MAX_EXPORT_PACKAGES or len(rows) > MAX_EXPORT_ROWS
    rows = rows[:MAX_EXPORT_ROWS]
    rows += [{"status": "not_checked", "project": name} for name in inventories.unchecked]
    return csv_text(CSV_COLUMNS, rows), truncated
