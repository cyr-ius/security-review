"""Current dependency inventory of each project: the scans that tell what it uses today."""

from collections.abc import Collection

from sqlmodel import Session, col, select

from ...storage.models import Project, ReviewType, SecurityReport


def current_inventory_reports(
    session: Session, projects: Collection[str] | None = None
) -> dict[str, list[int]]:
    """Ids of the dependency scans that describe each project today, newest first.

    The latest scan of the default branch of the project, or of any branch when this branch is
    unknown or was never scanned, with the other scans of the same branch and commit (a
    pipeline may scan each part of a monorepo on its own). A project without any scan that
    kept an inventory is absent. ``projects`` limits the answer to these projects.
    """
    query = (
        select(
            SecurityReport.id,
            SecurityReport.project,
            SecurityReport.branch,
            SecurityReport.commit_sha,
        )
        .where(
            SecurityReport.review_type == ReviewType.DEPENDENCY_SCAN,
            col(SecurityReport.dependency_inventory).is_not(None),
        )
        .order_by(col(SecurityReport.created_at).desc(), col(SecurityReport.id).desc())
    )
    scans: dict[str, list[tuple[int, str | None, str | None]]] = {}
    for report_id, project, branch, commit in session.exec(query).all():
        if projects is None or project in projects:
            scans.setdefault(project, []).append((report_id, branch, commit))
    defaults = dict(
        session.exec(
            select(Project.name, Project.default_branch).where(
                col(Project.default_branch).is_not(None)
            )
        ).all()
    )
    current: dict[str, list[int]] = {}
    for project, items in scans.items():
        on_default = [item for item in items if item[1] and item[1] == defaults.get(project)]
        latest = (on_default or items)[0]
        current[project] = [latest[0]] + [
            item[0] for item in items if item != latest and item[2] and item[1:] == latest[1:]
        ]
    return current
