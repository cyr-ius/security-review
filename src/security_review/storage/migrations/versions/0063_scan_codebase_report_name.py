"""Rename code scan reports to scan codebase reports.

Revision ID: 0063
Revises: 0062
Create Date: 2026-12-21
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0063"
down_revision: str | None = "0062"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    reports = sa.table(
        "securityreport",
        sa.column("review_type", sa.String()),
        sa.column("reviewer", sa.String()),
    )
    connection = op.get_bind()
    connection.execute(
        sa.update(reports)
        .where(reports.c.review_type == "code-scan")
        .values(review_type="scan-codebase")
    )
    connection.execute(
        sa.update(reports)
        .where(reports.c.reviewer == "security-review-ci scan-code")
        .values(reviewer="security-review-ci scan-codebase")
    )


def downgrade() -> None:
    reports = sa.table(
        "securityreport",
        sa.column("review_type", sa.String()),
        sa.column("reviewer", sa.String()),
    )
    connection = op.get_bind()
    connection.execute(
        sa.update(reports)
        .where(reports.c.review_type == "scan-codebase")
        .values(review_type="code-scan")
    )
    connection.execute(
        sa.update(reports)
        .where(reports.c.reviewer == "security-review-ci scan-codebase")
        .values(reviewer="security-review-ci scan-code")
    )
