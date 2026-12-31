"""Applications of Artifactory linked to the projects.

Adds ``artifactlink``: the applications a project delivers, and the last version imported.

Revision ID: 0077
Revises: 0076
Create Date: 2026-12-31
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0077"
down_revision: str | None = "0076"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TABLE = "artifactlink"


def upgrade() -> None:
    """Create the table (kept when it exists)."""
    if _TABLE in sa.inspect(op.get_bind()).get_table_names():
        return
    op.create_table(
        _TABLE,
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("project", sa.String(length=200), nullable=False),
        sa.Column("application", sa.String(length=500), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("created_by", sa.String(length=200), nullable=True),
        sa.Column("imported_path", sa.String(length=1000), nullable=True),
        sa.Column("imported_at", sa.DateTime(), nullable=True),
        sa.Column("imported_by", sa.String(length=200), nullable=True),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("project", "application"),
    )
    op.create_index(op.f(f"ix_{_TABLE}_project"), _TABLE, ["project"])


def downgrade() -> None:
    """Drop the table."""
    op.drop_table(_TABLE)
