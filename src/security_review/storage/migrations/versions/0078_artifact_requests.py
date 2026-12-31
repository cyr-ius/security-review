"""Version in production of the applications of Artifactory, and requests to link one.

- ``artifactlink.production_rule``: how to recognize the version in production;
- ``artifactrequest``: applications the members ask an administrator to link to their project.

Revision ID: 0078
Revises: 0077
Create Date: 2026-12-31
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0078"
down_revision: str | None = "0077"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_LINKS = "artifactlink"
_REQUESTS = "artifactrequest"


def upgrade() -> None:
    """Add the column and the table (kept when they exist)."""
    inspector = sa.inspect(op.get_bind())
    if "production_rule" not in {c["name"] for c in inspector.get_columns(_LINKS)}:
        with op.batch_alter_table(_LINKS) as batch:
            batch.add_column(sa.Column("production_rule", sa.String(length=130), nullable=True))
    if _REQUESTS in inspector.get_table_names():
        return
    op.create_table(
        _REQUESTS,
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("project", sa.String(length=200), nullable=False),
        sa.Column("application", sa.String(length=500), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("created_by", sa.String(length=200), nullable=True),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("project", "application"),
    )
    op.create_index(op.f(f"ix_{_REQUESTS}_project"), _REQUESTS, ["project"])


def downgrade() -> None:
    """Drop the table and the column."""
    op.drop_table(_REQUESTS)
    with op.batch_alter_table(_LINKS) as batch:
        batch.drop_column("production_rule")
