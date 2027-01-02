"""Source of the applications delivered: Artifactory (the former only one) or Harbor.

Revision ID: 0083
Revises: 0082
Create Date: 2027-01-01
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0083"
down_revision: str | None = "0082"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TABLES = ("artifactlink", "artifactrequest")


def upgrade() -> None:
    """Add the column (kept when it exists): the applications linked so far are of Artifactory."""
    inspector = sa.inspect(op.get_bind())
    for table in _TABLES:
        if "source" in {column["name"] for column in inspector.get_columns(table)}:
            continue
        with op.batch_alter_table(table) as batch:
            batch.add_column(
                sa.Column(
                    "source", sa.String(length=20), nullable=False, server_default="artifactory"
                )
            )
        with op.batch_alter_table(table) as batch:
            batch.alter_column("source", existing_type=sa.String(length=20), server_default=None)


def downgrade() -> None:
    """Drop the column, and the applications the former version would look for in Artifactory."""
    for table in _TABLES:
        rows = sa.table(table, sa.column("source", sa.String()))
        op.execute(rows.delete().where(rows.c.source != "artifactory"))
        with op.batch_alter_table(table) as batch:
            batch.drop_column("source")
