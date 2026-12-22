"""Persist bounded taint-path location metadata on findings."""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0064"
down_revision: str | None = "0063"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Add optional JSON analysis evidence to findings."""
    columns = {column["name"] for column in sa.inspect(op.get_bind()).get_columns("finding")}
    if "analysis_evidence" not in columns:
        op.add_column("finding", sa.Column("analysis_evidence", sa.JSON(), nullable=True))


def downgrade() -> None:
    """Remove optional analysis evidence."""
    columns = {column["name"] for column in sa.inspect(op.get_bind()).get_columns("finding")}
    if "analysis_evidence" in columns:
        op.drop_column("finding", "analysis_evidence")
