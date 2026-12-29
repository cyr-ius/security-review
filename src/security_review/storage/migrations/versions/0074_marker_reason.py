"""Reason of the marker that proposed a status.

Adds to ``finding``:

- ``marker_reason``: reason of the last ``secreview:ignore`` marker of the code that proposed
  to mark the finding as a false positive, so that a refused proposal does not come back.

Revision ID: 0074
Revises: 0073
Create Date: 2026-12-29
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0074"
down_revision: str | None = "0073"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TABLE = "finding"


def upgrade() -> None:
    """Add the column (kept when it exists)."""
    existing = {c["name"] for c in sa.inspect(op.get_bind()).get_columns(_TABLE)}
    if "marker_reason" not in existing:
        with op.batch_alter_table(_TABLE) as batch:
            batch.add_column(sa.Column("marker_reason", sa.String(length=1000), nullable=True))


def downgrade() -> None:
    """Drop the column."""
    with op.batch_alter_table(_TABLE) as batch:
        batch.drop_column("marker_reason")
