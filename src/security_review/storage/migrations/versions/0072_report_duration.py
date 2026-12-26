"""Duration of a review or a scan.

Adds to ``securityreport``:

- ``duration_ms``: time between the start of the review or scan and its report, in
  milliseconds (None: unknown, as for the reports saved before this revision).

Revision ID: 0072
Revises: 0071
Create Date: 2026-12-26
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0072"
down_revision: str | None = "0071"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TABLE = "securityreport"


def upgrade() -> None:
    """Add the column (kept when it exists)."""
    existing = {c["name"] for c in sa.inspect(op.get_bind()).get_columns(_TABLE)}
    if "duration_ms" not in existing:
        with op.batch_alter_table(_TABLE) as batch:
            batch.add_column(sa.Column("duration_ms", sa.Integer(), nullable=True))


def downgrade() -> None:
    """Drop the column."""
    with op.batch_alter_table(_TABLE) as batch:
        batch.drop_column("duration_ms")
