"""CVSS score of the advisories.

Adds to ``advisory``:

- ``cvss_score``: CVSS v3 base score, computed from the vector of the OSV record. Empty until
  the next import, which replaces the stored advisories.

Revision ID: 0076
Revises: 0075
Create Date: 2026-12-31
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0076"
down_revision: str | None = "0075"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TABLE = "advisory"


def upgrade() -> None:
    """Add the column (kept when it exists)."""
    existing = {c["name"] for c in sa.inspect(op.get_bind()).get_columns(_TABLE)}
    if "cvss_score" not in existing:
        with op.batch_alter_table(_TABLE) as batch:
            batch.add_column(sa.Column("cvss_score", sa.Float(), nullable=True))


def downgrade() -> None:
    """Drop the column."""
    with op.batch_alter_table(_TABLE) as batch:
        batch.drop_column("cvss_score")
