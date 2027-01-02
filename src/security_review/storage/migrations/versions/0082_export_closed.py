"""Record of a finding read again: when it was last read, and since when it is closed.

Revision ID: 0082
Revises: 0081
Create Date: 2027-01-01
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0082"
down_revision: str | None = "0081"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TABLE = "findingexport"
_COLUMNS = ("checked_at", "closed_at")


def upgrade() -> None:
    """Add the columns (kept when they exist)."""
    present = {column["name"] for column in sa.inspect(op.get_bind()).get_columns(_TABLE)}
    with op.batch_alter_table(_TABLE) as batch:
        for name in _COLUMNS:
            if name not in present:
                batch.add_column(sa.Column(name, sa.DateTime(), nullable=True))


def downgrade() -> None:
    """Drop the columns."""
    with op.batch_alter_table(_TABLE) as batch:
        for name in _COLUMNS:
            batch.drop_column(name)
