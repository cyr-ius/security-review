"""Time of the last refresh of an OAuth grant, for the windows of an editor that share it.

Adds to ``oauthgrant``:

- ``rotated_at``: when its refresh token was last replaced (None: never, or before this revision).

Revision ID: 0069
Revises: 0068
Create Date: 2026-12-23
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0069"
down_revision: str | None = "0068"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TABLE = "oauthgrant"


def upgrade() -> None:
    """Add the column (kept when it exists)."""
    existing = {c["name"] for c in sa.inspect(op.get_bind()).get_columns(_TABLE)}
    if "rotated_at" not in existing:
        with op.batch_alter_table(_TABLE) as batch:
            batch.add_column(sa.Column("rotated_at", sa.DateTime(), nullable=True))


def downgrade() -> None:
    """Drop the column."""
    with op.batch_alter_table(_TABLE) as batch:
        batch.drop_column("rotated_at")
