"""Identity card of a project: exposure, URLs, authentication, sensitive data, protections.

Adds to ``project``:

- ``profile_reported``: the card reported by the MCP agent (JSON, None: not reported);
- ``profile_confirmed``: the fields confirmed by a person (JSON, None: none).

Revision ID: 0071
Revises: 0070
Create Date: 2026-12-26
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0071"
down_revision: str | None = "0070"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TABLE = "project"
_COLUMNS = (
    sa.Column("profile_reported", sa.String(), nullable=True),
    sa.Column("profile_confirmed", sa.String(), nullable=True),
)


def upgrade() -> None:
    """Add the columns (kept when they exist)."""
    existing = {c["name"] for c in sa.inspect(op.get_bind()).get_columns(_TABLE)}
    missing = [column for column in _COLUMNS if column.name not in existing]
    if missing:
        with op.batch_alter_table(_TABLE) as batch:
            for column in missing:
                batch.add_column(column)


def downgrade() -> None:
    """Drop the columns."""
    with op.batch_alter_table(_TABLE) as batch:
        for column in reversed(_COLUMNS):
            batch.drop_column(column.name)
