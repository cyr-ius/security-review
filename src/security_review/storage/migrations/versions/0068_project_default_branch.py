"""Default branch of a project, the branch of the codebase reviews that meet a request.

Adds to ``project``:

- ``default_branch``: default branch of the repository (None: unknown, any branch counts);
- ``default_branch_pinned``: the branch was set by a person, the MCP agent no longer changes it.

Revision ID: 0068
Revises: 0067
Create Date: 2026-12-22
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0068"
down_revision: str | None = "0067"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TABLE = "project"
_COLUMNS = (
    sa.Column("default_branch", sa.String(length=200), nullable=True),
    sa.Column("default_branch_pinned", sa.Boolean(), nullable=False, server_default=sa.false()),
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
