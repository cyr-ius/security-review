"""Result of the test of an OpenGrep rule proposed by an agent.

Adds to ``opengrepruleproposal``:

- ``test_passed``: the Controller server ran the rule on its test code and every case passed
  (false: not tested, as for the proposals made before this revision).

Revision ID: 0070
Revises: 0069
Create Date: 2026-12-23
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0070"
down_revision: str | None = "0069"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TABLE = "opengrepruleproposal"


def upgrade() -> None:
    """Add the column (kept when it exists)."""
    existing = {c["name"] for c in sa.inspect(op.get_bind()).get_columns(_TABLE)}
    if "test_passed" not in existing:
        with op.batch_alter_table(_TABLE) as batch:
            batch.add_column(
                sa.Column("test_passed", sa.Boolean(), nullable=False, server_default=sa.false())
            )


def downgrade() -> None:
    """Drop the column."""
    with op.batch_alter_table(_TABLE) as batch:
        batch.drop_column("test_passed")
