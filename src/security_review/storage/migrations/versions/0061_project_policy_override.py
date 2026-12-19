"""Policy overridden for one project.

Adds ``project.policy_rules``: the rules of the policy of a project, changed for that project
only (None: the rules of its policy, see reports.policies).

Revision ID: 0061
Revises: 0060
Create Date: 2026-12-19
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0061"
down_revision: str | None = "0060"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Add the column (kept when it exists)."""
    columns = {column["name"] for column in sa.inspect(op.get_bind()).get_columns("project")}
    if "policy_rules" not in columns:
        with op.batch_alter_table("project") as batch:
            batch.add_column(sa.Column("policy_rules", sa.String(), nullable=True))


def downgrade() -> None:
    """Drop the column: the projects go back to the rules of their policy."""
    with op.batch_alter_table("project") as batch:
        batch.drop_column("policy_rules")
