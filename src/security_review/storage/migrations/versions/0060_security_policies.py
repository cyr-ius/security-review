"""Security policies.

Adds ``securitypolicy`` (the risk a project may carry before its gate fails, see
reports.policies) and ``project.policy_id``, the policy of a project (None: the default one).

Revision ID: 0060
Revises: 0059
Create Date: 2026-12-19
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0060"
down_revision: str | None = "0059"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TABLE = "securitypolicy"


def upgrade() -> None:
    """Create the table and the column (kept when they exist)."""
    inspector = sa.inspect(op.get_bind())
    if not inspector.has_table(_TABLE):
        op.create_table(
            _TABLE,
            sa.Column("id", sa.Integer(), nullable=False),
            sa.Column("name", sa.String(length=100), nullable=False),
            sa.Column("description", sa.String(length=500), nullable=False),
            sa.Column("rules", sa.String(), nullable=False),
            sa.Column("is_default", sa.Boolean(), nullable=False),
            sa.Column("created_at", sa.DateTime(), nullable=False),
            sa.Column("created_by", sa.String(length=200), nullable=True),
            sa.Column("updated_at", sa.DateTime(), nullable=False),
            sa.Column("updated_by", sa.String(length=200), nullable=True),
            sa.PrimaryKeyConstraint("id"),
        )
        op.create_index("ix_securitypolicy_name", _TABLE, ["name"], unique=True)
    columns = {column["name"] for column in inspector.get_columns("project")}
    if "policy_id" not in columns:
        with op.batch_alter_table("project") as batch:
            batch.add_column(
                sa.Column(
                    "policy_id",
                    sa.Integer(),
                    sa.ForeignKey(f"{_TABLE}.id", name="fk_project_policy_id"),
                    nullable=True,
                )
            )
            batch.create_index("ix_project_policy_id", ["policy_id"])


def downgrade() -> None:
    """Drop the column and the table: the gates go back to their severity threshold."""
    with op.batch_alter_table("project") as batch:
        batch.drop_index("ix_project_policy_id")
        batch.drop_column("policy_id")
    op.drop_index("ix_securitypolicy_name", table_name=_TABLE)
    op.drop_table(_TABLE)
