"""Persist immutable New Code evaluations for exact base/head comparisons."""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0065"
down_revision: str | None = "0064"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Create the table of immutable diff-aware gate evaluations."""
    op.create_table(
        "new_code_evaluation",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("project", sa.String(length=200), nullable=False),
        sa.Column("branch", sa.String(length=200), nullable=False),
        sa.Column("base_branch", sa.String(length=200), nullable=False),
        sa.Column("base_commit", sa.String(length=64), nullable=False),
        sa.Column("head_commit", sa.String(length=64), nullable=False),
        sa.Column("base_report_id", sa.Integer(), nullable=True),
        sa.Column("head_report_id", sa.Integer(), nullable=True),
        sa.Column("result", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_new_code_evaluation_project", "new_code_evaluation", ["project"])
    op.create_index("ix_new_code_evaluation_created_at", "new_code_evaluation", ["created_at"])
    op.create_index(
        "ix_new_code_evaluation_lookup",
        "new_code_evaluation",
        ["project", "branch", "head_commit", "created_at"],
    )


def downgrade() -> None:
    """Drop New Code evaluation history."""
    op.drop_index("ix_new_code_evaluation_lookup", table_name="new_code_evaluation")
    op.drop_index("ix_new_code_evaluation_created_at", table_name="new_code_evaluation")
    op.drop_index("ix_new_code_evaluation_project", table_name="new_code_evaluation")
    op.drop_table("new_code_evaluation")
