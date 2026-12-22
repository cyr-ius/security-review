"""Persist immutable New Code evaluations for exact base/head comparisons."""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0065"
down_revision: str | None = "0064"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_INDEXES = {
    "ix_new_code_evaluation_project": ["project"],
    "ix_new_code_evaluation_created_at": ["created_at"],
    "ix_new_code_evaluation_lookup": ["project", "branch", "head_commit", "created_at"],
}


def upgrade() -> None:
    """Create the table and indexes, tolerating a database already at the model schema."""
    bind = op.get_bind()
    if not sa.inspect(bind).has_table("new_code_evaluation"):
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

    existing = {item["name"] for item in sa.inspect(bind).get_indexes("new_code_evaluation")}
    for name, columns in _INDEXES.items():
        if name not in existing:
            op.create_index(name, "new_code_evaluation", columns)


def downgrade() -> None:
    """Drop New Code evaluation history when present."""
    bind = op.get_bind()
    if not sa.inspect(bind).has_table("new_code_evaluation"):
        return
    existing = {item["name"] for item in sa.inspect(bind).get_indexes("new_code_evaluation")}
    for name in reversed(tuple(_INDEXES)):
        if name in existing:
            op.drop_index(name, table_name="new_code_evaluation")
    op.drop_table("new_code_evaluation")
