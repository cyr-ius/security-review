"""Notifications sent through the connectors.

- ``notificationdelivery``: those sent, or that failed, by connector;
- ``connectortarget.destination``: 500 characters, the bound of the API (a webhook is long).

Revision ID: 0080
Revises: 0079
Create Date: 2027-01-01
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0080"
down_revision: str | None = "0079"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_DELIVERIES = "notificationdelivery"
_TARGETS = "connectortarget"


def _resize_destination(old: int, new: int) -> None:
    """Change the length of the destination of a project."""
    with op.batch_alter_table(_TARGETS) as batch:
        batch.alter_column(
            "destination",
            existing_type=sa.String(length=old),
            type_=sa.String(length=new),
            existing_nullable=False,
        )


def upgrade() -> None:
    """Widen the destination and add the table (kept when it exists)."""
    _resize_destination(200, 500)
    if _DELIVERIES in sa.inspect(op.get_bind()).get_table_names():
        return
    op.create_table(
        _DELIVERIES,
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("connector", sa.String(length=20), nullable=False),
        sa.Column("kind", sa.String(length=40), nullable=False),
        sa.Column("project", sa.String(length=200), nullable=False),
        sa.Column("ref", sa.String(length=64), nullable=False),
        sa.Column("state", sa.String(length=20), nullable=False),
        sa.Column("error", sa.String(length=500), nullable=True),
        sa.Column("attempts", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("connector", "kind", "project", "ref"),
    )


def downgrade() -> None:
    """Drop the table and the destinations of the notification connectors, which the former
    version neither knows nor masks."""
    op.drop_table(_DELIVERIES)
    targets = sa.table(_TARGETS, sa.column("kind"), sa.column("destination"))
    op.execute(
        targets.delete().where(
            targets.c.kind.in_(["slack", "teams", "email", "webhook"])
            | (sa.func.length(targets.c.destination) > 200)
        )
    )
    _resize_destination(500, 200)
