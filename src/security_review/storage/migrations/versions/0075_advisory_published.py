"""Publication date of the advisories and index of their packages.

Adds to ``advisory``:

- ``published``: date the advisory was published (OSV ``published``), to list the new ones
  first. Empty until the next import, which replaces the stored advisories.

Adds to ``advisoryaffected`` the index ``ix_advisoryaffected_component`` (ecosystem and package),
for the lookup of the components of every project.

Revision ID: 0075
Revises: 0074
Create Date: 2026-12-31
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0075"
down_revision: str | None = "0074"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TABLE = "advisory"
_AFFECTED = "advisoryaffected"
_INDEX = "ix_advisoryaffected_component"


def upgrade() -> None:
    """Add the column and the index (kept when they exist)."""
    inspector = sa.inspect(op.get_bind())
    existing = {c["name"] for c in inspector.get_columns(_TABLE)}
    if "published" not in existing:
        with op.batch_alter_table(_TABLE) as batch:
            batch.add_column(sa.Column("published", sa.String(length=40), nullable=True))
    if _INDEX not in {i["name"] for i in inspector.get_indexes(_AFFECTED)}:
        op.create_index(_INDEX, _AFFECTED, ["ecosystem", "package"])


def downgrade() -> None:
    """Drop the index and the column."""
    op.drop_index(_INDEX, table_name=_AFFECTED)
    with op.batch_alter_table(_TABLE) as batch:
        batch.drop_column("published")
