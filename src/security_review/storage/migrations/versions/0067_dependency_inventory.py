"""Keep the inventory of the resolved components of a dependency scan.

- ``dependency_inventory``: JSON components (ecosystem, normalized name, version) of each file of
  a dependency scan saved by the controller, compared by the diff-aware gate; None otherwise.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0067"
down_revision: str | None = "0066"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Add the dependency inventory column of the reports."""
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if not inspector.has_table("securityreport"):
        return
    if "dependency_inventory" not in {c["name"] for c in inspector.get_columns("securityreport")}:
        with op.batch_alter_table("securityreport") as batch:
            batch.add_column(sa.Column("dependency_inventory", sa.String(), nullable=True))


def downgrade() -> None:
    """Remove the dependency inventory column of the reports."""
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if not inspector.has_table("securityreport"):
        return
    if "dependency_inventory" in {c["name"] for c in inspector.get_columns("securityreport")}:
        with op.batch_alter_table("securityreport") as batch:
            batch.drop_column("dependency_inventory")
