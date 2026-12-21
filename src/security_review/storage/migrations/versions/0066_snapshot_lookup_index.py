"""Index exact whole-codebase snapshot report lookups."""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0066"
down_revision: str | None = "0065"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_INDEX = "ix_securityreport_snapshot_lookup"
_COLUMNS = ["project", "branch", "commit_sha", "review_type", "created_at"]


def upgrade() -> None:
    """Add the composite index used to locate exact base/head scan snapshots."""
    bind = op.get_bind()
    if not sa.inspect(bind).has_table("securityreport"):
        return
    existing = {item["name"] for item in sa.inspect(bind).get_indexes("securityreport")}
    if _INDEX not in existing:
        op.create_index(_INDEX, "securityreport", _COLUMNS)


def downgrade() -> None:
    """Remove the snapshot lookup index."""
    bind = op.get_bind()
    if not sa.inspect(bind).has_table("securityreport"):
        return
    existing = {item["name"] for item in sa.inspect(bind).get_indexes("securityreport")}
    if _INDEX in existing:
        op.drop_index(_INDEX, table_name="securityreport")
