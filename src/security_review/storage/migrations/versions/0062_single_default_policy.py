"""One default security policy at most.

Adds the partial unique index ``ix_securitypolicy_default`` on ``securitypolicy.is_default``
(only the rows where it is true): two concurrent changes could leave two default policies, and
the one that judged the projects without a policy was then arbitrary. Of several default
policies, the one updated last stays the default; the others stay, as ordinary policies.

Revision ID: 0062
Revises: 0061
Create Date: 2026-12-20
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0062"
down_revision: str | None = "0061"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

INDEX = "ix_securitypolicy_default"

_policies = sa.table(
    "securitypolicy",
    sa.column("id", sa.Integer()),
    sa.column("is_default", sa.Boolean()),
    sa.column("updated_at", sa.DateTime()),
)


def _keep_one_default(connection: sa.Connection) -> None:
    """Keep the default flag on the policy updated last (then the highest id) only."""
    kept = connection.execute(
        sa.select(_policies.c.id)
        .where(_policies.c.is_default.is_(True))
        .order_by(_policies.c.updated_at.desc(), _policies.c.id.desc())
        .limit(1)
    ).scalar()
    if kept is not None:
        connection.execute(
            sa.update(_policies)
            .where(_policies.c.is_default.is_(True), _policies.c.id != kept)
            .values(is_default=False)
        )


def upgrade() -> None:
    """Keep a single default policy, then add the index (kept when it exists)."""
    connection = op.get_bind()
    if INDEX not in {index["name"] for index in sa.inspect(connection).get_indexes(_policies.name)}:
        _keep_one_default(connection)
        op.create_index(
            INDEX,
            _policies.name,
            ["is_default"],
            unique=True,
            sqlite_where=sa.text("is_default"),
            postgresql_where=sa.text("is_default"),
        )


def downgrade() -> None:
    """Drop the index: the application alone keeps a single default policy."""
    op.drop_index(INDEX, table_name=_policies.name)
