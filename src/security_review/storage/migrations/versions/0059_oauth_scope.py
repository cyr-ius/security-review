"""Scope of an OAuth request and grant.

Adds ``scope`` to ``oauthauthorization`` and ``oauthgrant``: ``mcp`` (the MCP server, every
existing row) or ``ide`` (the ``/api/v1/ide`` routes of the controller, an editor), see
oauth_server.

Revision ID: 0059
Revises: 0058
Create Date: 2026-12-18
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0059"
down_revision: str | None = "0058"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TABLES = ("oauthauthorization", "oauthgrant")
_COLUMN = "scope"


def upgrade() -> None:
    """Add the column, ``mcp`` for the existing rows (kept when it exists)."""
    for table in _TABLES:
        existing = {c["name"] for c in sa.inspect(op.get_bind()).get_columns(table)}
        if _COLUMN not in existing:
            with op.batch_alter_table(table) as batch:
                batch.add_column(
                    sa.Column(_COLUMN, sa.String(length=20), nullable=False, server_default="mcp")
                )


def downgrade() -> None:
    """Drop the column."""
    for table in _TABLES:
        with op.batch_alter_table(table) as batch:
            batch.drop_column(_COLUMN)
