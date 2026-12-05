"""add threat intel cache

Revision ID: c4e8a1b92d10
Revises: 7a7e248a8277
Create Date: 2026-11-29 23:30:00
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "c4e8a1b92d10"
down_revision: Union[str, Sequence[str], None] = "7a7e248a8277"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "threat_intel_cache",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("source", sa.String(length=32), nullable=False),
        sa.Column("indicator", sa.String(length=2048), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("payload", sa.JSON(), nullable=False),
        sa.Column("fetched_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("source", "indicator", name="uq_threat_intel_source_indicator"),
    )
    op.create_index("ix_threat_intel_cache_source", "threat_intel_cache", ["source"])
    op.create_index("ix_threat_intel_cache_expires_at", "threat_intel_cache", ["expires_at"])


def downgrade() -> None:
    op.drop_index("ix_threat_intel_cache_expires_at", table_name="threat_intel_cache")
    op.drop_index("ix_threat_intel_cache_source", table_name="threat_intel_cache")
    op.drop_table("threat_intel_cache")
