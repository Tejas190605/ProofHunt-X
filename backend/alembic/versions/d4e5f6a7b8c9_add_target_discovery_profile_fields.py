"""add_target_discovery_profile_fields

Revision ID: d4e5f6a7b8c9
Revises: c92a5bbe4c1d
Create Date: 2026-11-02 00:52:00.000000

"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'd4e5f6a7b8c9'
down_revision: Union[str, Sequence[str], None] = 'c92a5bbe4c1d'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Add target discovery and profile fields."""
    with op.batch_alter_table('targets') as batch_op:
        batch_op.add_column(sa.Column('url', sa.String(length=500), nullable=True))
        batch_op.add_column(sa.Column('website_title', sa.String(length=255), nullable=True))
        batch_op.add_column(sa.Column('cms', sa.String(length=100), nullable=True))
        batch_op.add_column(sa.Column('category', sa.String(length=100), nullable=True))
        batch_op.add_column(sa.Column('tags', sa.String(length=255), nullable=True))
        batch_op.add_column(sa.Column('priority', sa.String(length=20), server_default='MEDIUM', nullable=False))
        batch_op.add_column(sa.Column('notes', sa.Text(), nullable=True))
        batch_op.add_column(sa.Column('last_investigated_at', sa.DateTime(timezone=True), nullable=True))
        batch_op.create_index('ix_targets_category', ['category'], unique=False)
        batch_op.create_index('ix_targets_priority', ['priority'], unique=False)
        batch_op.create_index('idx_targets_category_priority', ['category', 'priority'], unique=False)


def downgrade() -> None:
    """Revert target discovery and profile fields."""
    with op.batch_alter_table('targets') as batch_op:
        batch_op.drop_index('idx_targets_category_priority')
        batch_op.drop_index('ix_targets_priority')
        batch_op.drop_index('ix_targets_category')
        batch_op.drop_column('last_investigated_at')
        batch_op.drop_column('notes')
        batch_op.drop_column('priority')
        batch_op.drop_column('tags')
        batch_op.drop_column('category')
        batch_op.drop_column('cms')
        batch_op.drop_column('website_title')
        batch_op.drop_column('url')

