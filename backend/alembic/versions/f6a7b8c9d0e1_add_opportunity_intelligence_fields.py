"""add_opportunity_intelligence_fields

Revision ID: f6a7b8c9d0e1
Revises: e5f6a7b8c9d0
Create Date: 2026-11-02 23:58:00.000000

"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'f6a7b8c9d0e1'
down_revision: Union[str, Sequence[str], None] = 'e5f6a7b8c9d0'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Add opportunity intelligence fields to opportunities table."""
    with op.batch_alter_table('opportunities') as batch_op:
        batch_op.add_column(sa.Column('finding_id', sa.String(length=36), nullable=True))
        batch_op.add_column(sa.Column('program_name', sa.String(length=255), nullable=True))
        batch_op.add_column(sa.Column('official_url', sa.String(length=500), nullable=True))
        batch_op.add_column(sa.Column('program_operator', sa.String(length=100), server_default='Direct', nullable=False))
        batch_op.add_column(sa.Column('category', sa.String(length=50), server_default='RESPONSIBLE_DISCLOSURE', nullable=False))
        batch_op.add_column(sa.Column('reward_type', sa.String(length=50), server_default='UNKNOWN', nullable=False))
        batch_op.add_column(sa.Column('reward_availability', sa.Boolean(), server_default='0', nullable=False))
        batch_op.add_column(sa.Column('reward_conditions', sa.Text(), nullable=True))
        batch_op.add_column(sa.Column('recognition_availability', sa.Boolean(), server_default='0', nullable=False))
        batch_op.add_column(sa.Column('eligibility_requirements', sa.Text(), nullable=True))
        batch_op.add_column(sa.Column('scope_description', sa.Text(), nullable=True))
        batch_op.add_column(sa.Column('accepted_categories', sa.Text(), nullable=True))
        batch_op.add_column(sa.Column('disclosure_requirements', sa.Text(), nullable=True))
        batch_op.add_column(sa.Column('submission_procedure', sa.Text(), nullable=True))
        batch_op.add_column(sa.Column('contact_channel', sa.String(length=255), nullable=True))
        batch_op.add_column(sa.Column('source_evidence', sa.Text(), nullable=True))
        batch_op.add_column(sa.Column('last_verified_at', sa.DateTime(timezone=True), nullable=True))
        batch_op.add_column(sa.Column('is_verified', sa.Boolean(), server_default='0', nullable=False))
        batch_op.create_foreign_key('fk_opportunities_finding_id', 'findings', ['finding_id'], ['id'], ondelete='SET NULL')
        batch_op.create_index('idx_opportunity_reward_category', ['reward_type', 'category'], unique=False)
        batch_op.create_index('ix_opportunities_program_name', ['program_name'], unique=False)


def downgrade() -> None:
    """Revert opportunity intelligence fields."""
    with op.batch_alter_table('opportunities') as batch_op:
        batch_op.drop_index('ix_opportunities_program_name')
        batch_op.drop_index('idx_opportunity_reward_category')
        batch_op.drop_constraint('fk_opportunities_finding_id', type_='foreignkey')
        batch_op.drop_column('is_verified')
        batch_op.drop_column('last_verified_at')
        batch_op.drop_column('source_evidence')
        batch_op.drop_column('contact_channel')
        batch_op.drop_column('submission_procedure')
        batch_op.drop_column('disclosure_requirements')
        batch_op.drop_column('accepted_categories')
        batch_op.drop_column('scope_description')
        batch_op.drop_column('eligibility_requirements')
        batch_op.drop_column('recognition_availability')
        batch_op.drop_column('reward_conditions')
        batch_op.drop_column('reward_availability')
        batch_op.drop_column('reward_type')
        batch_op.drop_column('category')
        batch_op.drop_column('program_operator')
        batch_op.drop_column('official_url')
        batch_op.drop_column('program_name')
        batch_op.drop_column('finding_id')

