"""add_evidence_vault_fields

Revision ID: e5f6a7b8c9d0
Revises: d4e5f6a7b8c9
Create Date: 2026-11-02 23:48:00.000000

"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'e5f6a7b8c9d0'
down_revision: Union[str, Sequence[str], None] = 'd4e5f6a7b8c9'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Add target_id, integrity_status, is_missing, last_verified_at to finding_evidence."""
    with op.batch_alter_table('finding_evidence') as batch_op:
        batch_op.add_column(sa.Column('target_id', sa.String(length=36), nullable=True))
        batch_op.add_column(sa.Column('integrity_status', sa.String(length=50), server_default='INTACT', nullable=False))
        batch_op.add_column(sa.Column('is_missing', sa.Boolean(), server_default='0', nullable=False))
        batch_op.add_column(sa.Column('last_verified_at', sa.DateTime(timezone=True), nullable=True))
        batch_op.alter_column('finding_id', existing_type=sa.String(length=36), nullable=True)
        batch_op.create_foreign_key('fk_finding_evidence_target_id', 'targets', ['target_id'], ['id'], ondelete='CASCADE')
        batch_op.create_index('idx_evidence_target_type', ['target_id', 'evidence_type'], unique=False)


def downgrade() -> None:
    """Revert evidence vault fields."""
    with op.batch_alter_table('finding_evidence') as batch_op:
        batch_op.drop_index('idx_evidence_target_type')
        batch_op.drop_constraint('fk_finding_evidence_target_id', type_='foreignkey')
        batch_op.drop_column('last_verified_at')
        batch_op.drop_column('is_missing')
        batch_op.drop_column('integrity_status')
        batch_op.drop_column('target_id')
        batch_op.alter_column('finding_id', existing_type=sa.String(length=36), nullable=False)
