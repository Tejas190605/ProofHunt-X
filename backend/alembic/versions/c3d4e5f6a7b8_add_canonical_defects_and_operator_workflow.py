"""add canonical defects and operator workflow tables

Revision ID: c3d4e5f6a7b8
Revises: b2c3d4e5f6a7
Create Date: 2026-11-11 23:10:00.000000

"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = 'c3d4e5f6a7b8'
down_revision = 'b2c3d4e5f6a7'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        'canonical_defects',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.Column('updated_at', sa.DateTime(), nullable=False),
        sa.Column('target_id', sa.String(length=36), nullable=False),
        sa.Column('canonical_key', sa.String(length=255), nullable=False),
        sa.Column('title', sa.String(length=255), nullable=False),
        sa.Column('audit_type', sa.String(length=50), nullable=False),
        sa.Column('category', sa.String(length=100), nullable=False),
        sa.Column('severity', sa.String(length=50), nullable=False),
        sa.Column('defect_scope', sa.String(length=50), server_default='PAGE_SPECIFIC', nullable=False),
        sa.Column('representative_finding_id', sa.String(length=36), nullable=True),
        sa.Column('raw_observation_count', sa.Integer(), server_default='1', nullable=False),
        sa.Column('status', sa.String(length=50), server_default='ACTIVE', nullable=False),
        sa.Column('notes', sa.Text(), nullable=True),
        sa.ForeignKeyConstraint(['target_id'], ['targets.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('target_id', 'canonical_key', name='uq_canonical_target_key'),
    )
    op.create_index('idx_canonical_target_scope', 'canonical_defects', ['target_id', 'defect_scope'], unique=False)
    op.create_index(op.f('ix_canonical_defects_target_id'), 'canonical_defects', ['target_id'], unique=False)
    op.create_index(op.f('ix_canonical_defects_canonical_key'), 'canonical_defects', ['canonical_key'], unique=False)

    op.create_table(
        'canonical_defect_audit_logs',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('canonical_defect_id', sa.String(length=36), nullable=True),
        sa.Column('action', sa.String(length=50), nullable=False),
        sa.Column('affected_finding_ids', sa.Text(), nullable=False),
        sa.Column('previous_defect_id', sa.String(length=36), nullable=True),
        sa.Column('new_defect_id', sa.String(length=36), nullable=True),
        sa.Column('reason', sa.Text(), nullable=False),
        sa.Column('operator_name', sa.String(length=120), server_default='system', nullable=False),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(['canonical_defect_id'], ['canonical_defects.id'], ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index(op.f('ix_canonical_defect_audit_logs_canonical_defect_id'), 'canonical_defect_audit_logs', ['canonical_defect_id'], unique=False)

    op.create_table(
        'operator_workflow_states',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.Column('updated_at', sa.DateTime(), nullable=False),
        sa.Column('target_id', sa.String(length=36), nullable=False),
        sa.Column('current_step', sa.Integer(), server_default='1', nullable=False),
        sa.Column('steps_json', sa.Text(), nullable=False),
        sa.Column('is_completed', sa.Boolean(), server_default='0', nullable=False),
        sa.Column('signed_off_by', sa.String(length=120), nullable=True),
        sa.Column('signed_off_at', sa.DateTime(), nullable=True),
        sa.ForeignKeyConstraint(['target_id'], ['targets.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('target_id'),
    )
    op.create_index(op.f('ix_operator_workflow_states_target_id'), 'operator_workflow_states', ['target_id'], unique=True)

    with op.batch_alter_table('findings', schema=None) as batch_op:
        batch_op.add_column(sa.Column('canonical_defect_id', sa.String(length=36), nullable=True))
        batch_op.create_index('ix_findings_canonical_defect_id', ['canonical_defect_id'], unique=False)
        batch_op.create_foreign_key(
            'fk_findings_canonical_defect_id',
            'canonical_defects',
            ['canonical_defect_id'],
            ['id'],
            ondelete='SET NULL',
        )


def downgrade() -> None:
    with op.batch_alter_table('findings', schema=None) as batch_op:
        batch_op.drop_constraint('fk_findings_canonical_defect_id', type_='foreignkey')
        batch_op.drop_index('ix_findings_canonical_defect_id')
        batch_op.drop_column('canonical_defect_id')

    op.drop_index(op.f('ix_operator_workflow_states_target_id'), table_name='operator_workflow_states')
    op.drop_table('operator_workflow_states')
    op.drop_index(op.f('ix_canonical_defect_audit_logs_canonical_defect_id'), table_name='canonical_defect_audit_logs')
    op.drop_table('canonical_defect_audit_logs')
    op.drop_index(op.f('ix_canonical_defects_canonical_key'), table_name='canonical_defects')
    op.drop_index(op.f('ix_canonical_defects_target_id'), table_name='canonical_defects')
    op.drop_index('idx_canonical_target_scope', table_name='canonical_defects')
    op.drop_table('canonical_defects')

