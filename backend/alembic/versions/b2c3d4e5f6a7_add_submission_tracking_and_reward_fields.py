"""add submission tracking and reward fields

Revision ID: b2c3d4e5f6a7
Revises: a1b2c3d4e5f6
Create Date: 2026-11-03 00:30:00.000000

"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = 'b2c3d4e5f6a7'
down_revision = 'a1b2c3d4e5f6'
branch_labels = None
depends_on = None


def upgrade() -> None:
    # 1. Add fields to submissions
    with op.batch_alter_table('submissions', schema=None) as batch_op:
        batch_op.add_column(sa.Column('finding_id', sa.String(length=36), nullable=True))
        batch_op.add_column(sa.Column('destination', sa.String(length=255), nullable=True))
        batch_op.add_column(sa.Column('submission_method', sa.String(length=50), server_default='EMAIL', nullable=False))
        batch_op.add_column(sa.Column('program_reference', sa.String(length=255), nullable=True))
        batch_op.add_column(sa.Column('follow_up_date', sa.DateTime(), nullable=True))
        batch_op.add_column(sa.Column('is_acknowledged', sa.Boolean(), server_default='0', nullable=False))
        batch_op.add_column(sa.Column('is_resolved', sa.Boolean(), server_default='0', nullable=False))
        batch_op.create_index('idx_submission_follow_up', ['follow_up_date'], unique=False)
        batch_op.create_foreign_key('fk_submissions_finding_id', 'findings', ['finding_id'], ['id'], ondelete='SET NULL')

    # 2. Add fields to rewards_recognition
    with op.batch_alter_table('rewards_recognition', schema=None) as batch_op:
        batch_op.add_column(sa.Column('payment_status', sa.String(length=50), server_default='PENDING', nullable=False))
        batch_op.add_column(sa.Column('recognition_details', sa.Text(), nullable=True))
        batch_op.add_column(sa.Column('acknowledgement_details', sa.Text(), nullable=True))
        batch_op.add_column(sa.Column('is_confirmed', sa.Boolean(), server_default='0', nullable=False))
        batch_op.create_index('idx_rewards_confirmed_status', ['is_confirmed', 'payment_status'], unique=False)


def downgrade() -> None:
    with op.batch_alter_table('rewards_recognition', schema=None) as batch_op:
        batch_op.drop_index('idx_rewards_confirmed_status')
        batch_op.drop_column('is_confirmed')
        batch_op.drop_column('acknowledgement_details')
        batch_op.drop_column('recognition_details')
        batch_op.drop_column('payment_status')

    with op.batch_alter_table('submissions', schema=None) as batch_op:
        batch_op.drop_constraint('fk_submissions_finding_id', type_='foreignkey')
        batch_op.drop_index('idx_submission_follow_up')
        batch_op.drop_column('is_resolved')
        batch_op.drop_column('is_acknowledged')
        batch_op.drop_column('follow_up_date')
        batch_op.drop_column('program_reference')
        batch_op.drop_column('submission_method')
        batch_op.drop_column('destination')
        batch_op.drop_column('finding_id')

