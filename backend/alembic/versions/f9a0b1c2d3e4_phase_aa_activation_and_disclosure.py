"""Add Phase AA program activation, finding linkage, submission receipt, response timeline, and reward evidence columns.

Revision ID: f9a0b1c2d3e4
Revises: e8f9a0b1c2d3
Create Date: 2026-11-12 23:45:00.000000
"""
from alembic import op
import sqlalchemy as sa


revision = "f9a0b1c2d3e4"
down_revision = "e8f9a0b1c2d3"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # 1. Program Authorization Dossiers
    with op.batch_alter_table("program_authorization_dossiers") as batch_op:
        batch_op.add_column(sa.Column("activation_checklist_json", sa.Text(), nullable=True))
        batch_op.add_column(sa.Column("activated_asset", sa.String(length=255), nullable=True))
        batch_op.add_column(sa.Column("activation_confirmed_at", sa.DateTime(timezone=True), nullable=True))
        batch_op.add_column(sa.Column("activation_notes", sa.Text(), nullable=True))

    # 2. External Engagements
    with op.batch_alter_table("external_engagements") as batch_op:
        batch_op.add_column(sa.Column("authorized_asset", sa.String(length=255), nullable=True))
        batch_op.add_column(sa.Column("checks_performed_json", sa.Text(), nullable=True))
        batch_op.add_column(sa.Column("rate_limit_observed", sa.String(length=120), nullable=True))
        batch_op.add_column(sa.Column("closure_reason", sa.String(length=120), nullable=True))

    # 3. Findings
    with op.batch_alter_table("findings") as batch_op:
        batch_op.add_column(sa.Column("engagement_id", sa.String(length=36), nullable=True))
        batch_op.add_column(sa.Column("severity_justification", sa.Text(), nullable=True))
        batch_op.add_column(sa.Column("scope_confirmed", sa.Boolean(), nullable=False, server_default=sa.text("0")))
        batch_op.create_index("ix_findings_engagement_id", ["engagement_id"])
        batch_op.create_index("ix_findings_scope_confirmed", ["scope_confirmed"])

    # 4. Submissions
    with op.batch_alter_table("submissions") as batch_op:
        batch_op.add_column(sa.Column("engagement_id", sa.String(length=36), nullable=True))
        batch_op.add_column(sa.Column("official_submission_id", sa.String(length=120), nullable=True))
        batch_op.add_column(sa.Column("submission_url", sa.String(length=500), nullable=True))
        batch_op.add_column(sa.Column("confirmation_receipt", sa.Text(), nullable=True))
        batch_op.add_column(sa.Column("evidence_package_path", sa.String(length=500), nullable=True))
        batch_op.add_column(sa.Column("report_version", sa.String(length=40), nullable=True, server_default="1.0"))
        batch_op.create_index("ix_submissions_engagement_id", ["engagement_id"])
        batch_op.create_index("ix_submissions_official_submission_id", ["official_submission_id"])

    # 5. Submission Responses
    with op.batch_alter_table("submission_responses") as batch_op:
        batch_op.add_column(sa.Column("response_stage", sa.String(length=60), nullable=True))
        batch_op.add_column(sa.Column("remediation_notes", sa.Text(), nullable=True))
        batch_op.add_column(sa.Column("evidence_hash", sa.String(length=64), nullable=True))
        batch_op.create_index("ix_submission_responses_response_stage", ["response_stage"])

    # 6. Rewards Recognition
    with op.batch_alter_table("rewards_recognition") as batch_op:
        batch_op.add_column(sa.Column("cve_id", sa.String(length=50), nullable=True))
        batch_op.add_column(sa.Column("advisory_url", sa.String(length=500), nullable=True))
        batch_op.add_column(sa.Column("payment_evidence_path", sa.String(length=500), nullable=True))
        batch_op.add_column(sa.Column("payment_evidence_sha256", sa.String(length=64), nullable=True))
        batch_op.create_index("ix_rewards_recognition_cve_id", ["cve_id"])


def downgrade() -> None:
    pass
