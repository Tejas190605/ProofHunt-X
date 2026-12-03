"""Add Phase X authorization governance, verification rationale, evidence provenance, and report category fields.

Revision ID: d4e5f6a7b8c0
Revises: c3d4e5f6a7b8
Create Date: 2026-11-12 00:20:00.000000
"""
from alembic import op
import sqlalchemy as sa


revision = "d4e5f6a7b8c0"
down_revision = "c3d4e5f6a7b8"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # 1. targets table: Human-Reviewed Engagement Approval & Governance Sign-off
    with op.batch_alter_table("targets") as batch_op:
        batch_op.add_column(sa.Column("authorization_checklist_json", sa.Text(), nullable=True))
        batch_op.add_column(sa.Column("human_approved_by", sa.String(length=120), nullable=True))
        batch_op.add_column(sa.Column("human_approved_at", sa.DateTime(timezone=True), nullable=True))
        batch_op.add_column(sa.Column("written_authorization_ref", sa.String(length=255), nullable=True))
        batch_op.add_column(sa.Column("emergency_stop_contact", sa.String(length=255), nullable=True))
        batch_op.add_column(
            sa.Column("default_engagement_class", sa.String(length=40), nullable=False, server_default="WEBSITE_QUALITY")
        )

    # 2. findings table: Category A/B Separation & Mandatory Human Confirmation
    with op.batch_alter_table("findings") as batch_op:
        batch_op.add_column(
            sa.Column("assessment_domain", sa.String(length=40), nullable=False, server_default="WEBSITE_QUALITY")
        )
        batch_op.add_column(
            sa.Column("assessment_mode", sa.String(length=40), nullable=False, server_default="PASSIVE")
        )
        batch_op.add_column(sa.Column("human_verified_by", sa.String(length=120), nullable=True))
        batch_op.add_column(sa.Column("verification_rationale", sa.Text(), nullable=True))
        batch_op.add_column(sa.Column("expected_behavior", sa.Text(), nullable=True))
        batch_op.add_column(sa.Column("actual_behavior", sa.Text(), nullable=True))
        batch_op.add_column(sa.Column("limitations_notes", sa.Text(), nullable=True))
        batch_op.create_index("ix_findings_assessment_domain", ["assessment_domain"])
        batch_op.create_index("ix_findings_assessment_mode", ["assessment_mode"])

    # 3. finding_evidence table: 5 Provenance Classes & Stub Detection
    with op.batch_alter_table("finding_evidence") as batch_op:
        batch_op.add_column(
            sa.Column("evidence_class", sa.String(length=50), nullable=False, server_default="DATABASE_PAYLOAD")
        )
        batch_op.add_column(sa.Column("captured_url", sa.String(length=1000), nullable=True))
        batch_op.add_column(sa.Column("captured_at", sa.DateTime(timezone=True), nullable=True))
        batch_op.add_column(sa.Column("provenance_json", sa.Text(), nullable=True))
        batch_op.add_column(sa.Column("artifact_readable", sa.Boolean(), nullable=False, server_default=sa.text("1")))
        batch_op.add_column(sa.Column("is_metadata_stub", sa.Boolean(), nullable=False, server_default=sa.text("0")))
        batch_op.create_index("ix_finding_evidence_evidence_class", ["evidence_class"])
        batch_op.create_index("ix_finding_evidence_is_metadata_stub", ["is_metadata_stub"])

    # 4. reports table: Category Separation & Commercial Guardrail
    with op.batch_alter_table("reports") as batch_op:
        batch_op.add_column(
            sa.Column("report_category", sa.String(length=40), nullable=False, server_default="WEBSITE_QUALITY")
        )
        batch_op.add_column(
            sa.Column("includes_commercial_proposal", sa.Boolean(), nullable=False, server_default=sa.text("0"))
        )
        batch_op.create_index("ix_reports_report_category", ["report_category"])

    # 5. submissions table: Manual-Only Outreach Approval Guard
    with op.batch_alter_table("submissions") as batch_op:
        batch_op.add_column(sa.Column("manual_approval_by", sa.String(length=120), nullable=True))
        batch_op.add_column(sa.Column("manual_approval_at", sa.DateTime(timezone=True), nullable=True))
        batch_op.add_column(sa.Column("outreach_guard_passed", sa.Boolean(), nullable=False, server_default=sa.text("0")))


def downgrade() -> None:
    with op.batch_alter_table("submissions") as batch_op:
        batch_op.drop_column("outreach_guard_passed")
        batch_op.drop_column("manual_approval_at")
        batch_op.drop_column("manual_approval_by")

    with op.batch_alter_table("reports") as batch_op:
        batch_op.drop_index("ix_reports_report_category")
        batch_op.drop_column("includes_commercial_proposal")
        batch_op.drop_column("report_category")

    with op.batch_alter_table("finding_evidence") as batch_op:
        batch_op.drop_index("ix_finding_evidence_is_metadata_stub")
        batch_op.drop_index("ix_finding_evidence_evidence_class")
        batch_op.drop_column("is_metadata_stub")
        batch_op.drop_column("artifact_readable")
        batch_op.drop_column("provenance_json")
        batch_op.drop_column("captured_at")
        batch_op.drop_column("captured_url")
        batch_op.drop_column("evidence_class")

    with op.batch_alter_table("findings") as batch_op:
        batch_op.drop_index("ix_findings_assessment_mode")
        batch_op.drop_index("ix_findings_assessment_domain")
        batch_op.drop_column("limitations_notes")
        batch_op.drop_column("actual_behavior")
        batch_op.drop_column("expected_behavior")
        batch_op.drop_column("verification_rationale")
        batch_op.drop_column("human_verified_by")
        batch_op.drop_column("assessment_mode")
        batch_op.drop_column("assessment_domain")

    with op.batch_alter_table("targets") as batch_op:
        batch_op.drop_column("default_engagement_class")
        batch_op.drop_column("emergency_stop_contact")
        batch_op.drop_column("written_authorization_ref")
        batch_op.drop_column("human_approved_at")
        batch_op.drop_column("human_approved_by")
        batch_op.drop_column("authorization_checklist_json")

