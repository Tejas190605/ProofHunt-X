"""Add Phase AB operations, revalidation, review gates, 13-event responses, and remediation retest records.

Revision ID: a0b1c2d3e4f5
Revises: f9a0b1c2d3e4
Create Date: 2026-11-13 00:30:00.000000
"""
from alembic import op
import sqlalchemy as sa


revision = "a0b1c2d3e4f5"
down_revision = "f9a0b1c2d3e4"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # 1. Program Authorization Dossiers
    with op.batch_alter_table("program_authorization_dossiers") as batch_op:
        batch_op.add_column(
            sa.Column("authorization_type", sa.String(length=80), nullable=False, server_default="PUBLIC_VDP")
        )
        batch_op.add_column(sa.Column("policy_valid_until", sa.DateTime(timezone=True), nullable=True))
        batch_op.add_column(sa.Column("policy_last_revalidated_at", sa.DateTime(timezone=True), nullable=True))
        batch_op.add_column(sa.Column("policy_revalidation_notes", sa.Text(), nullable=True))
        batch_op.add_column(
            sa.Column("policy_change_detected", sa.Boolean(), nullable=False, server_default=sa.text("0"))
        )
        batch_op.create_index("ix_program_dossiers_auth_type", ["authorization_type"])
        batch_op.create_index("ix_program_dossiers_policy_change", ["policy_change_detected"])

    # 2. External Engagements
    with op.batch_alter_table("external_engagements") as batch_op:
        batch_op.add_column(sa.Column("tool_versions_json", sa.Text(), nullable=True))
        batch_op.add_column(sa.Column("assessment_config_json", sa.Text(), nullable=True))
        batch_op.add_column(
            sa.Column("request_budget_max", sa.Integer(), nullable=False, server_default=sa.text("50"))
        )
        batch_op.add_column(
            sa.Column("requests_executed_count", sa.Integer(), nullable=False, server_default=sa.text("0"))
        )
        batch_op.add_column(
            sa.Column("rate_limit_enforced", sa.String(length=120), nullable=True, server_default="<= 1 req/sec")
        )

    # 3. Findings
    with op.batch_alter_table("findings") as batch_op:
        batch_op.add_column(
            sa.Column("manual_review_status", sa.String(length=60), nullable=True, server_default="NOT_REQUIRED")
        )
        batch_op.add_column(sa.Column("manual_review_decision", sa.String(length=60), nullable=True))
        batch_op.add_column(sa.Column("manual_review_by", sa.String(length=120), nullable=True))
        batch_op.add_column(sa.Column("manual_review_at", sa.DateTime(timezone=True), nullable=True))
        batch_op.add_column(
            sa.Column(
                "finding_classification",
                sa.String(length=60),
                nullable=True,
                server_default="CONFIRMED_VULNERABILITY",
            )
        )
        batch_op.add_column(
            sa.Column("retest_status", sa.String(length=60), nullable=True, server_default="NOT_RETESTED")
        )
        batch_op.add_column(sa.Column("claimed_remediation_date", sa.DateTime(timezone=True), nullable=True))
        batch_op.create_index("ix_findings_manual_review_status", ["manual_review_status"])
        batch_op.create_index("ix_findings_finding_classification", ["finding_classification"])
        batch_op.create_index("ix_findings_retest_status", ["retest_status"])

    # 4. Submission Responses
    with op.batch_alter_table("submission_responses") as batch_op:
        batch_op.add_column(sa.Column("event_type", sa.String(length=80), nullable=True))
        batch_op.add_column(sa.Column("communication_channel", sa.String(length=80), nullable=True))
        batch_op.add_column(sa.Column("contact_identifier", sa.String(length=200), nullable=True))
        batch_op.add_column(sa.Column("attachment_sha256", sa.String(length=64), nullable=True))
        batch_op.add_column(sa.Column("operator_notes", sa.Text(), nullable=True))
        batch_op.add_column(
            sa.Column("verified_by_operator", sa.Boolean(), nullable=False, server_default=sa.text("0"))
        )
        batch_op.create_index("ix_submission_responses_event_type", ["event_type"])
        batch_op.create_index("ix_submission_responses_verified_by_operator", ["verified_by_operator"])

    # 5. Create Remediation Retest Records Table
    op.create_table(
        "remediation_retest_records",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column(
            "finding_id",
            sa.String(length=36),
            sa.ForeignKey("findings.id", ondelete="CASCADE"),
            nullable=False,
            index=True,
        ),
        sa.Column(
            "submission_id",
            sa.String(length=36),
            sa.ForeignKey("submissions.id", ondelete="SET NULL"),
            nullable=True,
            index=True,
        ),
        sa.Column(
            "engagement_id",
            sa.String(length=36),
            sa.ForeignKey("external_engagements.id", ondelete="SET NULL"),
            nullable=True,
            index=True,
        ),
        sa.Column("retest_code", sa.String(length=100), nullable=False, unique=True, index=True),
        sa.Column("target_domain", sa.String(length=255), nullable=False, index=True),
        sa.Column("affected_url", sa.String(length=1000), nullable=False),
        sa.Column("claimed_fix_date", sa.DateTime(timezone=True), nullable=True),
        sa.Column("claimed_fix_notes", sa.Text(), nullable=True),
        sa.Column("retest_executed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("retest_tool_version", sa.String(length=120), nullable=True),
        sa.Column("retest_outcome", sa.String(length=60), nullable=False, index=True),
        sa.Column("before_evidence_sha256", sa.String(length=64), nullable=True),
        sa.Column("after_evidence_sha256", sa.String(length=64), nullable=True),
        sa.Column("http_status_before", sa.Integer(), nullable=True),
        sa.Column("http_status_after", sa.Integer(), nullable=True),
        sa.Column("response_diff_summary", sa.Text(), nullable=True),
        sa.Column("human_signoff", sa.Boolean(), nullable=False, server_default=sa.text("0"), index=True),
        sa.Column("signed_off_by", sa.String(length=120), nullable=True),
        sa.Column("signed_off_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("notes", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )


def downgrade() -> None:
    op.drop_table("remediation_retest_records")

    with op.batch_alter_table("submission_responses") as batch_op:
        batch_op.drop_index("ix_submission_responses_verified_by_operator")
        batch_op.drop_index("ix_submission_responses_event_type")
        batch_op.drop_column("verified_by_operator")
        batch_op.drop_column("operator_notes")
        batch_op.drop_column("attachment_sha256")
        batch_op.drop_column("contact_identifier")
        batch_op.drop_column("communication_channel")
        batch_op.drop_column("event_type")

    with op.batch_alter_table("findings") as batch_op:
        batch_op.drop_index("ix_findings_retest_status")
        batch_op.drop_index("ix_findings_finding_classification")
        batch_op.drop_index("ix_findings_manual_review_status")
        batch_op.drop_column("claimed_remediation_date")
        batch_op.drop_column("retest_status")
        batch_op.drop_column("finding_classification")
        batch_op.drop_column("manual_review_at")
        batch_op.drop_column("manual_review_by")
        batch_op.drop_column("manual_review_decision")
        batch_op.drop_column("manual_review_status")

    with op.batch_alter_table("external_engagements") as batch_op:
        batch_op.drop_column("rate_limit_enforced")
        batch_op.drop_column("requests_executed_count")
        batch_op.drop_column("request_budget_max")
        batch_op.drop_column("assessment_config_json")
        batch_op.drop_column("tool_versions_json")

    with op.batch_alter_table("program_authorization_dossiers") as batch_op:
        batch_op.drop_index("ix_program_dossiers_policy_change")
        batch_op.drop_index("ix_program_dossiers_auth_type")
        batch_op.drop_column("policy_change_detected")
        batch_op.drop_column("policy_revalidation_notes")
        batch_op.drop_column("policy_last_revalidated_at")
        batch_op.drop_column("policy_valid_until")
        batch_op.drop_column("authorization_type")
