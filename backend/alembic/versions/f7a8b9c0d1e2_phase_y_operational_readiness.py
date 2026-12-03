"""Add Phase Y operational readiness, authorization classification, recovery logs, engagement, delivery, and reward accounting fields.

Revision ID: f7a8b9c0d1e2
Revises: d4e5f6a7b8c0
Create Date: 2026-11-12 15:30:00.000000
"""
from alembic import op
import sqlalchemy as sa


revision = "f7a8b9c0d1e2"
down_revision = "d4e5f6a7b8c0"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("targets") as batch_op:
        batch_op.add_column(
            sa.Column(
                "authorization_classification",
                sa.String(length=60),
                nullable=False,
                server_default="PASSIVE_ASSESSMENT_ALLOWED",
            )
        )
        batch_op.add_column(sa.Column("policy_verified_at", sa.DateTime(timezone=True), nullable=True))
        batch_op.add_column(sa.Column("policy_content_hash", sa.String(length=64), nullable=True))
        batch_op.add_column(
            sa.Column("policy_change_detected", sa.Boolean(), nullable=False, server_default=sa.text("0"))
        )
        batch_op.add_column(sa.Column("permitted_testing_methods_json", sa.Text(), nullable=True))
        batch_op.add_column(sa.Column("prohibited_testing_methods_json", sa.Text(), nullable=True))
        batch_op.add_column(sa.Column("safe_harbor_excerpt", sa.Text(), nullable=True))
        batch_op.add_column(sa.Column("authorization_evidence_path", sa.String(length=500), nullable=True))

    with op.batch_alter_table("disclosure_policies") as batch_op:
        batch_op.add_column(sa.Column("in_scope_assets_json", sa.Text(), nullable=True))
        batch_op.add_column(sa.Column("out_of_scope_assets_json", sa.Text(), nullable=True))
        batch_op.add_column(sa.Column("permitted_methods_json", sa.Text(), nullable=True))
        batch_op.add_column(sa.Column("prohibited_methods_json", sa.Text(), nullable=True))
        batch_op.add_column(sa.Column("policy_content_hash", sa.String(length=64), nullable=True))
        batch_op.add_column(sa.Column("policy_verified_at", sa.DateTime(timezone=True), nullable=True))
        batch_op.add_column(sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True))
        batch_op.add_column(
            sa.Column("policy_change_detected", sa.Boolean(), nullable=False, server_default=sa.text("0"))
        )

    with op.batch_alter_table("findings") as batch_op:
        batch_op.add_column(
            sa.Column("verification_stage", sa.String(length=40), nullable=False, server_default="OBSERVED")
        )
        batch_op.add_column(
            sa.Column("evidence_completeness_score", sa.Float(), nullable=False, server_default="0.0")
        )

    with op.batch_alter_table("finding_evidence") as batch_op:
        batch_op.add_column(
            sa.Column(
                "evidence_classification",
                sa.String(length=50),
                nullable=False,
                server_default="VERIFIED_ARTIFACT",
            )
        )
        batch_op.add_column(sa.Column("recovery_source_path", sa.String(length=500), nullable=True))
        batch_op.add_column(sa.Column("recovery_status", sa.String(length=50), nullable=True))
        batch_op.add_column(
            sa.Column("contains_sensitive_data", sa.Boolean(), nullable=False, server_default=sa.text("0"))
        )
        batch_op.add_column(
            sa.Column("redacted_before_export", sa.Boolean(), nullable=False, server_default=sa.text("0"))
        )

    with op.batch_alter_table("opportunities") as batch_op:
        batch_op.add_column(sa.Column("permitted_vuln_categories", sa.Text(), nullable=True))
        batch_op.add_column(sa.Column("excluded_vuln_categories", sa.Text(), nullable=True))
        batch_op.add_column(sa.Column("safe_harbor_summary", sa.Text(), nullable=True))
        batch_op.add_column(sa.Column("reporting_instructions", sa.Text(), nullable=True))
        batch_op.add_column(
            sa.Column(
                "program_eligibility_class",
                sa.String(length=80),
                nullable=False,
                server_default="Unknown eligibility",
            )
        )
        batch_op.add_column(sa.Column("policy_verified_date", sa.DateTime(timezone=True), nullable=True))

    with op.batch_alter_table("submissions") as batch_op:
        batch_op.add_column(sa.Column("delivery_channel", sa.String(length=60), nullable=True))
        batch_op.add_column(sa.Column("email_draft_path", sa.String(length=500), nullable=True))
        batch_op.add_column(sa.Column("remediation_deadline", sa.DateTime(timezone=True), nullable=True))
        batch_op.add_column(sa.Column("retest_evidence_id", sa.String(length=36), nullable=True))
        batch_op.add_column(sa.Column("portal_submission_notes", sa.Text(), nullable=True))

    with op.batch_alter_table("submission_responses") as batch_op:
        batch_op.add_column(sa.Column("attachment_path", sa.String(length=500), nullable=True))
        batch_op.add_column(sa.Column("follow_up_due_at", sa.DateTime(timezone=True), nullable=True))

    with op.batch_alter_table("rewards_recognition") as batch_op:
        batch_op.add_column(
            sa.Column("reward_stage", sa.String(length=40), nullable=False, server_default="EXPECTED")
        )
        batch_op.add_column(sa.Column("published_reward_range", sa.String(length=120), nullable=True))
        batch_op.add_column(sa.Column("payment_date", sa.DateTime(timezone=True), nullable=True))
        batch_op.add_column(sa.Column("transaction_reference", sa.String(length=150), nullable=True))
        batch_op.add_column(sa.Column("public_credit_url", sa.String(length=500), nullable=True))

    op.create_table(
        "authorization_approval_logs",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("target_id", sa.String(length=36), sa.ForeignKey("targets.id", ondelete="CASCADE"), nullable=False),
        sa.Column("actor", sa.String(length=120), nullable=False),
        sa.Column("action", sa.String(length=80), nullable=False),
        sa.Column("previous_status", sa.String(length=60), nullable=True),
        sa.Column("new_status", sa.String(length=60), nullable=True),
        sa.Column("authorization_classification", sa.String(length=60), nullable=True),
        sa.Column("scope_summary", sa.Text(), nullable=True),
        sa.Column("policy_url", sa.String(length=500), nullable=True),
        sa.Column("policy_content_hash", sa.String(length=64), nullable=True),
        sa.Column("notes", sa.Text(), nullable=True),
        sa.Column("recorded_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )

    op.create_table(
        "evidence_recovery_logs",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("evidence_id", sa.String(length=36), sa.ForeignKey("finding_evidence.id", ondelete="SET NULL"), nullable=True),
        sa.Column("target_id", sa.String(length=36), sa.ForeignKey("targets.id", ondelete="SET NULL"), nullable=True),
        sa.Column("evidence_classification", sa.String(length=50), nullable=False),
        sa.Column("action", sa.String(length=80), nullable=False),
        sa.Column("source_path", sa.String(length=500), nullable=True),
        sa.Column("expected_sha256", sa.String(length=64), nullable=True),
        sa.Column("recovered_sha256", sa.String(length=64), nullable=True),
        sa.Column("recovered_bytes", sa.Integer(), nullable=True),
        sa.Column("success", sa.Boolean(), nullable=False, server_default=sa.text("0")),
        sa.Column("notes", sa.Text(), nullable=True),
        sa.Column("recorded_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )


def downgrade() -> None:
    op.drop_table("evidence_recovery_logs")
    op.drop_table("authorization_approval_logs")
    for tbl, cols in [
        ("rewards_recognition", ["public_credit_url", "transaction_reference", "payment_date", "published_reward_range", "reward_stage"]),
        ("submission_responses", ["follow_up_due_at", "attachment_path"]),
        ("submissions", ["portal_submission_notes", "retest_evidence_id", "remediation_deadline", "email_draft_path", "delivery_channel"]),
        ("opportunities", ["policy_verified_date", "program_eligibility_class", "reporting_instructions", "safe_harbor_summary", "excluded_vuln_categories", "permitted_vuln_categories"]),
        ("finding_evidence", ["redacted_before_export", "contains_sensitive_data", "recovery_status", "recovery_source_path", "evidence_classification"]),
        ("findings", ["evidence_completeness_score", "verification_stage"]),
        ("disclosure_policies", ["policy_change_detected", "expires_at", "policy_verified_at", "policy_content_hash", "prohibited_methods_json", "permitted_methods_json", "out_of_scope_assets_json", "in_scope_assets_json"]),
        ("targets", ["authorization_evidence_path", "safe_harbor_excerpt", "prohibited_testing_methods_json", "permitted_testing_methods_json", "policy_change_detected", "policy_content_hash", "policy_verified_at", "authorization_classification"]),
    ]:
        with op.batch_alter_table(tbl) as batch_op:
            for c in cols:
                batch_op.drop_column(c)

