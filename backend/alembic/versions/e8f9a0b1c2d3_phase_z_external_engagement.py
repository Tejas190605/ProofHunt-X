"""Add Phase Z external engagement, 10-point program authorization dossiers, and backup audit records.

Revision ID: e8f9a0b1c2d3
Revises: f7a8b9c0d1e2
Create Date: 2026-11-12 16:15:00.000000
"""
from alembic import op
import sqlalchemy as sa


revision = "e8f9a0b1c2d3"
down_revision = "f7a8b9c0d1e2"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "program_authorization_dossiers",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("target_id", sa.String(length=36), nullable=True),
        sa.Column("organization_name", sa.String(length=200), nullable=False),
        sa.Column("official_domain", sa.String(length=255), nullable=False),
        sa.Column("program_name", sa.String(length=255), nullable=False),
        sa.Column("platform", sa.String(length=80), nullable=False, server_default="Direct VDP"),
        sa.Column("program_type", sa.String(length=80), nullable=False, server_default="VDP"),
        sa.Column("program_url", sa.String(length=500), nullable=False),
        sa.Column("policy_url", sa.String(length=500), nullable=True),
        sa.Column("security_txt_url", sa.String(length=500), nullable=True),
        sa.Column("reporting_channel", sa.String(length=500), nullable=True),
        sa.Column("in_scope_assets", sa.Text(), nullable=True),
        sa.Column("out_of_scope_assets", sa.Text(), nullable=True),
        sa.Column("permitted_testing_methods", sa.Text(), nullable=True),
        sa.Column("prohibited_activities", sa.Text(), nullable=True),
        sa.Column("rate_limit_spec", sa.String(length=200), nullable=True),
        sa.Column("data_handling_restrictions", sa.Text(), nullable=True),
        sa.Column("safe_harbor_conditions", sa.Text(), nullable=True),
        sa.Column("safe_harbor_verified", sa.Boolean(), nullable=False, server_default=sa.text("0")),
        sa.Column("reward_eligibility", sa.String(length=200), nullable=True),
        sa.Column("reward_range_summary", sa.String(length=200), nullable=True),
        sa.Column("recognition_opportunities", sa.String(length=255), nullable=True),
        sa.Column("response_expectations", sa.String(length=255), nullable=True),
        sa.Column("policy_sha256", sa.String(length=64), nullable=True),
        sa.Column("security_txt_sha256", sa.String(length=64), nullable=True),
        sa.Column("ambiguous_policy_wording", sa.Boolean(), nullable=False, server_default=sa.text("0")),
        sa.Column("clarification_notes", sa.Text(), nullable=True),
        sa.Column(
            "authorization_status",
            sa.String(length=60),
            nullable=False,
            server_default="POLICY_UNVERIFIED",
        ),
        sa.Column("human_operator_approved", sa.Boolean(), nullable=False, server_default=sa.text("0")),
        sa.Column("human_approved_by", sa.String(length=120), nullable=True),
        sa.Column("human_approved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("is_controlled_lab", sa.Boolean(), nullable=False, server_default=sa.text("0")),
        sa.Column("last_verified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("notes", sa.Text(), nullable=True),
        sa.ForeignKeyConstraint(["target_id"], ["targets.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_program_authorization_dossiers_domain", "program_authorization_dossiers", ["official_domain"])
    op.create_index("ix_program_authorization_dossiers_status", "program_authorization_dossiers", ["authorization_status"])

    op.create_table(
        "external_engagements",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("dossier_id", sa.String(length=36), nullable=False),
        sa.Column("target_id", sa.String(length=36), nullable=True),
        sa.Column("engagement_code", sa.String(length=80), nullable=False),
        sa.Column("official_domain", sa.String(length=255), nullable=False),
        sa.Column("engagement_mode", sa.String(length=50), nullable=False, server_default="PASSIVE_ONLY"),
        sa.Column("authorization_status_at_start", sa.String(length=60), nullable=False),
        sa.Column("pilot_outcome", sa.String(length=80), nullable=False, server_default="IN_PROGRESS"),
        sa.Column("is_controlled_lab", sa.Boolean(), nullable=False, server_default=sa.text("0")),
        sa.Column("assets_inspected_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("raw_observations_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("verified_findings_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("reportable_vulnerabilities_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("evidence_artifact_path", sa.String(length=500), nullable=True),
        sa.Column("evidence_sha256", sa.String(length=64), nullable=True),
        sa.Column("report_path", sa.String(length=500), nullable=True),
        sa.Column("operator_actor", sa.String(length=120), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("summary", sa.Text(), nullable=True),
        sa.ForeignKeyConstraint(["dossier_id"], ["program_authorization_dossiers.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["target_id"], ["targets.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("engagement_code"),
    )
    op.create_index("ix_external_engagements_domain", "external_engagements", ["official_domain"])
    op.create_index("ix_external_engagements_outcome", "external_engagements", ["pilot_outcome"])

    op.create_table(
        "backup_audit_records",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("engagement_id", sa.String(length=36), nullable=True),
        sa.Column("backup_phase", sa.String(length=60), nullable=False),
        sa.Column("file_path", sa.String(length=500), nullable=False),
        sa.Column("file_sha256", sa.String(length=64), nullable=False),
        sa.Column("file_size_bytes", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("integrity_check_result", sa.String(length=80), nullable=False, server_default="ok"),
        sa.Column("restore_verified", sa.Boolean(), nullable=False, server_default=sa.text("0")),
        sa.Column("restore_verified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("row_counts_json", sa.Text(), nullable=True),
        sa.Column("export_authorized_by", sa.String(length=120), nullable=True),
        sa.Column("notes", sa.Text(), nullable=True),
        sa.Column("recorded_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_backup_audit_records_phase", "backup_audit_records", ["backup_phase"])


def downgrade() -> None:
    op.drop_table("backup_audit_records")
    op.drop_table("external_engagements")
    op.drop_table("program_authorization_dossiers")

