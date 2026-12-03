"""Company Disclosure & Outreach Manager Schema Migration.

Revision ID: e4f5a6b7c8d9
Revises: d3e4f5a6b7c8
Create Date: 2026-11-16 11:30:00.000000
"""
from alembic import op
import sqlalchemy as sa


revision = "e4f5a6b7c8d9"
down_revision = "d3e4f5a6b7c8"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # 1. company_profiles
    op.create_table(
        "company_profiles",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("domain", sa.String(length=255), nullable=False, unique=True),
        sa.Column("website_url", sa.String(length=500), nullable=True),
        sa.Column("industry", sa.String(length=100), nullable=True),
        sa.Column("country", sa.String(length=100), nullable=True),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("classification", sa.String(length=50), nullable=False, server_default="GENERAL_BUSINESS"),
        sa.Column("official_contact_url", sa.String(length=500), nullable=True),
        sa.Column("security_policy_url", sa.String(length=500), nullable=True),
        sa.Column("security_txt_url", sa.String(length=500), nullable=True),
        sa.Column("bounty_platform_url", sa.String(length=500), nullable=True),
        sa.Column("privacy_policy_url", sa.String(length=500), nullable=True),
        sa.Column("accessibility_statement_url", sa.String(length=500), nullable=True),
        sa.Column("research_status", sa.String(length=50), nullable=False, server_default="DISCOVERED"),
        sa.Column("is_verified", sa.Boolean(), nullable=False, server_default=sa.text("0")),
        sa.Column("verification_source", sa.String(length=255), nullable=True),
        sa.Column("last_verified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("notes", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )
    op.create_index("ix_company_profiles_name", "company_profiles", ["name"])
    op.create_index("ix_company_profiles_domain", "company_profiles", ["domain"])
    op.create_index("ix_company_profiles_industry", "company_profiles", ["industry"])
    op.create_index("ix_company_profiles_classification", "company_profiles", ["classification"])
    op.create_index("ix_company_profiles_research_status", "company_profiles", ["research_status"])

    # 2. company_contacts
    op.create_table(
        "company_contacts",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("company_id", sa.String(length=36), sa.ForeignKey("company_profiles.id", ondelete="CASCADE"), nullable=False),
        sa.Column("name", sa.String(length=255), nullable=True),
        sa.Column("email_or_url", sa.String(length=255), nullable=False),
        sa.Column("department", sa.String(length=100), nullable=True),
        sa.Column("contact_type", sa.String(length=50), nullable=False, server_default="SECURITY_TEAM"),
        sa.Column("source_url", sa.String(length=500), nullable=True),
        sa.Column("discovery_date", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("last_verified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("verification_status", sa.String(length=50), nullable=False, server_default="UNVERIFIED"),
        sa.Column("confidence_level", sa.String(length=20), nullable=False, server_default="MEDIUM"),
        sa.Column("disclosure_restrictions", sa.Text(), nullable=True),
        sa.Column("is_primary", sa.Boolean(), nullable=False, server_default=sa.text("0")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )
    op.create_index("ix_company_contacts_company_id", "company_contacts", ["company_id"])
    op.create_index("ix_company_contacts_contact_type", "company_contacts", ["contact_type"])
    op.create_index("ix_company_contacts_verification_status", "company_contacts", ["verification_status"])

    # 3. outreach_campaigns
    op.create_table(
        "outreach_campaigns",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("company_id", sa.String(length=36), sa.ForeignKey("company_profiles.id", ondelete="SET NULL"), nullable=True),
        sa.Column("target_id", sa.String(length=36), sa.ForeignKey("targets.id", ondelete="CASCADE"), nullable=False),
        sa.Column("campaign_type", sa.String(length=50), nullable=False, server_default="COMBINED"),
        sa.Column("status", sa.String(length=50), nullable=False, server_default="DRAFT"),
        sa.Column("current_step", sa.Integer(), nullable=False, server_default=sa.text("1")),
        sa.Column("notes", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )
    op.create_index("ix_outreach_campaigns_company_id", "outreach_campaigns", ["company_id"])
    op.create_index("ix_outreach_campaigns_target_id", "outreach_campaigns", ["target_id"])
    op.create_index("ix_outreach_campaigns_status", "outreach_campaigns", ["status"])

    # 4. company_finding_groups
    op.create_table(
        "company_finding_groups",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("campaign_id", sa.String(length=36), sa.ForeignKey("outreach_campaigns.id", ondelete="CASCADE"), nullable=False),
        sa.Column("finding_id", sa.String(length=36), sa.ForeignKey("findings.id", ondelete="CASCADE"), nullable=False),
        sa.Column("canonical_defect_id", sa.String(length=36), sa.ForeignKey("canonical_defects.id", ondelete="SET NULL"), nullable=True),
        sa.Column("group_label", sa.String(length=255), nullable=True),
        sa.Column("is_shared_template", sa.Boolean(), nullable=False, server_default=sa.text("0")),
        sa.Column("affected_instances_count", sa.Integer(), nullable=False, server_default=sa.text("1")),
        sa.Column("verification_status", sa.String(length=50), nullable=False, server_default="AWAITING_REVIEW"),
        sa.Column("included_in_report", sa.Boolean(), nullable=False, server_default=sa.text("1")),
        sa.Column("exclusion_reason", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )
    op.create_index("ix_company_finding_groups_campaign_id", "company_finding_groups", ["campaign_id"])
    op.create_index("ix_company_finding_groups_finding_id", "company_finding_groups", ["finding_id"])

    # 5. evidence_packages
    op.create_table(
        "evidence_packages",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("campaign_id", sa.String(length=36), sa.ForeignKey("outreach_campaigns.id", ondelete="CASCADE"), nullable=False),
        sa.Column("title", sa.String(length=255), nullable=False),
        sa.Column("package_dir", sa.String(length=500), nullable=True),
        sa.Column("zip_path", sa.String(length=500), nullable=True),
        sa.Column("manifest_sha256", sa.String(length=64), nullable=True),
        sa.Column("total_items", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("total_bytes", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("is_sanitized", sa.Boolean(), nullable=False, server_default=sa.text("1")),
        sa.Column("redaction_summary", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )
    op.create_index("ix_evidence_packages_campaign_id", "evidence_packages", ["campaign_id"])

    # 6. evidence_package_items
    op.create_table(
        "evidence_package_items",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("package_id", sa.String(length=36), sa.ForeignKey("evidence_packages.id", ondelete="CASCADE"), nullable=False),
        sa.Column("original_evidence_id", sa.String(length=36), sa.ForeignKey("finding_evidence.id", ondelete="CASCADE"), nullable=False),
        sa.Column("finding_id", sa.String(length=36), sa.ForeignKey("findings.id", ondelete="CASCADE"), nullable=False),
        sa.Column("item_type", sa.String(length=50), nullable=False),
        sa.Column("original_sha256", sa.String(length=64), nullable=False),
        sa.Column("sanitized_sha256", sa.String(length=64), nullable=False),
        sa.Column("sanitized_path", sa.String(length=500), nullable=True),
        sa.Column("is_redacted", sa.Boolean(), nullable=False, server_default=sa.text("0")),
        sa.Column("redaction_notes", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )
    op.create_index("ix_evidence_package_items_package_id", "evidence_package_items", ["package_id"])

    # 7. outreach_reports
    op.create_table(
        "outreach_reports",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("campaign_id", sa.String(length=36), sa.ForeignKey("outreach_campaigns.id", ondelete="CASCADE"), nullable=False),
        sa.Column("company_id", sa.String(length=36), sa.ForeignKey("company_profiles.id", ondelete="SET NULL"), nullable=True),
        sa.Column("report_id", sa.String(length=36), sa.ForeignKey("reports.id", ondelete="SET NULL"), nullable=True),
        sa.Column("report_type", sa.String(length=50), nullable=False, server_default="COMBINED"),
        sa.Column("title", sa.String(length=255), nullable=False),
        sa.Column("pdf_path", sa.String(length=500), nullable=True),
        sa.Column("html_path", sa.String(length=500), nullable=True),
        sa.Column("markdown_path", sa.String(length=500), nullable=True),
        sa.Column("total_findings", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("report_completeness_score", sa.Float(), nullable=False, server_default=sa.text("100.0")),
        sa.Column("generated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )
    op.create_index("ix_outreach_reports_campaign_id", "outreach_reports", ["campaign_id"])

    # 8. outreach_drafts
    op.create_table(
        "outreach_drafts",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("campaign_id", sa.String(length=36), sa.ForeignKey("outreach_campaigns.id", ondelete="CASCADE"), nullable=False),
        sa.Column("recipient_contact_id", sa.String(length=36), sa.ForeignKey("company_contacts.id", ondelete="SET NULL"), nullable=True),
        sa.Column("recipient_email", sa.String(length=255), nullable=False),
        sa.Column("subject", sa.String(length=500), nullable=False),
        sa.Column("body_text", sa.Text(), nullable=False),
        sa.Column("body_html", sa.Text(), nullable=True),
        sa.Column("template_name", sa.String(length=100), nullable=False, server_default="INITIAL_OUTREACH"),
        sa.Column("attachments_json", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )
    op.create_index("ix_outreach_drafts_campaign_id", "outreach_drafts", ["campaign_id"])

    # 9. outreach_approvals
    op.create_table(
        "outreach_approvals",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("campaign_id", sa.String(length=36), sa.ForeignKey("outreach_campaigns.id", ondelete="CASCADE"), nullable=False, unique=True),
        sa.Column("approved_by", sa.String(length=120), nullable=False),
        sa.Column("approved_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("target_authorization_verified", sa.Boolean(), nullable=False, server_default=sa.text("1")),
        sa.Column("scope_bounds_verified", sa.Boolean(), nullable=False, server_default=sa.text("1")),
        sa.Column("evidence_sanitization_verified", sa.Boolean(), nullable=False, server_default=sa.text("1")),
        sa.Column("approval_notes", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )
    op.create_index("ix_outreach_approvals_campaign_id", "outreach_approvals", ["campaign_id"])

    # 10. communication_events
    op.create_table(
        "communication_events",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("campaign_id", sa.String(length=36), sa.ForeignKey("outreach_campaigns.id", ondelete="CASCADE"), nullable=False),
        sa.Column("submission_id", sa.String(length=36), sa.ForeignKey("submissions.id", ondelete="SET NULL"), nullable=True),
        sa.Column("event_type", sa.String(length=50), nullable=False),
        sa.Column("channel", sa.String(length=50), nullable=False, server_default="EMAIL"),
        sa.Column("summary", sa.Text(), nullable=False),
        sa.Column("event_date", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("reference_code", sa.String(length=100), nullable=True),
        sa.Column("details_json", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )
    op.create_index("ix_communication_events_campaign_id", "communication_events", ["campaign_id"])

    # 11. follow_up_reminders
    op.create_table(
        "follow_up_reminders",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("campaign_id", sa.String(length=36), sa.ForeignKey("outreach_campaigns.id", ondelete="CASCADE"), nullable=False),
        sa.Column("reminder_tier", sa.String(length=20), nullable=False, server_default="7D"),
        sa.Column("due_date", sa.DateTime(timezone=True), nullable=False),
        sa.Column("is_dismissed", sa.Boolean(), nullable=False, server_default=sa.text("0")),
        sa.Column("dismissed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("notes", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )
    op.create_index("ix_follow_up_reminders_campaign_id", "follow_up_reminders", ["campaign_id"])
    op.create_index("ix_follow_up_reminders_due_date", "follow_up_reminders", ["due_date"])

    # 12. outreach_recognition_records
    op.create_table(
        "outreach_recognition_records",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("company_id", sa.String(length=36), sa.ForeignKey("company_profiles.id", ondelete="CASCADE"), nullable=False),
        sa.Column("campaign_id", sa.String(length=36), sa.ForeignKey("outreach_campaigns.id", ondelete="SET NULL"), nullable=True),
        sa.Column("recognition_type", sa.String(length=50), nullable=False, server_default="HALL_OF_FAME"),
        sa.Column("title", sa.String(length=255), nullable=False),
        sa.Column("public_url", sa.String(length=500), nullable=True),
        sa.Column("awarded_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("notes", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )
    op.create_index("ix_outreach_recognition_company_id", "outreach_recognition_records", ["company_id"])

    # 13. outreach_reward_records
    op.create_table(
        "outreach_reward_records",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("company_id", sa.String(length=36), sa.ForeignKey("company_profiles.id", ondelete="CASCADE"), nullable=False),
        sa.Column("campaign_id", sa.String(length=36), sa.ForeignKey("outreach_campaigns.id", ondelete="SET NULL"), nullable=True),
        sa.Column("program_name", sa.String(length=255), nullable=False),
        sa.Column("reward_status", sa.String(length=50), nullable=False, server_default="NOT_REQUESTED"),
        sa.Column("offered_amount", sa.Float(), nullable=False, server_default=sa.text("0.0")),
        sa.Column("confirmed_amount_paid", sa.Float(), nullable=False, server_default=sa.text("0.0")),
        sa.Column("currency", sa.String(length=10), nullable=False, server_default="INR"),
        sa.Column("payment_date", sa.DateTime(timezone=True), nullable=True),
        sa.Column("documentary_proof_reference", sa.String(length=255), nullable=True),
        sa.Column("is_confirmed", sa.Boolean(), nullable=False, server_default=sa.text("0")),
        sa.Column("notes", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )
    op.create_index("ix_outreach_reward_company_id", "outreach_reward_records", ["company_id"])

    # 14. Add company_id to targets
    with op.batch_alter_table("targets") as batch_op:
        batch_op.add_column(sa.Column("company_id", sa.String(length=36), nullable=True))
        batch_op.create_index("ix_targets_company_id", ["company_id"])


def downgrade() -> None:
    with op.batch_alter_table("targets") as batch_op:
        batch_op.drop_index("ix_targets_company_id")
        batch_op.drop_column("company_id")

    op.drop_table("outreach_reward_records")
    op.drop_table("outreach_recognition_records")
    op.drop_table("follow_up_reminders")
    op.drop_table("communication_events")
    op.drop_table("outreach_approvals")
    op.drop_table("outreach_drafts")
    op.drop_table("outreach_reports")
    op.drop_table("evidence_package_items")
    op.drop_table("evidence_packages")
    op.drop_table("company_finding_groups")
    op.drop_table("outreach_campaigns")
    op.drop_table("company_contacts")
    op.drop_table("company_profiles")

