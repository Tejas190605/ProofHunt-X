"""Phase AD Researcher Workstation, CVSS 4.0, CWE, and Opportunity Intelligence.

Revision ID: b1c2d3e4f5a6
Revises: a0b1c2d3e4f5
Create Date: 2026-11-13 23:30:00.000000
"""
from alembic import op
import sqlalchemy as sa


revision = "b1c2d3e4f5a6"
down_revision = "a0b1c2d3e4f5"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # 1. Create research_projects table
    op.create_table(
        "research_projects",
        sa.Column("id", sa.String(length=36), primary_key=True, nullable=False),
        sa.Column("target_id", sa.String(length=36), sa.ForeignKey("targets.id", ondelete="CASCADE"), nullable=False),
        sa.Column("title", sa.String(length=255), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("status", sa.String(length=50), nullable=False, server_default="ACTIVE"),
        sa.Column("priority", sa.String(length=20), nullable=False, server_default="MEDIUM"),
        sa.Column("tags", sa.Text(), nullable=True),
        sa.Column("notes", sa.Text(), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("total_time_spent_minutes", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("objective", sa.Text(), nullable=True),
        sa.Column("next_actions", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
    )
    op.create_index("ix_research_projects_target_id", "research_projects", ["target_id"])
    op.create_index("ix_research_projects_status", "research_projects", ["status"])
    op.create_index("ix_research_projects_priority", "research_projects", ["priority"])

    # 2. Create finding_hypotheses table
    op.create_table(
        "finding_hypotheses",
        sa.Column("id", sa.String(length=36), primary_key=True, nullable=False),
        sa.Column("project_id", sa.String(length=36), sa.ForeignKey("research_projects.id", ondelete="CASCADE"), nullable=True),
        sa.Column("target_id", sa.String(length=36), sa.ForeignKey("targets.id", ondelete="CASCADE"), nullable=False),
        sa.Column("title", sa.String(length=255), nullable=False),
        sa.Column("category", sa.String(length=100), nullable=False),
        sa.Column("initial_observation", sa.Text(), nullable=False),
        sa.Column("test_steps", sa.Text(), nullable=True),
        sa.Column("verification_status", sa.String(length=50), nullable=False, server_default="UNTESTED"),
        sa.Column("confidence_score", sa.Float(), nullable=False, server_default="0.5"),
        sa.Column("associated_finding_id", sa.String(length=36), sa.ForeignKey("findings.id", ondelete="SET NULL"), nullable=True),
        sa.Column("notes", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
    )
    op.create_index("ix_finding_hypotheses_target_id", "finding_hypotheses", ["target_id"])
    op.create_index("ix_finding_hypotheses_project_id", "finding_hypotheses", ["project_id"])
    op.create_index("ix_finding_hypotheses_verification_status", "finding_hypotheses", ["verification_status"])

    # 3. Create research_checklist_items table
    op.create_table(
        "research_checklist_items",
        sa.Column("id", sa.String(length=36), primary_key=True, nullable=False),
        sa.Column("project_id", sa.String(length=36), sa.ForeignKey("research_projects.id", ondelete="CASCADE"), nullable=False),
        sa.Column("category", sa.String(length=100), nullable=False),
        sa.Column("item_text", sa.String(length=255), nullable=False),
        sa.Column("is_completed", sa.Boolean(), nullable=False, server_default=sa.text("0")),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("notes", sa.Text(), nullable=True),
        sa.Column("order_index", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
    )
    op.create_index("ix_research_checklist_project_id", "research_checklist_items", ["project_id"])

    # 4. Create research_time_logs table
    op.create_table(
        "research_time_logs",
        sa.Column("id", sa.String(length=36), primary_key=True, nullable=False),
        sa.Column("project_id", sa.String(length=36), sa.ForeignKey("research_projects.id", ondelete="CASCADE"), nullable=False),
        sa.Column("target_id", sa.String(length=36), sa.ForeignKey("targets.id", ondelete="CASCADE"), nullable=False),
        sa.Column("task_description", sa.String(length=255), nullable=False),
        sa.Column("duration_minutes", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("logged_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("operator_name", sa.String(length=120), nullable=False, server_default="Lead Researcher"),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
    )
    op.create_index("ix_research_time_logs_project_id", "research_time_logs", ["project_id"])

    # 5. Add CVSS 4.0 and CWE fields to findings
    with op.batch_alter_table("findings") as batch_op:
        batch_op.add_column(sa.Column("cvss4_score", sa.Float(), nullable=True))
        batch_op.add_column(sa.Column("cvss4_vector", sa.String(length=150), nullable=True))
        batch_op.add_column(sa.Column("cwe_id", sa.String(length=50), nullable=True))
        batch_op.add_column(sa.Column("cwe_name", sa.String(length=255), nullable=True))
        batch_op.create_index("ix_findings_cwe_id", ["cwe_id"])

    # 6. Add Opportunity Intelligence fields to opportunities
    with op.batch_alter_table("opportunities") as batch_op:
        batch_op.add_column(sa.Column("asset_types_json", sa.Text(), nullable=True))
        batch_op.add_column(sa.Column("published_min_bounty", sa.Float(), nullable=False, server_default="0.0"))
        batch_op.add_column(sa.Column("published_max_bounty", sa.Float(), nullable=False, server_default="0.0"))
        batch_op.add_column(sa.Column("bounty_currency", sa.String(length=10), nullable=False, server_default="USD"))
        batch_op.add_column(sa.Column("safe_harbor_type", sa.String(length=60), nullable=False, server_default="NONE"))
        batch_op.add_column(sa.Column("policy_hash", sa.String(length=64), nullable=True))
        batch_op.add_column(sa.Column("policy_last_checked", sa.DateTime(timezone=True), nullable=True))
        batch_op.add_column(sa.Column("policy_change_detected", sa.Boolean(), nullable=False, server_default=sa.text("0")))
        batch_op.add_column(sa.Column("accepting_reports", sa.Boolean(), nullable=False, server_default=sa.text("1")))
        batch_op.add_column(sa.Column("accepting_new_researchers", sa.Boolean(), nullable=False, server_default=sa.text("1")))
        batch_op.add_column(sa.Column("is_expired", sa.Boolean(), nullable=False, server_default=sa.text("0")))
        batch_op.add_column(sa.Column("source_type", sa.String(length=60), nullable=False, server_default="PUBLIC_DISCOVERY"))
        batch_op.add_column(sa.Column("source_url", sa.String(length=500), nullable=True))
        batch_op.add_column(sa.Column("retrieved_at", sa.DateTime(timezone=True), nullable=True))
        batch_op.add_column(sa.Column("score_breakdown_json", sa.Text(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("opportunities") as batch_op:
        batch_op.drop_column("score_breakdown_json")
        batch_op.drop_column("retrieved_at")
        batch_op.drop_column("source_url")
        batch_op.drop_column("source_type")
        batch_op.drop_column("is_expired")
        batch_op.drop_column("accepting_new_researchers")
        batch_op.drop_column("accepting_reports")
        batch_op.drop_column("policy_change_detected")
        batch_op.drop_column("policy_last_checked")
        batch_op.drop_column("policy_hash")
        batch_op.drop_column("safe_harbor_type")
        batch_op.drop_column("bounty_currency")
        batch_op.drop_column("published_max_bounty")
        batch_op.drop_column("published_min_bounty")
        batch_op.drop_column("asset_types_json")

    with op.batch_alter_table("findings") as batch_op:
        batch_op.drop_index("ix_findings_cwe_id")
        batch_op.drop_column("cwe_name")
        batch_op.drop_column("cwe_id")
        batch_op.drop_column("cvss4_vector")
        batch_op.drop_column("cvss4_score")

    op.drop_table("research_time_logs")
    op.drop_table("research_checklist_items")
    op.drop_table("finding_hypotheses")
    op.drop_table("research_projects")
