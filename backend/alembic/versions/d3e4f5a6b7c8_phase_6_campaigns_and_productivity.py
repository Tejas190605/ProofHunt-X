"""Phase 6 Research Campaigns, Opportunity Intelligence & Productivity Tracking.

Revision ID: d3e4f5a6b7c8
Revises: c2d3e4f5a6b7
Create Date: 2026-11-15 23:05:00.000000
"""
from alembic import op
import sqlalchemy as sa


revision = "d3e4f5a6b7c8"
down_revision = "c2d3e4f5a6b7"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # 1. Add Campaign Governance fields to research_projects
    with op.batch_alter_table("research_projects") as batch_op:
        batch_op.add_column(sa.Column("organization", sa.String(length=255), nullable=True))
        batch_op.add_column(sa.Column("dossier_id", sa.String(length=36), nullable=True))
        batch_op.add_column(sa.Column("policy_url", sa.String(length=500), nullable=True))
        batch_op.add_column(sa.Column("scope_summary", sa.Text(), nullable=True))
        batch_op.add_column(sa.Column("exclusions", sa.Text(), nullable=True))
        batch_op.add_column(sa.Column("authorization_status_snapshot", sa.String(length=80), nullable=True))
        batch_op.add_column(sa.Column("safe_harbor_verified", sa.Boolean(), server_default=sa.text("0"), nullable=True))
        batch_op.add_column(sa.Column("active_testing_allowed", sa.Boolean(), server_default=sa.text("0"), nullable=True))
        batch_op.create_index("ix_research_projects_dossier_id", ["dossier_id"])

    # 2. Add project_id correlation to findings
    with op.batch_alter_table("findings") as batch_op:
        batch_op.add_column(sa.Column("project_id", sa.String(length=36), nullable=True))
        batch_op.create_index("ix_findings_project_id", ["project_id"])

    # 3. Add project_id correlation to reports
    with op.batch_alter_table("reports") as batch_op:
        batch_op.add_column(sa.Column("project_id", sa.String(length=36), nullable=True))
        batch_op.create_index("ix_reports_project_id", ["project_id"])


def downgrade() -> None:
    with op.batch_alter_table("reports") as batch_op:
        batch_op.drop_index("ix_reports_project_id")
        batch_op.drop_column("project_id")

    with op.batch_alter_table("findings") as batch_op:
        batch_op.drop_index("ix_findings_project_id")
        batch_op.drop_column("project_id")

    with op.batch_alter_table("research_projects") as batch_op:
        batch_op.drop_index("ix_research_projects_dossier_id")
        batch_op.drop_column("active_testing_allowed")
        batch_op.drop_column("safe_harbor_verified")
        batch_op.drop_column("authorization_status_snapshot")
        batch_op.drop_column("exclusions")
        batch_op.drop_column("scope_summary")
        batch_op.drop_column("policy_url")
        batch_op.drop_column("dossier_id")
        batch_op.drop_column("organization")
