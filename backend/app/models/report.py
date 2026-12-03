"""Report Generator Database Model."""
from sqlalchemy import Column, String, Text, Boolean, ForeignKey, Index
from sqlalchemy.orm import relationship
from app.database import Base
from app.models.base import UUIDMixin, TimestampMixin
from app.models.enums import ReportFormat, ReportStatus


class Report(Base, UUIDMixin, TimestampMixin):
    """Generated ethical vulnerability reports and audit dossiers."""

    __tablename__ = "reports"

    target_id = Column(String(36), ForeignKey("targets.id", ondelete="CASCADE"), nullable=False, index=True)
    project_id = Column(String(36), ForeignKey("research_projects.id", ondelete="SET NULL"), nullable=True, index=True)
    title = Column(String(255), nullable=False)
    template_type = Column(String(50), default="STANDARD_DISCLOSURE", nullable=False)
    format = Column(String(50), default=ReportFormat.MARKDOWN.value, nullable=False)
    status = Column(String(50), default=ReportStatus.DRAFT.value, nullable=False, index=True)
    executive_summary = Column(Text, nullable=True)
    content = Column(Text, nullable=True)  # Markdown / HTML / JSON output
    file_path = Column(String(500), nullable=True)
    included_finding_ids = Column(Text, nullable=True)  # JSON-encoded array of finding IDs
    metadata_json = Column(Text, nullable=True)

    # Phase X: Dual Template Category Separation & Commercial Guardrail
    report_category = Column(String(40), default="WEBSITE_QUALITY", nullable=False, index=True)
    includes_commercial_proposal = Column(Boolean, default=False, nullable=False)

    # Relationships
    target = relationship("Target", back_populates="reports")
    submissions = relationship(
        "Submission",
        back_populates="report",
        cascade="all, delete-orphan",
    )

    __table_args__ = (
        Index("idx_reports_target_status", "target_id", "status"),
    )

