"""Phase AD Research Workspace, Hypotheses, Checklists, and Time Tracking Models."""
from sqlalchemy import Column, String, Text, Integer, Float, Boolean, DateTime, ForeignKey, Index
from sqlalchemy.orm import relationship
from app.database import Base
from app.models.base import UUIDMixin, TimestampMixin


class ResearchProject(Base, UUIDMixin, TimestampMixin):
    """
    Dedicated Research Project workspace representing an active security assessment
    or research campaign targeting a specific organization/domain.
    """

    __tablename__ = "research_projects"

    target_id = Column(String(36), ForeignKey("targets.id", ondelete="CASCADE"), nullable=False, index=True)
    dossier_id = Column(String(36), ForeignKey("program_authorization_dossiers.id", ondelete="SET NULL"), nullable=True, index=True)
    organization = Column(String(255), nullable=True)
    title = Column(String(255), nullable=False, index=True)
    description = Column(Text, nullable=True)
    status = Column(String(50), default="PLANNED", nullable=False, index=True)  # PLANNED, AUTHORIZATION_REVIEW, READY, ACTIVE, PAUSED, COMPLETED, ARCHIVED
    priority = Column(String(20), default="MEDIUM", nullable=False, index=True)  # HIGH, MEDIUM, LOW
    tags = Column(Text, nullable=True)  # JSON-encoded array of tags
    notes = Column(Text, nullable=True)
    started_at = Column(DateTime(timezone=True), nullable=True)
    completed_at = Column(DateTime(timezone=True), nullable=True)
    total_time_spent_minutes = Column(Integer, default=0, nullable=False)
    objective = Column(Text, nullable=True)
    next_actions = Column(Text, nullable=True)
    policy_url = Column(String(500), nullable=True)
    scope_summary = Column(Text, nullable=True)
    exclusions = Column(Text, nullable=True)
    authorization_status_snapshot = Column(String(80), nullable=True)
    safe_harbor_verified = Column(Boolean, default=False, nullable=True)
    active_testing_allowed = Column(Boolean, default=False, nullable=True)

    # Relationships
    target = relationship("Target", backref="research_projects")
    dossier = relationship("ProgramAuthorizationDossier", backref="campaign_projects", foreign_keys=[dossier_id])
    hypotheses = relationship(
        "FindingHypothesis",
        back_populates="project",
        cascade="all, delete-orphan",
        lazy="selectin",
    )
    checklist_items = relationship(
        "ResearchChecklistItem",
        back_populates="project",
        cascade="all, delete-orphan",
        lazy="selectin",
        order_by="ResearchChecklistItem.order_index",
    )
    time_logs = relationship(
        "ResearchTimeLog",
        back_populates="project",
        cascade="all, delete-orphan",
        lazy="selectin",
        order_by="ResearchTimeLog.logged_at.desc()",
    )


class FindingHypothesis(Base, UUIDMixin, TimestampMixin):
    """
    Preliminary security vulnerability hypothesis tracked prior to formal verification.
    Prevents unverified ideas from being mistakenly reported as confirmed findings.
    """

    __tablename__ = "finding_hypotheses"

    project_id = Column(String(36), ForeignKey("research_projects.id", ondelete="CASCADE"), nullable=True, index=True)
    target_id = Column(String(36), ForeignKey("targets.id", ondelete="CASCADE"), nullable=False, index=True)
    title = Column(String(255), nullable=False, index=True)
    category = Column(String(100), nullable=False, index=True)
    initial_observation = Column(Text, nullable=False)
    test_steps = Column(Text, nullable=True)
    verification_status = Column(String(50), default="UNTESTED", nullable=False, index=True)  # UNTESTED, TESTING, VALIDATED, REFUTED, DISCARDED
    confidence_score = Column(Float, default=0.5, nullable=False)
    associated_finding_id = Column(String(36), ForeignKey("findings.id", ondelete="SET NULL"), nullable=True, index=True)
    notes = Column(Text, nullable=True)

    project = relationship("ResearchProject", back_populates="hypotheses")
    target = relationship("Target", backref="finding_hypotheses")
    associated_finding = relationship("Finding", backref="hypothesis")


class ResearchChecklistItem(Base, UUIDMixin, TimestampMixin):
    """Actionable structured research methodology checklist items."""

    __tablename__ = "research_checklist_items"

    project_id = Column(String(36), ForeignKey("research_projects.id", ondelete="CASCADE"), nullable=False, index=True)
    category = Column(String(100), nullable=False, index=True)  # RECON, AUTH, INJECTION, BUSINESS_LOGIC, API, CONFIG
    item_text = Column(String(255), nullable=False)
    is_completed = Column(Boolean, default=False, nullable=False, index=True)
    completed_at = Column(DateTime(timezone=True), nullable=True)
    notes = Column(Text, nullable=True)
    order_index = Column(Integer, default=0, nullable=False)

    project = relationship("ResearchProject", back_populates="checklist_items")


class ResearchTimeLog(Base, UUIDMixin, TimestampMixin):
    """Researcher time and focus tracking ledger."""

    __tablename__ = "research_time_logs"

    project_id = Column(String(36), ForeignKey("research_projects.id", ondelete="CASCADE"), nullable=False, index=True)
    target_id = Column(String(36), ForeignKey("targets.id", ondelete="CASCADE"), nullable=False, index=True)
    task_description = Column(String(255), nullable=False)
    duration_minutes = Column(Integer, default=0, nullable=False)
    logged_at = Column(DateTime(timezone=True), nullable=False)
    operator_name = Column(String(120), default="Lead Researcher", nullable=False)

    project = relationship("ResearchProject", back_populates="time_logs")
    target = relationship("Target", backref="time_logs")
