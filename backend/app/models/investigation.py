"""Investigation Engine and Audit Job Database Models."""
from sqlalchemy import Column, String, Text, Integer, DateTime, ForeignKey, Index
from sqlalchemy.orm import relationship
from app.database import Base
from app.models.base import UUIDMixin, TimestampMixin
from app.models.enums import InvestigationStatus, AuditType, AuditJobStatus


class Investigation(Base, UUIDMixin, TimestampMixin):
    """Investigation campaign covering one or more audit runs on a Target."""

    __tablename__ = "investigations"

    target_id = Column(String(36), ForeignKey("targets.id", ondelete="CASCADE"), nullable=False, index=True)
    name = Column(String(255), nullable=False)
    status = Column(String(50), default=InvestigationStatus.QUEUED.value, nullable=False, index=True)
    scope_urls = Column(Text, nullable=True)  # JSON-encoded array of URLs
    started_at = Column(DateTime, nullable=True)
    completed_at = Column(DateTime, nullable=True)
    error_message = Column(Text, nullable=True)
    summary = Column(Text, nullable=True)

    # Relationships
    target = relationship("Target", back_populates="investigations")
    audit_jobs = relationship(
        "AuditJob",
        back_populates="investigation",
        cascade="all, delete-orphan",
        lazy="selectin",
    )
    findings = relationship(
        "Finding",
        back_populates="investigation",
        cascade="all, delete-orphan",
    )

    __table_args__ = (
        Index("idx_investigation_target_status", "target_id", "status"),
    )


class AuditJob(Base, UUIDMixin, TimestampMixin):
    """Individual audit execution (Security, Accessibility, Functional, SEO, Performance)."""

    __tablename__ = "audit_jobs"

    investigation_id = Column(String(36), ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False, index=True)
    audit_type = Column(String(50), default=AuditType.SECURITY.value, nullable=False, index=True)
    status = Column(String(50), default=AuditJobStatus.PENDING.value, nullable=False, index=True)
    progress_percent = Column(Integer, default=0, nullable=False)
    configuration = Column(Text, nullable=True)    # JSON-encoded config parameters
    results_summary = Column(Text, nullable=True)  # JSON-encoded summary metrics
    started_at = Column(DateTime, nullable=True)
    completed_at = Column(DateTime, nullable=True)
    error_log = Column(Text, nullable=True)

    # Relationships
    investigation = relationship("Investigation", back_populates="audit_jobs")
    findings = relationship(
        "Finding",
        back_populates="audit_job",
        cascade="all, delete-orphan",
    )

    __table_args__ = (
        Index("idx_audit_job_type_status", "audit_type", "status"),
    )

