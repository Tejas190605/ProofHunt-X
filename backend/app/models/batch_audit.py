"""Batch Auditing and Multi-Website Job Execution Models."""
from sqlalchemy import (
    Column,
    String,
    Text,
    Integer,
    Float,
    DateTime,
    ForeignKey,
    Index,
)
from sqlalchemy.orm import relationship
from app.database import Base
from app.models.base import UUIDMixin, TimestampMixin
from app.models.enums import BatchJobStatus, BatchItemStatus


class BatchAuditJob(Base, UUIDMixin, TimestampMixin):
    """
    Persistent Batch Audit Job representing a multi-website orchestration run.
    Coordinates execution of multiple audit engines across a batch of targets.
    """

    __tablename__ = "batch_audit_jobs"

    name = Column(String(255), nullable=False, index=True)
    status = Column(String(50), default=BatchJobStatus.QUEUED.value, nullable=False, index=True)
    total_targets = Column(Integer, default=0, nullable=False)
    completed_targets = Column(Integer, default=0, nullable=False)
    failed_targets = Column(Integer, default=0, nullable=False)
    total_findings = Column(Integer, default=0, nullable=False)
    engine_types = Column(Text, nullable=False)  # JSON-encoded list of engine names
    configuration = Column(Text, nullable=True)  # JSON-encoded execution settings (concurrency, delays)
    started_at = Column(DateTime(timezone=True), nullable=True)
    completed_at = Column(DateTime(timezone=True), nullable=True)
    error_message = Column(Text, nullable=True)

    # Relationships
    items = relationship(
        "BatchAuditItem",
        back_populates="batch_job",
        cascade="all, delete-orphan",
        lazy="selectin",
        order_by="BatchAuditItem.created_at",
    )

    __table_args__ = (
        Index("idx_batch_jobs_status_created", "status", "created_at"),
    )


class BatchAuditItem(Base, UUIDMixin, TimestampMixin):
    """Individual target execution item within a Batch Audit Job."""

    __tablename__ = "batch_audit_items"

    batch_job_id = Column(String(36), ForeignKey("batch_audit_jobs.id", ondelete="CASCADE"), nullable=False, index=True)
    target_id = Column(String(36), ForeignKey("targets.id", ondelete="CASCADE"), nullable=False, index=True)
    status = Column(String(50), default=BatchItemStatus.QUEUED.value, nullable=False, index=True)
    current_engine = Column(String(50), nullable=True)
    engines_completed = Column(Text, nullable=True)  # JSON-encoded list of finished engine names
    findings_count = Column(Integer, default=0, nullable=False)
    execution_time_seconds = Column(Float, default=0.0, nullable=False)
    error_message = Column(Text, nullable=True)
    started_at = Column(DateTime(timezone=True), nullable=True)
    completed_at = Column(DateTime(timezone=True), nullable=True)

    # Relationships
    batch_job = relationship("BatchAuditJob", back_populates="items")
    target = relationship("Target", lazy="joined")

    __table_args__ = (
        Index("idx_batch_items_job_status", "batch_job_id", "status"),
        Index("idx_batch_items_target", "target_id"),
    )

