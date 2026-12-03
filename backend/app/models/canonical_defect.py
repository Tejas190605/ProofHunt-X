"""Canonical Defect Grouping and Immutable Clustering Audit Trail Models (Workstream C)."""
from datetime import datetime, timezone
from sqlalchemy import (
    Column,
    String,
    Text,
    Integer,
    DateTime,
    ForeignKey,
    Index,
    UniqueConstraint,
)
from sqlalchemy.orm import relationship
from app.database import Base
from app.models.base import UUIDMixin, TimestampMixin


class CanonicalDefect(Base, UUIDMixin, TimestampMixin):
    """
    Represents a deduplicated root canonical defect grouping one or more raw
    Finding observations for a target without deleting any raw finding rows.

    Defect scopes:
    - SITE_WIDE_CONFIG: Global HTTP/TLS/cookie/CSP/privacy header/config issue across pages
    - TEMPLATE_SHARED: Defect recurring across multiple URLs via shared layout/nav/footer template
    - PAGE_SPECIFIC: Defect localized to a single URL or page element
    - MULTI_ENGINE_SYMPTOM: Same underlying defect observed by multiple distinct audit engines
    """

    __tablename__ = "canonical_defects"

    target_id = Column(String(36), ForeignKey("targets.id", ondelete="CASCADE"), nullable=False, index=True)
    canonical_key = Column(String(255), nullable=False, index=True)
    title = Column(String(255), nullable=False, index=True)
    audit_type = Column(String(50), nullable=False, index=True)
    category = Column(String(100), nullable=False, index=True)
    severity = Column(String(50), nullable=False, index=True)
    defect_scope = Column(String(50), default="PAGE_SPECIFIC", nullable=False, index=True)
    representative_finding_id = Column(String(36), nullable=True, index=True)
    raw_observation_count = Column(Integer, default=1, nullable=False)
    status = Column(String(50), default="ACTIVE", nullable=False, index=True)
    notes = Column(Text, nullable=True)

    target = relationship("Target", back_populates="canonical_defects")
    findings = relationship(
        "Finding",
        back_populates="canonical_defect",
        foreign_keys="Finding.canonical_defect_id",
        lazy="selectin",
    )
    audit_logs = relationship(
        "CanonicalDefectAuditLog",
        back_populates="canonical_defect",
        cascade="all, delete-orphan",
        order_by="CanonicalDefectAuditLog.created_at.desc()",
    )

    __table_args__ = (
        UniqueConstraint("target_id", "canonical_key", name="uq_canonical_target_key"),
        Index("idx_canonical_target_scope", "target_id", "defect_scope"),
    )


class CanonicalDefectAuditLog(Base, UUIDMixin):
    """Immutable audit log tracking automatic clustering and manual merge/split/reassign actions."""

    __tablename__ = "canonical_defect_audit_logs"

    canonical_defect_id = Column(
        String(36),
        ForeignKey("canonical_defects.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    action = Column(String(50), nullable=False, index=True)  # AUTO_CLUSTER, MERGE, SPLIT, REASSIGN
    affected_finding_ids = Column(Text, nullable=False)  # JSON list of finding UUIDs
    previous_defect_id = Column(String(36), nullable=True)
    new_defect_id = Column(String(36), nullable=True)
    reason = Column(Text, nullable=False)
    operator_name = Column(String(120), default="system", nullable=False)
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
        index=True,
    )

    canonical_defect = relationship("CanonicalDefect", back_populates="audit_logs")

