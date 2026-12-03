"""
ProofHunt X — Phase T: Website Change & Snapshot Intelligence Models.
Tracks historical website snapshots and detected state changes over time.
"""
from datetime import datetime, timezone
from sqlalchemy import (
    Column,
    String,
    Integer,
    Boolean,
    Text,
    DateTime,
    ForeignKey,
    Index,
)
from sqlalchemy.orm import relationship

from app.models.base import Base, UUIDMixin, TimestampMixin


class WebsiteSnapshot(Base, UUIDMixin, TimestampMixin):
    """Historical technical snapshot of a target website."""

    __tablename__ = "website_snapshots"

    target_id = Column(String(36), ForeignKey("targets.id", ondelete="CASCADE"), nullable=False, index=True)
    snapshot_timestamp = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False, index=True)
    http_status = Column(Integer, nullable=True)
    final_url = Column(String(1000), nullable=True)
    page_title = Column(String(500), nullable=True)
    security_headers_json = Column(Text, nullable=True)
    security_headers_hash = Column(String(64), nullable=True, index=True)
    robots_txt_content = Column(Text, nullable=True)
    robots_txt_hash = Column(String(64), nullable=True)
    security_txt_content = Column(Text, nullable=True)
    security_txt_hash = Column(String(64), nullable=True)
    sitemap_url = Column(String(1000), nullable=True)
    content_hash = Column(String(64), nullable=True, index=True)
    technologies_json = Column(Text, nullable=True)
    findings_count = Column(Integer, default=0, nullable=False)
    raw_headers_json = Column(Text, nullable=True)
    notes = Column(Text, nullable=True)

    target = relationship("Target", backref="snapshots")
    change_events = relationship("WebsiteChangeEvent", back_populates="snapshot", cascade="all, delete-orphan")

    __table_args__ = (
        Index("idx_snapshot_target_time", "target_id", "snapshot_timestamp"),
    )


class WebsiteChangeEvent(Base, UUIDMixin, TimestampMixin):
    """Recorded delta between historical website observations."""

    __tablename__ = "website_change_events"

    target_id = Column(String(36), ForeignKey("targets.id", ondelete="CASCADE"), nullable=False, index=True)
    snapshot_id = Column(String(36), ForeignKey("website_snapshots.id", ondelete="CASCADE"), nullable=True, index=True)
    event_type = Column(String(50), nullable=False, index=True)  # STATUS_CHANGE, REDIRECT_CHANGE, TITLE_CHANGE, HEADER_CHANGE, SECURITY_TXT_CHANGE, ROBOTS_TXT_CHANGE, TECH_CHANGE, FINDING_RESOLVED, FINDING_NEW
    category = Column(String(50), default="SECURITY", nullable=False, index=True)  # SECURITY, INFRASTRUCTURE, SEO, COMPLIANCE
    severity = Column(String(50), default="INFO", nullable=False)
    previous_value = Column(Text, nullable=True)
    current_value = Column(Text, nullable=True)
    description = Column(Text, nullable=False)
    detected_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False, index=True)
    is_reviewed = Column(Boolean, default=False, nullable=False)
    reviewer_notes = Column(Text, nullable=True)

    target = relationship("Target", backref="change_events")
    snapshot = relationship("WebsiteSnapshot", back_populates="change_events")

    __table_args__ = (
        Index("idx_change_target_detected", "target_id", "detected_at"),
        Index("idx_change_type", "event_type"),
    )
