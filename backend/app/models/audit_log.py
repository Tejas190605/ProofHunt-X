"""Activity History and Audit Trail Database Model."""
from datetime import datetime, timezone
from sqlalchemy import Column, String, Text, DateTime, ForeignKey, Index
from sqlalchemy.orm import relationship
from app.database import Base
from app.models.base import UUIDMixin
from app.models.enums import ActivityAction


class ActivityHistory(Base, UUIDMixin):
    """Immutable log of significant system events, audits, and user actions."""

    __tablename__ = "activity_history"

    target_id = Column(String(36), ForeignKey("targets.id", ondelete="CASCADE"), nullable=True, index=True)
    action = Column(String(50), default=ActivityAction.CREATE.value, nullable=False, index=True)
    entity_type = Column(String(50), nullable=False, index=True)  # Target, Finding, Report, etc.
    entity_id = Column(String(36), nullable=True, index=True)
    details = Column(Text, nullable=True)  # JSON-encoded description of mutation
    created_at = Column(
        DateTime,
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
        index=True,
    )

    target = relationship("Target", back_populates="activity_history")

    __table_args__ = (
        Index("idx_activity_entity", "entity_type", "entity_id"),
    )

