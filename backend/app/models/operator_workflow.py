"""Operator Investigation Workflow State Database Model (Workstream F)."""
from sqlalchemy import (
    Column,
    String,
    Text,
    Integer,
    Boolean,
    DateTime,
    ForeignKey,
)
from sqlalchemy.orm import relationship
from app.database import Base
from app.models.base import UUIDMixin, TimestampMixin


class OperatorWorkflowState(Base, UUIDMixin, TimestampMixin):
    """
    Persistent 10-step operator investigation workflow tracker per Target.
    Enforces step-by-step provenance tied to ActivityHistory audit logs.
    """

    __tablename__ = "operator_workflow_states"

    target_id = Column(
        String(36),
        ForeignKey("targets.id", ondelete="CASCADE"),
        nullable=False,
        unique=True,
        index=True,
    )
    current_step = Column(Integer, default=1, nullable=False)
    steps_json = Column(Text, nullable=False)  # JSON array of 10 structured step records
    is_completed = Column(Boolean, default=False, nullable=False, index=True)
    signed_off_by = Column(String(120), nullable=True)
    signed_off_at = Column(DateTime(timezone=True), nullable=True)

    target = relationship("Target", back_populates="operator_workflow_state")

