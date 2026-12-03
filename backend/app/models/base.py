"""Base model definitions and mixins."""
import uuid
from datetime import datetime, timezone
from sqlalchemy import Column, String, DateTime
from app.database import Base


def generate_uuid() -> str:
    """Generate a standard UUID4 hex string."""
    return str(uuid.uuid4())


class TimestampMixin:
    """Mixin that injects created_at and updated_at UTC timestamps."""

    created_at = Column(
        DateTime,
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    updated_at = Column(
        DateTime,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        nullable=False,
    )


class UUIDMixin:
    """Mixin that provides a UUID4 primary key string."""

    id = Column(
        String(36),
        primary_key=True,
        default=generate_uuid,
        index=True,
        nullable=False,
    )

