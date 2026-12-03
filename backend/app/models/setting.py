"""Application Configuration and Local Settings Database Model."""
from sqlalchemy import Column, String, Text, Boolean
from app.database import Base
from app.models.base import TimestampMixin


class ApplicationSetting(Base, TimestampMixin):
    """Dynamic key-value application setting."""

    __tablename__ = "application_settings"

    key = Column(String(100), primary_key=True, index=True)
    value = Column(Text, nullable=False)  # JSON-encoded value
    category = Column(String(50), default="general", nullable=False, index=True)
    description = Column(Text, nullable=True)
    is_secret = Column(Boolean, default=False, nullable=False)

