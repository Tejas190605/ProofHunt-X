"""Application Configuration and Settings Schemas."""
from datetime import datetime
from typing import Optional
from pydantic import BaseModel, Field, ConfigDict, model_validator
from app.utils.sanitizer import mask_secret_value


class SettingBase(BaseModel):
    value: str = Field(..., description="JSON-serialized value or string")
    category: str = Field(default="general")
    description: Optional[str] = None
    is_secret: bool = False


class SettingCreate(SettingBase):
    key: str = Field(..., min_length=2, max_length=100)


class SettingUpdate(BaseModel):
    value: str
    description: Optional[str] = None


class SettingResponse(SettingBase):
    key: str
    created_at: datetime
    updated_at: datetime
    model_config = ConfigDict(from_attributes=True)

    @model_validator(mode="after")
    def mask_if_secret(self):
        if self.is_secret:
            self.value = mask_secret_value(self.value)
        return self

