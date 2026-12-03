"""Report Generator Schemas."""
from datetime import datetime
from typing import Optional, List, Dict, Any, Union
from pydantic import BaseModel, Field, ConfigDict, field_validator
from app.models.enums import ReportFormat, ReportStatus, ReportTemplate
from app.utils.sanitizer import sanitize_file_path


class ReportBase(BaseModel):
    title: str = Field(..., min_length=3, max_length=255)
    template_type: ReportTemplate = ReportTemplate.STANDARD_DISCLOSURE
    format: ReportFormat = ReportFormat.MARKDOWN
    executive_summary: Optional[str] = None
    content: Optional[str] = None
    included_finding_ids: Optional[Union[List[str], str]] = None
    metadata_json: Optional[str] = None
    report_category: Optional[str] = "WEBSITE_QUALITY"
    includes_commercial_proposal: bool = False


class ReportCreate(ReportBase):
    target_id: str


class ReportGenerateRequest(BaseModel):
    """Payload to trigger professional report generation."""
    target_id: str = Field(..., description="Target UUID")
    finding_ids: Optional[List[str]] = Field(None, description="List of finding UUIDs to include (or empty for all validated findings)")
    template_type: ReportTemplate = Field(default=ReportTemplate.STANDARD_DISCLOSURE, description="Template layout style")
    format: ReportFormat = Field(default=ReportFormat.PDF, description="Output format (PDF, HTML, MARKDOWN)")
    title: Optional[str] = Field(None, description="Custom report title (auto-generated if omitted)")
    executive_summary: Optional[str] = Field(None, description="Custom executive summary narrative")
    disclosure_notes: Optional[str] = Field(None, description="Responsible disclosure policy and coordination timeline notes")
    embed_screenshots: bool = Field(default=True, description="Embed screenshots directly as base64/inline images")
    researcher_name: Optional[str] = Field(default="ProofHunt X Security Research", description="Lead researcher or entity identifier")
    includes_commercial_proposal: bool = Field(default=False, description="Optional non-security fixed-scope proposal addendum (strictly banned on Category A security reports)")
    report_category: Optional[str] = Field(None, description="SECURITY_DISCLOSURE or WEBSITE_QUALITY")


class ReportTemplateInfo(BaseModel):
    """Template metadata describing supported layouts."""
    id: str
    name: str
    description: str
    suitable_for: str
    included_sections: List[str]


class ReportResponse(ReportBase):
    id: str
    target_id: str
    status: ReportStatus
    file_path: Optional[str] = None
    created_at: datetime
    updated_at: datetime
    model_config = ConfigDict(from_attributes=True)

    @field_validator("file_path", mode="after")
    @classmethod
    def sanitize_path(cls, v: Optional[str]) -> Optional[str]:
        return sanitize_file_path(v)
