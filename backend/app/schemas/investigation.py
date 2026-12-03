"""Investigation Engine and Audit Job Schemas."""
from datetime import datetime
from typing import Optional, List, Dict, Any, Union
from pydantic import BaseModel, Field, ConfigDict
from app.models.enums import InvestigationStatus, AuditType, AuditJobStatus


class AuditJobBase(BaseModel):
    audit_type: AuditType = AuditType.SECURITY
    configuration: Optional[Union[Dict[str, Any], str]] = None


class AuditJobCreate(AuditJobBase):
    investigation_id: str


class AuditJobResponse(AuditJobBase):
    id: str
    investigation_id: str
    status: AuditJobStatus
    progress_percent: int
    results_summary: Optional[str] = None
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    error_log: Optional[str] = None
    created_at: datetime
    updated_at: datetime
    model_config = ConfigDict(from_attributes=True)


class InvestigationBase(BaseModel):
    name: str = Field(..., min_length=2, max_length=255)
    scope_urls: Optional[Union[List[str], str]] = None
    summary: Optional[str] = None


class InvestigationCreate(InvestigationBase):
    target_id: str
    audit_types: Optional[List[AuditType]] = None


class InvestigationResponse(InvestigationBase):
    id: str
    target_id: str
    status: InvestigationStatus
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    error_message: Optional[str] = None
    created_at: datetime
    updated_at: datetime
    audit_jobs: List[AuditJobResponse] = []
    model_config = ConfigDict(from_attributes=True)


class FunctionalAuditRunRequest(BaseModel):
    max_depth: int = Field(default=2, ge=1, le=5, description="Maximum crawl recursion depth")
    max_pages: int = Field(default=20, ge=1, le=100, description="Maximum pages to crawl")
    check_playwright: bool = Field(default=True, description="Enable Playwright browser runtime inspections")
    check_responsive: bool = Field(default=True, description="Enable mobile viewport overflow analysis")
    rate_limit_delay: float = Field(default=0.2, ge=0.0, le=5.0, description="Polite delay between requests")
    allow_private_ips: bool = Field(default=False, description="Allow private IPs for local test harnesses")


class SecurityAuditRunRequest(BaseModel):
    is_authorized: bool = Field(default=False, description="Explicit target authorization confirmation")
    allow_active: bool = Field(default=False, description="Permit non-destructive active probes (requires is_authorized=True)")
    check_headers: bool = Field(default=True, description="Analyze security response headers")
    check_tls: bool = Field(default=True, description="Verify TLS protocol and certificate validity")
    check_cookies: bool = Field(default=True, description="Inspect cookie security flags")
    check_mixed_content: bool = Field(default=True, description="Identify unencrypted HTTP resources on HTTPS")
    check_outdated_components: bool = Field(default=True, description="Scan for vulnerable identifiable components")
    check_source_maps: bool = Field(default=True, description="Detect exposed JavaScript source maps")
    check_sensitive_files: bool = Field(default=True, description="Check for exposed sensitive files and configs")
    check_secrets: bool = Field(default=True, description="Scan for exposed credentials and API secrets")
    check_dependencies: bool = Field(default=True, description="Analyze project dependencies and manifests")
    check_insecure_config: bool = Field(default=True, description="Check for CORS reflection and debug exposures")
    use_playwright: bool = Field(default=True, description="Run headless browser inspection for dynamic assets")
    allow_private_ips: bool = Field(default=False, description="Permit private IP ranges (for local tests)")


