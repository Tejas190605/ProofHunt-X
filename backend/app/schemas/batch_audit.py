"""Batch Auditing and Multi-Website Execution Schemas."""
from datetime import datetime
from typing import Optional, List, Dict, Any
from pydantic import BaseModel, Field, ConfigDict
from app.models.enums import AuditType, BatchJobStatus, BatchItemStatus


class BatchAuditCreate(BaseModel):
    name: Optional[str] = Field(None, description="Optional custom name for the batch audit run")
    target_ids: List[str] = Field(..., min_length=1, description="List of target IDs to audit")
    engine_types: List[AuditType] = Field(..., min_length=1, description="List of audit engines to run")
    concurrency: int = Field(default=3, ge=1, le=10, description="Worker concurrency (number of parallel targets)")
    rate_limit_delay_seconds: float = Field(default=1.0, ge=0.1, le=10.0, description="Polite delay between requests to the same domain")
    allow_private_ips: bool = Field(default=False, description="SSRF bypass strictly for local testing environments")


class BatchAuditItemResponse(BaseModel):
    id: str
    batch_job_id: str
    target_id: str
    status: BatchItemStatus
    current_engine: Optional[str] = None
    engines_completed: Optional[str] = None  # JSON array
    findings_count: int = 0
    execution_time_seconds: float = 0.0
    error_message: Optional[str] = None
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    created_at: datetime

    # Denormalized target fields for UI convenience
    target_name: Optional[str] = None
    target_domain: Optional[str] = None
    target_url: Optional[str] = None
    target_category: Optional[str] = None
    target_city: Optional[str] = None

    model_config = ConfigDict(from_attributes=True)


class BatchAuditJobResponse(BaseModel):
    id: str
    name: str
    status: BatchJobStatus
    total_targets: int
    completed_targets: int
    failed_targets: int
    total_findings: int
    engine_types: str  # JSON array
    configuration: Optional[str] = None  # JSON dict
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    error_message: Optional[str] = None
    created_at: datetime
    updated_at: datetime
    items: Optional[List[BatchAuditItemResponse]] = None

    model_config = ConfigDict(from_attributes=True)


class BatchAuditPreviewRequest(BaseModel):
    target_ids: List[str] = Field(..., min_length=1, description="Target IDs to preview for batch run")
    engine_types: List[AuditType] = Field(default_factory=list, description="Audits planned")


class BatchAuditPreviewItem(BaseModel):
    target_id: str
    name: str
    domain: str
    category: Optional[str] = None
    city: Optional[str] = None
    is_authorized: bool = False
    warning: Optional[str] = None


class BatchAuditPreviewResponse(BaseModel):
    total_selected: int
    eligible_count: int
    authorized_security_count: int
    unauthorized_security_count: int
    preview_items: List[BatchAuditPreviewItem]

