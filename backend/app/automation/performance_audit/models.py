"""Performance Audit Data Models and Configurations."""
from typing import Optional, List, Dict, Any
from pydantic import BaseModel, Field


class PerformanceAuditConfig(BaseModel):
    """Configuration options for a Performance Audit run."""
    target_url: str
    target_id: str
    investigation_id: Optional[str] = None
    audit_job_id: Optional[str] = None
    timeout_seconds: float = 20.0
    allow_private_ips: bool = False


class PerformanceFindingDraft(BaseModel):
    """Draft performance defect identified during analysis."""
    category: str
    title: str
    description: str
    severity: str = "MEDIUM"  # CRITICAL, HIGH, MEDIUM, LOW, INFO
    affected_url: str
    component_selector: Optional[str] = None
    reproduction_steps: List[str] = Field(default_factory=list)
    remediation_guidance: str
    impact_analysis: str
    raw_details: Dict[str, Any] = Field(default_factory=dict)

