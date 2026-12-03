"""SEO Audit Data Models and Configurations."""
from typing import Optional, List, Dict, Any
from pydantic import BaseModel, Field


class SEOAuditConfig(BaseModel):
    """Configuration options for an SEO Audit run."""
    target_url: str
    target_id: str
    investigation_id: Optional[str] = None
    audit_job_id: Optional[str] = None
    timeout_seconds: float = 15.0
    allow_private_ips: bool = False


class SEOFindingDraft(BaseModel):
    """Draft SEO defect identified during analysis."""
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

