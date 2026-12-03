"""Accessibility Audit Data Models and Configurations."""
from typing import Optional, List, Dict, Any
from pydantic import BaseModel, Field


class AccessibilityAuditConfig(BaseModel):
    """Configuration options for an Accessibility Audit run."""
    target_url: str
    target_id: str
    investigation_id: Optional[str] = None
    audit_job_id: Optional[str] = None
    max_depth: int = 1
    max_pages: int = 10
    timeout_seconds: float = 15.0
    allow_private_ips: bool = False


class AccessibilityFindingDraft(BaseModel):
    """Draft accessibility finding identified during automated evaluation."""
    category: str
    title: str
    description: str
    severity: str = "MEDIUM"  # CRITICAL, HIGH, MEDIUM, LOW, INFO
    affected_url: str
    component_selector: Optional[str] = None
    wcag_criterion: Optional[str] = None
    reproduction_steps: List[str] = Field(default_factory=list)
    remediation_guidance: str
    impact_analysis: str
    raw_details: Dict[str, Any] = Field(default_factory=dict)

