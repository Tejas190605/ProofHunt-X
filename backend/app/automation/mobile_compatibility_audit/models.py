"""Data models for Mobile Compatibility Audit."""
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional, Dict, Any, List


class MobileCompatibilityCategory(str, Enum):
    MISSING_VIEWPORT = "MOBILE_MISSING_VIEWPORT"
    ZOOM_RESTRICTION = "MOBILE_ZOOM_RESTRICTION"
    UNRESPONSIVE_MEDIA = "MOBILE_UNRESPONSIVE_MEDIA"
    NON_RESPONSIVE_TABLE = "MOBILE_NON_RESPONSIVE_TABLE"
    TIGHT_TOUCH_SPACING = "MOBILE_TIGHT_TOUCH_SPACING"


@dataclass
class MobileCompatibilityFindingDraft:
    category: MobileCompatibilityCategory
    title: str
    description: str
    severity: str  # HIGH, MEDIUM, LOW, INFO
    affected_url: str
    component_selector: Optional[str] = None
    remediation_guidance: Optional[str] = None
    impact_analysis: Optional[str] = None
    raw_details: Dict[str, Any] = field(default_factory=dict)


@dataclass
class MobileCompatibilityAuditConfig:
    target_url: str
    target_id: str
    investigation_id: Optional[str] = None
    audit_job_id: Optional[str] = None
    timeout_seconds: float = 20.0
    allow_private_ips: bool = False

