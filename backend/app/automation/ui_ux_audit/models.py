"""Data models for UI/UX Quality Audit."""
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional, Dict, Any, List


class UIUXCategory(str, Enum):
    LAYOUT_OVERFLOW = "UI_LAYOUT_OVERFLOW"
    TOUCH_TARGET_SIZE = "UI_TOUCH_TARGET_TOO_SMALL"
    VISUAL_HIERARCHY = "UI_POOR_VISUAL_HIERARCHY"
    TYPOGRAPHY_READABILITY = "UI_TYPOGRAPHY_READABILITY"
    OVERLAPPING_CONTENT = "UI_OVERLAPPING_CONTENT"
    UNSTYLED_ELEMENTS = "UI_UNSTYLED_ELEMENTS"


@dataclass
class UIUXFindingDraft:
    category: UIUXCategory
    title: str
    description: str
    severity: str  # HIGH, MEDIUM, LOW, INFO
    affected_url: str
    component_selector: Optional[str] = None
    remediation_guidance: Optional[str] = None
    impact_analysis: Optional[str] = None
    raw_details: Dict[str, Any] = field(default_factory=dict)


@dataclass
class UIUXAuditConfig:
    target_url: str
    target_id: str
    investigation_id: Optional[str] = None
    audit_job_id: Optional[str] = None
    timeout_seconds: float = 20.0
    allow_private_ips: bool = False
    check_playwright: bool = True

