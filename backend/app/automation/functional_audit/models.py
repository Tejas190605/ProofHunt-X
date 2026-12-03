"""Data structures and configuration models for the Functional Audit Engine."""
from dataclasses import dataclass, field
from enum import Enum
from typing import List, Dict, Any, Optional, Set


class FunctionalCategory(str, Enum):
    BROKEN_LINK = "FUNCTIONAL_BROKEN_LINK"
    HTTP_ERROR = "FUNCTIONAL_HTTP_ERROR"
    BROKEN_IMAGE = "FUNCTIONAL_BROKEN_IMAGE"
    MISSING_RESOURCE = "FUNCTIONAL_MISSING_RESOURCE"
    BROKEN_NAVIGATION = "FUNCTIONAL_BROKEN_NAVIGATION"
    FORM_ERROR = "FUNCTIONAL_FORM_ERROR"
    INCORRECT_REDIRECT = "FUNCTIONAL_INCORRECT_REDIRECT"
    JAVASCRIPT_ERROR = "FUNCTIONAL_JAVASCRIPT_ERROR"
    MISSING_ELEMENT = "FUNCTIONAL_MISSING_ELEMENT"
    EMPTY_PAGE = "FUNCTIONAL_EMPTY_PAGE"
    INCORRECT_METADATA = "FUNCTIONAL_INCORRECT_METADATA"
    RESPONSIVE_OVERFLOW = "FUNCTIONAL_RESPONSIVE_OVERFLOW"
    INCONSISTENT_NAVIGATION = "FUNCTIONAL_INCONSISTENT_NAVIGATION"
    BROKEN_SEARCH = "FUNCTIONAL_BROKEN_SEARCH"
    BROKEN_BUTTON = "FUNCTIONAL_BROKEN_BUTTON"
    PAGE_LOAD_FAILURE = "FUNCTIONAL_PAGE_LOAD_FAILURE"


@dataclass
class FunctionalAuditConfig:
    """Runtime configuration for a website functional audit."""
    target_url: str
    target_id: str
    investigation_id: Optional[str] = None
    audit_job_id: Optional[str] = None
    max_depth: int = 2
    max_pages: int = 25
    rate_limit_delay: float = 0.2  # Seconds between requests
    timeout_seconds: float = 12.0
    respect_robots_txt: bool = True
    check_playwright: bool = True   # Enable headless Playwright interactive inspection
    check_responsive: bool = True   # Enable viewport overflow tests (mobile + desktop)
    allow_private_ips: bool = False # For local unit tests only
    user_agent: str = "ProofHuntX-FunctionalAudit/1.0 (+http://127.0.0.1; ethical verification)"


@dataclass
class CrawledPage:
    """Represents an HTTP-crawled page in scope."""
    url: str
    status_code: int
    headers: Dict[str, str] = field(default_factory=dict)
    content_type: str = "text/html"
    html: str = ""
    depth: int = 0
    redirect_chain: List[str] = field(default_factory=list)
    links: Set[str] = field(default_factory=set)
    page_load_time_ms: float = 0.0
    error: Optional[str] = None


@dataclass
class FunctionalFindingDraft:
    """Draft representation of a standardized functional finding."""
    title: str
    description: str
    category: FunctionalCategory
    affected_url: str
    detection_method: str
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW, INFO
    confidence_score: float  # 0.0 to 1.0
    reproduction_steps: str
    remediation_guidance: str
    component_selector: Optional[str] = None
    raw_details: Dict[str, Any] = field(default_factory=dict)
    evidence_type: Optional[str] = None  # SCREENSHOT, DOM, HTTP_LOG
    evidence_payload: Optional[str] = None  # Raw string or base64
    evidence_caption: Optional[str] = None

