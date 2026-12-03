"""
Security Audit Engine Models & Enums.
Defines 12 Security Audit categories, configuration options, and finding draft structures.
"""
from enum import Enum
from typing import Optional, List, Dict, Any
from pydantic import BaseModel, Field


class SecurityCategory(str, Enum):
    """The 12 Core Security Audit Modules."""
    SECURITY_HEADERS = "SECURITY_HEADERS"
    TLS_CONFIGURATION = "TLS_CONFIGURATION"
    COOKIE_SECURITY = "COOKIE_SECURITY"
    DIRECTORY_EXPOSURE = "DIRECTORY_EXPOSURE"
    MIXED_CONTENT = "MIXED_CONTENT"
    OUTDATED_COMPONENTS = "OUTDATED_COMPONENTS"
    SOURCE_MAP_EXPOSURE = "SOURCE_MAP_EXPOSURE"
    SENSITIVE_FILES = "SENSITIVE_FILES"
    SECRET_LEAKS = "SECRET_LEAKS"
    DEPENDENCY_VULNERABILITIES = "DEPENDENCY_VULNERABILITIES"
    INSECURE_CONFIGURATION = "INSECURE_CONFIGURATION"
    WEB_MISCONFIGURATION = "WEB_MISCONFIGURATION"


class AuthorizationLevel(str, Enum):
    """Target Authorization Levels."""
    UNVERIFIED = "UNVERIFIED"
    PASSIVE_ONLY = "PASSIVE_ONLY"
    AUTHORIZED_ACTIVE = "AUTHORIZED_ACTIVE"


class SecurityAuditConfig(BaseModel):
    """Configuration options for Security Audit execution."""
    target_url: str
    target_id: str
    investigation_id: Optional[str] = None
    audit_job_id: Optional[str] = None

    # Safety & Authorization controls
    is_authorized: bool = Field(
        default=False,
        description="Explicit user confirmation that the target owner authorized active security checks.",
    )
    allow_active_scanning: bool = Field(
        default=False,
        description="Allow non-destructive active probes. Strictly requires is_authorized=True.",
    )
    allow_private_ips: bool = Field(
        default=False,
        description="Allow private IP ranges (strictly for isolated local testing).",
    )

    # Crawl bounds
    max_depth: int = Field(default=2, ge=1, le=5)
    max_pages: int = Field(default=15, ge=1, le=50)
    rate_limit_delay: float = Field(default=0.3, ge=0.0, le=5.0)

    # Modular feature toggles
    check_headers: bool = True
    check_tls: bool = True
    check_cookies: bool = True
    check_mixed_content: bool = True
    check_outdated_components: bool = True
    check_source_maps: bool = True
    check_sensitive_files: bool = True
    check_secrets: bool = True
    check_dependencies: bool = True
    check_insecure_config: bool = True
    check_misconfigurations: bool = True
    use_playwright: bool = True
    manifest_paths: Optional[List[str]] = None


class SecurityFindingDraft(BaseModel):
    """Standardized finding draft produced by Security Audit detectors."""
    category: SecurityCategory
    title: str
    description: str
    severity: str  # INFO, LOW, MEDIUM, HIGH, CRITICAL
    confidence_score: float = Field(ge=0.0, le=1.0)
    affected_url: str
    component_selector: Optional[str] = None
    detection_method: str  # PASSIVE_HEADER, TLS_PROBE, PLAYWRIGHT_RUNTIME, GITLEAKS_REGEX, etc.
    safe_reproduction: str
    remediation: str
    technical_evidence: Dict[str, Any] = Field(default_factory=dict)
    cve_id: Optional[str] = None
    cvss_score: Optional[float] = None
    cvss_vector: Optional[str] = None
    is_passive: bool = True

