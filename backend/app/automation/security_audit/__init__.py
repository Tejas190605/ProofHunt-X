"""
Security Audit Module Exports.
"""
from app.automation.security_audit.models import (
    SecurityCategory,
    AuthorizationLevel,
    SecurityAuditConfig,
    SecurityFindingDraft,
)
from app.automation.security_audit.authorization import (
    TargetAuthorizationManager,
    AuthorizationViolationError,
)
from app.automation.security_audit.passive_detectors import PassiveSecurityAnalyzer
from app.automation.security_audit.active_detectors import ActiveSecurityAnalyzer
from app.automation.security_audit.secret_scanner import SecretScanner
from app.automation.security_audit.dependency_analyzer import DependencyAnalyzer
from app.automation.security_audit.playwright_inspector import PlaywrightSecurityInspector
from app.automation.security_audit.zap_adapter import ZapAdapter
from app.automation.security_audit.engine import SecurityAuditEngine

__all__ = [
    "SecurityCategory",
    "AuthorizationLevel",
    "SecurityAuditConfig",
    "SecurityFindingDraft",
    "TargetAuthorizationManager",
    "AuthorizationViolationError",
    "PassiveSecurityAnalyzer",
    "ActiveSecurityAnalyzer",
    "SecretScanner",
    "DependencyAnalyzer",
    "PlaywrightSecurityInspector",
    "ZapAdapter",
    "SecurityAuditEngine",
]

