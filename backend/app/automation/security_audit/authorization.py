"""
Target Authorization & Scope Verification Mechanism.

Enforces strict boundaries before executing security checks:
- Verifies domain scope (IN_SCOPE vs OUT_OF_SCOPE).
- Determines authorization level (UNVERIFIED, PASSIVE_ONLY, AUTHORIZED_ACTIVE).
- If authorization cannot be established, strictly forces PASSIVE publicly observable checks only.
- Prohibits destructive testing, brute force, exploit attempts, and private data access.
"""
import re
from urllib.parse import urlparse
from typing import Tuple, Optional
from app.models.enums import ScopeType
from app.automation.security_audit.models import AuthorizationLevel, SecurityAuditConfig


class AuthorizationViolationError(PermissionError):
    """Raised when an operation exceeds granted target authorization."""
    pass


class TargetAuthorizationManager:
    """Manages scope validation and authorization gates for security scanning."""

    def __init__(self, target_domain: str, scope_type: str = ScopeType.IN_SCOPE.value, scope_rules: Optional[str] = None):
        raw_dom = target_domain.lower().strip()
        if "://" in raw_dom:
            raw_dom = (urlparse(raw_dom).hostname or raw_dom).lower().strip()
        elif raw_dom.startswith("[") and "]" in raw_dom:
            raw_dom = raw_dom[1:raw_dom.index("]")].strip()
        elif ":" in raw_dom:
            raw_dom = raw_dom.split(":", 1)[0].strip()
        self.target_domain = raw_dom
        self.scope_type = scope_type
        self.scope_rules = scope_rules or ""

    def is_url_in_scope(self, url: str) -> bool:
        """
        Validates if a given URL is strictly within the target's authorized scope.
        Blocks out-of-scope third party links and explicitly excluded subpaths.
        """
        try:
            parsed = urlparse(url)
            host = (parsed.hostname or "").lower().strip()
            if not host:
                return False

            # Exact match or subdomain of target domain
            if host != self.target_domain and not host.endswith(f".{self.target_domain}"):
                return False

            # Check exclusion rules if specified
            if self.scope_rules:
                for line in self.scope_rules.splitlines():
                    rule = line.strip()
                    if rule.startswith("!") or rule.startswith("exclude:"):
                        pattern = rule.lstrip("!").replace("exclude:", "").strip()
                        if pattern and pattern in url:
                            return False

            return True
        except Exception:
            return False

    def evaluate_authorization(self, config: SecurityAuditConfig) -> Tuple[AuthorizationLevel, str]:
        """
        Determines the effective authorization level based on target status and config:
        1. If target scope is OUT_OF_SCOPE: NO checks permitted.
        2. If is_authorized is False or allow_active_scanning is False: PASSIVE_ONLY.
        3. If is_authorized is True AND allow_active_scanning is True: AUTHORIZED_ACTIVE.
        """
        if self.scope_type != ScopeType.IN_SCOPE.value:
            return AuthorizationLevel.UNVERIFIED, "Target is marked OUT_OF_SCOPE; all security checks disallowed."

        if not self.is_url_in_scope(config.target_url):
            return AuthorizationLevel.UNVERIFIED, f"Target URL '{config.target_url}' does not match authorized domain scope."

        if not config.is_authorized:
            return (
                AuthorizationLevel.PASSIVE_ONLY,
                "Target authorization not established. Defaulting strictly to PASSIVE publicly observable checks.",
            )

        if not config.allow_active_scanning:
            return (
                AuthorizationLevel.PASSIVE_ONLY,
                "Active scanning not enabled. Enforcing PASSIVE publicly observable checks.",
            )

        return (
            AuthorizationLevel.AUTHORIZED_ACTIVE,
            "Target explicitly authorized by user. Permitted non-destructive active checks enabled.",
        )

    def assert_active_check_permitted(self, auth_level: AuthorizationLevel, check_name: str) -> None:
        """Guards any active probe. Raises AuthorizationViolationError if authorization is missing."""
        if auth_level != AuthorizationLevel.AUTHORIZED_ACTIVE:
            raise AuthorizationViolationError(
                f"Active security check '{check_name}' blocked. Requires explicit target authorization (current level: {auth_level.value})."
            )

