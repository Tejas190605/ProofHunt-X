"""
ProofHunt X — Phase S: Authorization & Scope Governance Service.
Enforces strict boundaries between authorized security assessments and passive public inspection.
Manages ownership proof, testing authorizations, valid date windows, scope rules,
and automated lockout of expired or unauthorized targets.
"""
import json
import logging
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional
from sqlalchemy.orm import Session

from app.models import Target
from app.models.enums import AuthorizationStatus, OperatorApprovalStatus

logger = logging.getLogger("proofhuntx.authorization_governance")


class AuthorizationScopeViolation(Exception):
    """Raised when an audit action violates target authorization or scope constraints."""
    pass


class ScopeExpiredError(AuthorizationScopeViolation):
    """Raised when an action is attempted on a target whose authorization window has expired."""
    pass


class AuthorizationGovernanceService:
    """
    Central governance engine enforcing legal, ethical, and scope compliance
    across all 12 auditing engines and automated verification tasks.
    """

    # Prohibited actions that are universally banned under all circumstances
    UNIVERSAL_BANNED_ACTIONS = {
        "NO_DENIAL_OF_SERVICE",
        "NO_DATA_MUTATION",
        "NO_BRUTE_FORCE",
        "NO_AUTOMATED_EXPLOITATION",
        "NO_ACCOUNT_TAKEOVER",
        "NO_CREDENTIAL_STUFFING",
    }

    REQUIRED_APPROVAL_CHECKLIST_KEYS = (
        "scope_verified",
        "vdp_safe_harbor_checked",
        "rate_limit_confirmed",
        "excluded_paths_reviewed",
        "non_destructive_pledge",
        "reporting_channel_verified",
        "emergency_stop_defined",
    )

    @staticmethod
    def is_local_lab_domain(domain: Optional[str]) -> bool:
        d = (domain or "").strip().lower()
        return d.startswith("127.0.0.1") or d.startswith("localhost") or d == "::1"

    @classmethod
    def evaluate_human_approval_checklist(cls, target: Target) -> Dict[str, Any]:
        """Evaluates the 7-item Phase X human engagement approval checklist."""
        parsed: Dict[str, Any] = {}
        if getattr(target, "authorization_checklist_json", None):
            try:
                loaded = json.loads(target.authorization_checklist_json)
                if isinstance(loaded, dict):
                    parsed = loaded
            except Exception:
                parsed = {}

        missing_items = [k for k in cls.REQUIRED_APPROVAL_CHECKLIST_KEYS if not bool(parsed.get(k))]
        has_signer = bool(getattr(target, "human_approved_by", None) and str(target.human_approved_by).strip())
        has_ref = bool(getattr(target, "written_authorization_ref", None) and str(target.written_authorization_ref).strip())
        is_local = cls.is_local_lab_domain(getattr(target, "domain", None))

        is_complete = (len(missing_items) == 0) and has_signer and (is_local or has_ref)
        return {
            "is_complete": is_complete,
            "is_local_lab": is_local,
            "checked_items": {k: bool(parsed.get(k)) for k in cls.REQUIRED_APPROVAL_CHECKLIST_KEYS},
            "missing_items": missing_items,
            "human_approved_by": getattr(target, "human_approved_by", None),
            "human_approved_at": target.human_approved_at.isoformat() if getattr(target, "human_approved_at", None) else None,
            "written_authorization_ref": getattr(target, "written_authorization_ref", None),
            "emergency_stop_contact": getattr(target, "emergency_stop_contact", None),
            "default_engagement_class": getattr(target, "default_engagement_class", "WEBSITE_QUALITY"),
            "candidate_program_url": parsed.get("candidate_program_url"),
            "notes": parsed.get("notes"),
        }

    @classmethod
    def submit_human_approval_checklist(
        cls,
        db: Session,
        target_id: str,
        checklist_data: Dict[str, Any],
    ) -> Target:
        """
        Records an explicit human-reviewed Engagement Approval Checklist on a target.
        Rejects incomplete checklists so no external target is accidentally promoted.
        """
        target = db.query(Target).filter(Target.id == target_id).first()
        if not target:
            raise ValueError(f"Target {target_id} not found.")

        approved_by = str(checklist_data.get("approved_by") or "").strip()
        if len(approved_by) < 2:
            raise AuthorizationScopeViolation("Human approval requires non-empty `approved_by` operator identifier.")

        auth_ref = str(checklist_data.get("written_authorization_ref") or "").strip()
        is_local = cls.is_local_lab_domain(target.domain)
        if not is_local and len(auth_ref) < 3:
            raise AuthorizationScopeViolation(
                "External engagement approval requires documented `written_authorization_ref` (VDP URL or signed consent)."
            )

        missing = [k for k in cls.REQUIRED_APPROVAL_CHECKLIST_KEYS if not bool(checklist_data.get(k))]
        if missing:
            raise AuthorizationScopeViolation(
                f"Cannot grant human engagement approval with incomplete checklist items: {', '.join(missing)}"
            )

        now = datetime.now(timezone.utc)
        stored_checklist = {k: bool(checklist_data.get(k)) for k in cls.REQUIRED_APPROVAL_CHECKLIST_KEYS}
        if checklist_data.get("candidate_program_url"):
            stored_checklist["candidate_program_url"] = str(checklist_data["candidate_program_url"])
        if checklist_data.get("notes"):
            stored_checklist["notes"] = str(checklist_data["notes"])

        target.authorization_checklist_json = json.dumps(stored_checklist, indent=2)
        target.human_approved_by = approved_by
        target.human_approved_at = now
        target.written_authorization_ref = auth_ref or f"LOCAL_LAB_SELF_AUTHORIZED_{now.strftime('%Y%m%d')}"
        if checklist_data.get("emergency_stop_contact") is not None:
            target.emergency_stop_contact = checklist_data.get("emergency_stop_contact")
        if checklist_data.get("engagement_class") in ("SECURITY_RESEARCH", "WEBSITE_QUALITY"):
            target.default_engagement_class = checklist_data["engagement_class"]
        if checklist_data.get("authorization_status") in (
            AuthorizationStatus.AUTHORIZED_OWNED.value,
            AuthorizationStatus.AUTHORIZED_WRITTEN_CONSENT.value,
            AuthorizationStatus.AUTHORIZED_VDP_POLICY.value,
        ):
            target.authorization_status = checklist_data["authorization_status"]
        target.operator_approval_status = OperatorApprovalStatus.APPROVED.value
        target.updated_at = now
        db.commit()
        db.refresh(target)
        return target

    @classmethod
    def enforce_external_active_engagement_gate(
        cls,
        target: Target,
        requested_action: str = "ACTIVE_SCAN",
        target_path: Optional[str] = None,
    ) -> bool:
        """
        Strict Phase X gate for active external security actions:
        Combines legacy scope enforcement WITH mandatory human approval checklist + consent reference
        on all non-local external domains.
        """
        cls.enforce_scope_guard(target, requested_action=requested_action, target_path=target_path)
        if not cls.is_local_lab_domain(target.domain):
            checklist_eval = cls.evaluate_human_approval_checklist(target)
            if not checklist_eval["is_complete"]:
                raise AuthorizationScopeViolation(
                    f"External active engagement on '{target.domain}' blocked: Human-Reviewed Approval Checklist "
                    f"incomplete (missing: {', '.join(checklist_eval['missing_items']) or 'human signer / authorization reference'})."
                )
        return True

    @classmethod
    def evaluate_authorization(cls, target: Target) -> Dict[str, Any]:
        """
        Evaluates the active authorization state of a target, checking:
        1. Validity dates (authorized_from to authorized_until).
        2. Operator approval status (must be APPROVED).
        3. Testing methods permitted and actions strictly prohibited.
        """
        now = datetime.now(timezone.utc)
        auth_status = target.authorization_status or AuthorizationStatus.UNAUTHORIZED_PASSIVE_ONLY.value
        op_status = target.operator_approval_status or OperatorApprovalStatus.PENDING_REVIEW.value

        # Parse permitted methods
        permitted_methods = []
        if target.permitted_methods:
            try:
                permitted_methods = json.loads(target.permitted_methods)
            except Exception:
                permitted_methods = [m.strip() for m in target.permitted_methods.split(",") if m.strip()]
        if not permitted_methods:
            permitted_methods = ["PASSIVE_INSPECTION", "SAFE_HTTP_PROBING", "PLAYWRIGHT_RENDER"]

        # Parse prohibited actions
        prohibited_actions = list(cls.UNIVERSAL_BANNED_ACTIONS)
        if target.prohibited_actions:
            try:
                custom_prohibitions = json.loads(target.prohibited_actions)
                prohibited_actions = list(set(prohibited_actions + custom_prohibitions))
            except Exception:
                pass

        # Check date expiration
        is_expired = False
        if target.authorized_until:
            auth_until = target.authorized_until
            if auth_until.tzinfo is None:
                auth_until = auth_until.replace(tzinfo=timezone.utc)
            if now > auth_until:
                is_expired = True

        # Check start date
        not_yet_valid = False
        if target.authorized_from:
            auth_from = target.authorized_from
            if auth_from.tzinfo is None:
                auth_from = auth_from.replace(tzinfo=timezone.utc)
            if now < auth_from:
                not_yet_valid = True

        effective_status = auth_status
        if is_expired:
            effective_status = AuthorizationStatus.EXPIRED_AUTHORIZATION.value
        elif not_yet_valid:
            effective_status = AuthorizationStatus.UNAUTHORIZED_PASSIVE_ONLY.value

        is_operator_approved = (op_status == OperatorApprovalStatus.APPROVED.value)

        # Active scanning is permitted ONLY if:
        # 1. Status is explicitly OWNED, WRITTEN_CONSENT, or VDP_POLICY
        # 2. Authorization has not expired
        # 3. Operator has approved the authorization
        can_active_scan = (
            effective_status in (
                AuthorizationStatus.AUTHORIZED_OWNED.value,
                AuthorizationStatus.AUTHORIZED_WRITTEN_CONSENT.value,
                AuthorizationStatus.AUTHORIZED_VDP_POLICY.value,
            )
            and not is_expired
            and not not_yet_valid
            and is_operator_approved
        )
        checklist_status = cls.evaluate_human_approval_checklist(target)

        return {
            "target_id": target.id,
            "domain": target.domain,
            "declared_status": auth_status,
            "effective_status": effective_status,
            "is_expired": is_expired,
            "not_yet_valid": not_yet_valid,
            "operator_approved": is_operator_approved,
            "can_active_scan": can_active_scan,
            "can_active_external_engagement": can_active_scan and checklist_status["is_complete"],
            "can_passive_inspect": is_operator_approved,
            "permitted_methods": permitted_methods,
            "prohibited_actions": prohibited_actions,
            "in_scope_paths": [p.strip() for p in (target.in_scope_paths or "").split("\n") if p.strip()],
            "out_of_scope_paths": [p.strip() for p in (target.out_of_scope_paths or "").split("\n") if p.strip()],
            "allowed_ports": [p.strip() for p in (target.allowed_ports or "80,443").split(",") if p.strip()],
            "human_approval_checklist": checklist_status,
        }

    @classmethod
    def enforce_scope_guard(
        cls,
        target: Target,
        requested_action: str,
        target_path: Optional[str] = None,
    ) -> bool:
        """
        Enforces authorization and scope boundaries before any action is executed.
        Raises AuthorizationScopeViolation or ScopeExpiredError if disallowed.
        """
        eval_res = cls.evaluate_authorization(target)

        # 1. Check operator approval
        if not eval_res["operator_approved"]:
            raise AuthorizationScopeViolation(
                f"Target {target.domain} is pending operator review or rejected by operator."
            )

        # 2. Check universal prohibitions
        req_upper = requested_action.upper()
        if req_upper in cls.UNIVERSAL_BANNED_ACTIONS:
            raise AuthorizationScopeViolation(
                f"Action '{requested_action}' is strictly prohibited under universal ethical rules."
            )

        # 3. Check expiration
        if eval_res["is_expired"] and req_upper in ("ACTIVE_SCAN", "ACTIVE_PROBE", "INJECTION_TEST", "DIRECTORY_BRUTE"):
            raise ScopeExpiredError(
                f"Authorization for target {target.domain} expired on {target.authorized_until}. Active probing locked out."
            )

        # 4. Check active scanning permissions
        if req_upper in ("ACTIVE_SCAN", "ACTIVE_PROBE", "INJECTION_TEST", "SENSITIVE_FILE_PROBE", "DIRECTORY_BRUTE"):
            if not eval_res["can_active_scan"]:
                raise AuthorizationScopeViolation(
                    f"Target {target.domain} status is '{eval_res['effective_status']}'. "
                    f"Active probing requires AUTHORIZED_OWNED or AUTHORIZED_WRITTEN_CONSENT with valid dates."
                )

        # 5. Check out-of-scope paths
        if target_path and eval_res["out_of_scope_paths"]:
            for oos in eval_res["out_of_scope_paths"]:
                if target_path.startswith(oos):
                    raise AuthorizationScopeViolation(
                        f"Target path '{target_path}' is explicitly documented as OUT OF SCOPE for {target.domain}."
                    )

        return True

    @classmethod
    def update_target_authorization(
        cls,
        db: Session,
        target_id: str,
        authorization_status: Optional[str] = None,
        in_scope_paths: Optional[str] = None,
        out_of_scope_paths: Optional[str] = None,
        allowed_ports: Optional[str] = None,
        permitted_methods: Optional[List[str]] = None,
        prohibited_actions: Optional[List[str]] = None,
        authorized_from: Optional[datetime] = None,
        authorized_until: Optional[datetime] = None,
        operator_approval_status: Optional[str] = None,
        operator_notes: Optional[str] = None,
        written_authorization_ref: Optional[str] = None,
        emergency_stop_contact: Optional[str] = None,
        default_engagement_class: Optional[str] = None,
    ) -> Target:
        """Updates and validates target authorization and scope record."""
        target = db.query(Target).filter(Target.id == target_id).first()
        if not target:
            raise ValueError(f"Target {target_id} not found.")

        if authorization_status is not None:
            target.authorization_status = authorization_status
        if in_scope_paths is not None:
            target.in_scope_paths = json.dumps(in_scope_paths) if isinstance(in_scope_paths, list) else in_scope_paths
        if out_of_scope_paths is not None:
            target.out_of_scope_paths = json.dumps(out_of_scope_paths) if isinstance(out_of_scope_paths, list) else out_of_scope_paths
        if allowed_ports is not None:
            target.allowed_ports = allowed_ports
        if permitted_methods is not None:
            target.permitted_methods = json.dumps(permitted_methods)
        if prohibited_actions is not None:
            target.prohibited_actions = json.dumps(prohibited_actions)
        if authorized_from is not None:
            target.authorized_from = authorized_from
        if authorized_until is not None:
            target.authorized_until = authorized_until
        if operator_approval_status is not None:
            target.operator_approval_status = operator_approval_status
        if operator_notes is not None:
            target.operator_notes = operator_notes
        if written_authorization_ref is not None:
            target.written_authorization_ref = written_authorization_ref
        if emergency_stop_contact is not None:
            target.emergency_stop_contact = emergency_stop_contact
        if default_engagement_class is not None:
            target.default_engagement_class = default_engagement_class

        target.updated_at = datetime.now(timezone.utc)
        db.commit()
        db.refresh(target)
        logger.info("Updated authorization governance profile for target %s (%s)", target.domain, target.authorization_status)
        return target

