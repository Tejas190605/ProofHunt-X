"""
First External Engagement Readiness Service (Workstream H).

Evaluates 7 non-negotiable legal, operational, and safety prerequisites before
any target may proceed from passive inspection to active external engagement.
"""
import json
from datetime import datetime, timezone
from typing import Dict, Any, List
from sqlalchemy.orm import Session

from app.models import Target, ContactChannel, DisclosurePolicy
from app.models.enums import AuthorizationStatus, OperatorApprovalStatus
from app.services.authorization_governance_service import AuthorizationGovernanceService


AUTHORIZED_POSTURES = {
    AuthorizationStatus.AUTHORIZED_OWNED.value,
    AuthorizationStatus.AUTHORIZED_WRITTEN_CONSENT.value,
    AuthorizationStatus.AUTHORIZED_VDP_POLICY.value,
}


class EngagementReadinessService:
    """Enforces 7-point external engagement readiness gating without blocking passive research."""

    @classmethod
    def evaluate_target(cls, db: Session, target_id: str) -> Dict[str, Any]:
        target = db.query(Target).filter(Target.id == target_id).first()
        if not target:
            raise ValueError(f"Target {target_id} not found.")

        now = datetime.now(timezone.utc)
        criteria: List[Dict[str, Any]] = []

        # 1. Written consent or verified public VDP + operator approval
        auth_status = target.authorization_status or AuthorizationStatus.UNAUTHORIZED_PASSIVE_ONLY.value
        op_status = target.operator_approval_status or OperatorApprovalStatus.PENDING_REVIEW.value
        policies = db.query(DisclosurePolicy).filter(DisclosurePolicy.target_id == target.id).all()
        scope_meta = {}
        if target.scope_rules:
            try:
                parsed_sr = json.loads(target.scope_rules)
                if isinstance(parsed_sr, dict):
                    scope_meta = parsed_sr
            except Exception:
                pass
        has_consent_evidence = bool(
            scope_meta.get("consent_verified")
            or scope_meta.get("authorization_reference")
            or any(p.policy_url or p.security_txt_url for p in policies)
        )
        c1_pass = (
            auth_status in AUTHORIZED_POSTURES
            and op_status == OperatorApprovalStatus.APPROVED.value
            and has_consent_evidence
        )
        criteria.append({
            "criterion_id": "WRITTEN_CONSENT_OR_VDP",
            "title": "Written Consent or Verified Public VDP",
            "passed": c1_pass,
            "detail": (
                f"Authorized posture '{auth_status}' with operator approval and documented reference/VDP."
                if c1_pass
                else f"Blocked: posture is '{auth_status}', operator='{op_status}', consent/VDP evidence={has_consent_evidence}."
            ),
        })

        # 2. Confirmed in-scope domains and paths
        in_scope_clean = (target.in_scope_paths or "").strip()
        c2_pass = bool(target.domain and target.domain.strip() and in_scope_clean)
        criteria.append({
            "criterion_id": "CONFIRMED_IN_SCOPE_PATHS",
            "title": "Confirmed In-Scope Domains and Paths",
            "passed": c2_pass,
            "detail": (
                f"Domain '{target.domain}' has explicit in-scope path allowlist defined."
                if c2_pass
                else f"Blocked: target '{target.domain}' lacks explicit non-empty in_scope_paths allowlist."
            ),
        })

        # 3. Explicitly permitted testing methods
        methods: List[str] = []
        if target.permitted_methods:
            try:
                decoded = json.loads(target.permitted_methods)
                if isinstance(decoded, list):
                    methods = [str(m).strip() for m in decoded if str(m).strip()]
            except Exception:
                methods = [m.strip() for m in target.permitted_methods.split(",") if m.strip()]
        c3_pass = len(methods) > 0
        criteria.append({
            "criterion_id": "PERMITTED_TESTING_METHODS",
            "title": "Explicitly Permitted Testing Methods",
            "passed": c3_pass,
            "detail": (
                f"Permitted methods explicitly enumerated: {', '.join(methods)}"
                if c3_pass
                else "Blocked: permitted_methods list is empty or unconfigured."
            ),
        })

        # 4. Rate limit cap configured
        rpm = target.rate_limit_per_min
        c4_pass = rpm is not None and 1 <= int(rpm) <= 600
        criteria.append({
            "criterion_id": "RATE_LIMIT_CONFIGURED",
            "title": "Rate Limit Cap Configured",
            "passed": c4_pass,
            "detail": (
                f"Configured rate cap: {rpm} req/min."
                if c4_pass
                else f"Blocked: rate_limit_per_min ({rpm}) must be between 1 and 600 req/min."
            ),
        })

        # 5. Exclusions documented
        oos_clean = (target.out_of_scope_paths or "").strip()
        proh_clean = (target.prohibited_actions or "").strip()
        c5_pass = bool(oos_clean and proh_clean)
        criteria.append({
            "criterion_id": "EXCLUSIONS_DOCUMENTED",
            "title": "Exclusions & Prohibited Actions Documented",
            "passed": c5_pass,
            "detail": (
                "Both out_of_scope_paths and prohibited_actions are explicitly documented."
                if c5_pass
                else "Blocked: out_of_scope_paths and/or prohibited_actions exclusions are missing."
            ),
        })

        # 6. Verified contact channel
        verified_contacts = (
            db.query(ContactChannel)
            .filter(
                ContactChannel.target_id == target.id,
                ContactChannel.is_verified == True,
            )
            .all()
        )
        c6_pass = len(verified_contacts) > 0
        criteria.append({
            "criterion_id": "VERIFIED_CONTACT_CHANNEL",
            "title": "Verified Disclosure Contact Channel",
            "passed": c6_pass,
            "detail": (
                f"Verified contact(s): {', '.join(c.destination for c in verified_contacts[:2])}"
                if c6_pass
                else "Blocked: zero verified ContactChannel records on target."
            ),
        })

        # 7. Authorization expiration / review dates
        af = target.authorized_from
        au = target.authorized_until
        window_ok = False
        window_detail = "Blocked: authorized_from and authorized_until dates are missing."
        if af and au:
            af_utc = af if af.tzinfo else af.replace(tzinfo=timezone.utc)
            au_utc = au if au.tzinfo else au.replace(tzinfo=timezone.utc)
            if af_utc <= now <= au_utc:
                window_ok = True
                window_detail = f"Valid authorization window ({af_utc.date()} to {au_utc.date()})."
            elif now > au_utc:
                window_detail = f"Blocked: authorization expired on {au_utc.isoformat()}."
            else:
                window_detail = f"Blocked: authorization starts in the future ({af_utc.isoformat()})."
        criteria.append({
            "criterion_id": "VALID_AUTHORIZATION_WINDOW",
            "title": "Authorization Window & Review Dates",
            "passed": window_ok,
            "detail": window_detail,
        })

        passed_count = sum(1 for c in criteria if c["passed"])
        checklist_eval = AuthorizationGovernanceService.evaluate_human_approval_checklist(target)
        is_local = checklist_eval["is_local_lab"]
        checklist_gate_ok = is_local or checklist_eval["is_complete"]
        ready = (passed_count == len(criteria)) and checklist_gate_ok
        blocking_reasons = [c["detail"] for c in criteria if not c["passed"]]
        if not checklist_gate_ok:
            blocking_reasons.append(
                "Human-Reviewed Engagement Approval Checklist incomplete "
                f"(missing: {', '.join(checklist_eval['missing_items']) or 'human signer / written_authorization_ref'})."
            )

        return {
            "target_id": target.id,
            "domain": target.domain,
            "name": target.name,
            "ready_for_active_engagement": ready,
            "allowed_posture": "AUTHORIZED_ACTIVE_ENGAGEMENT" if ready else "PASSIVE_PUBLIC_INSPECTION_ONLY",
            "passed_criteria_count": passed_count,
            "total_criteria_count": len(criteria),
            "blocking_reasons": blocking_reasons,
            "criteria": criteria,
            "human_approval_checklist": checklist_eval,
            "evaluated_at": now.isoformat(),
        }

    @classmethod
    def evaluate_portfolio_summary(cls, db: Session) -> Dict[str, Any]:
        """Evaluates engagement readiness across all targets without altering any record."""
        targets = db.query(Target).order_by(Target.domain).all()
        ready_targets: List[Dict[str, Any]] = []
        blocked_targets: List[Dict[str, Any]] = []

        for t in targets:
            res = cls.evaluate_target(db, t.id)
            item = {
                "target_id": res["target_id"],
                "domain": res["domain"],
                "passed_criteria_count": res["passed_criteria_count"],
                "total_criteria_count": res["total_criteria_count"],
                "allowed_posture": res["allowed_posture"],
                "blocking_reasons": res["blocking_reasons"],
            }
            if res["ready_for_active_engagement"]:
                ready_targets.append(item)
            else:
                blocked_targets.append(item)

        return {
            "total_targets": len(targets),
            "ready_for_active_engagement_count": len(ready_targets),
            "passive_only_blocked_count": len(blocked_targets),
            "ready_targets": ready_targets,
            "sample_blocked_targets": blocked_targets[:10],
        }

