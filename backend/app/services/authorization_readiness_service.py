"""
ProofHunt X — Phase Y Workstream A: Authorization Readiness, 7-Tier Classification,
Onboarding Audit Trail, Safe-Harbor Extraction & Policy Hash Monitoring Service.
"""
import hashlib
import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from sqlalchemy.orm import Session

from app.models import Target, DisclosurePolicy, AuthorizationApprovalLog
from app.models.enums import (
    AuthorizationClassification,
    AuthorizationStatus,
    OperatorApprovalStatus,
    ScopeType,
)
from app.services.authorization_governance_service import (
    AuthorizationGovernanceService,
    AuthorizationScopeViolation,
)


class AuthorizationReadinessService:
    """
    Provides granular 7-tier authorization readiness classification, non-promoting security.txt
    tracking, explicit human onboarding workflows, policy SHA-256 change detection, and approval logs.
    """

    VALID_CLASSIFICATIONS = {c.value for c in AuthorizationClassification}
    ACTIVE_CLASSES = {
        AuthorizationClassification.VDP_RESEARCH_AUTHORIZED.value,
        AuthorizationClassification.BOUNTY_PROGRAM_AUTHORIZED.value,
    }

    @staticmethod
    def compute_policy_hash(policy_text: str) -> str:
        normalized = " ".join((policy_text or "").strip().split())
        return hashlib.sha256(normalized.encode("utf-8")).hexdigest()

    @staticmethod
    def _ensure_utc(dt: Optional[datetime]) -> Optional[datetime]:
        if dt is None:
            return None
        return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt

    @classmethod
    def classify_target(cls, target: Target, policy: Optional[DisclosurePolicy] = None) -> Dict[str, Any]:
        """
        Deterministically computes the target's 7-tier Phase Y authorization classification
        alongside operational limitations and expiry flags without mutating legacy rows.
        """
        now = datetime.now(timezone.utc)
        auth_status = (getattr(target, "authorization_status", None) or "").upper()
        stored_class = (getattr(target, "authorization_classification", None) or "").upper()
        scope_type = (getattr(target, "scope_type", None) or ScopeType.IN_SCOPE.value).upper()
        exp = cls._ensure_utc(getattr(target, "authorized_until", None))
        checklist = AuthorizationGovernanceService.evaluate_human_approval_checklist(target)
        is_local = AuthorizationGovernanceService.is_local_lab_domain(getattr(target, "domain", None))

        expired = bool(exp is not None and now > exp) or auth_status == AuthorizationStatus.EXPIRED_AUTHORIZATION.value
        revoked = auth_status == AuthorizationStatus.REVOKED.value
        out_of_scope = scope_type == ScopeType.OUT_OF_SCOPE.value or stored_class == AuthorizationClassification.OUT_OF_SCOPE.value

        if out_of_scope or revoked:
            resolved_class = AuthorizationClassification.OUT_OF_SCOPE.value
            reason = "Target marked OUT_OF_SCOPE or authorization REVOKED."
        elif expired:
            resolved_class = AuthorizationClassification.EXPIRED_AUTHORIZATION.value
            reason = f"Authorization window expired at {exp.isoformat()}." if exp else "Authorization status is EXPIRED_AUTHORIZATION."
        elif stored_class == AuthorizationClassification.BOUNTY_PROGRAM_AUTHORIZED.value and checklist["is_complete"]:
            resolved_class = AuthorizationClassification.BOUNTY_PROGRAM_AUTHORIZED.value
            reason = "Human-approved paid/public bug bounty program with complete 7-item checklist."
        elif (
            stored_class == AuthorizationClassification.VDP_RESEARCH_AUTHORIZED.value
            or auth_status == AuthorizationStatus.AUTHORIZED_VDP_POLICY.value
        ) and checklist["is_complete"]:
            resolved_class = AuthorizationClassification.VDP_RESEARCH_AUTHORIZED.value
            reason = "Human-approved VDP research target with verified scope and safe-harbor terms."
        elif auth_status in (
            AuthorizationStatus.AUTHORIZED_OWNED.value,
            AuthorizationStatus.AUTHORIZED_WRITTEN_CONSENT.value,
        ) and (is_local or checklist["is_complete"]):
            resolved_class = (
                AuthorizationClassification.VDP_RESEARCH_AUTHORIZED.value
                if stored_class not in cls.VALID_CLASSIFICATIONS
                else (
                    stored_class
                    if stored_class in cls.ACTIVE_CLASSES
                    else AuthorizationClassification.VDP_RESEARCH_AUTHORIZED.value
                )
            )
            reason = "Written owner consent or local controlled lab fixture explicitly authorized."
        elif stored_class == AuthorizationClassification.WRITTEN_PERMISSION_REQUIRED.value:
            resolved_class = AuthorizationClassification.WRITTEN_PERMISSION_REQUIRED.value
            reason = "Active or intrusive testing requires explicit written permission; none approved yet."
        elif stored_class == AuthorizationClassification.PUBLIC_INFORMATION_ONLY.value:
            resolved_class = AuthorizationClassification.PUBLIC_INFORMATION_ONLY.value
            reason = "Restricted to public metadata inspection only (no active scanning)."
        else:
            # Default safe fail-closed baseline for historical UNAUTHORIZED_PASSIVE_ONLY targets
            resolved_class = AuthorizationClassification.PASSIVE_ASSESSMENT_ALLOWED.value
            reason = (
                "No human-signed authorization checklist completed; restricted to non-intrusive passive HTTP/DOM observation."
            )

        active_allowed = (
            not out_of_scope
            and not revoked
            and not expired
            and (
                is_local
                or (
                    resolved_class in cls.ACTIVE_CLASSES
                    and checklist["is_complete"]
                    and not bool(getattr(target, "policy_change_detected", False))
                )
            )
        )

        return {
            "target_id": target.id,
            "domain": target.domain,
            "legacy_authorization_status": auth_status or AuthorizationStatus.UNAUTHORIZED_PASSIVE_ONLY.value,
            "authorization_classification": resolved_class,
            "active_testing_allowed": active_allowed,
            "is_expired": expired,
            "is_local_lab": is_local,
            "policy_change_detected": bool(getattr(target, "policy_change_detected", False)),
            "policy_content_hash": getattr(target, "policy_content_hash", None) or (policy.policy_content_hash if policy else None),
            "policy_verified_at": (
                target.policy_verified_at.isoformat() if getattr(target, "policy_verified_at", None) else None
            ),
            "checklist_complete": checklist["is_complete"],
            "missing_checklist_items": checklist["missing_items"],
            "human_approved_by": getattr(target, "human_approved_by", None),
            "written_authorization_ref": getattr(target, "written_authorization_ref", None),
            "safe_harbor_excerpt": getattr(target, "safe_harbor_excerpt", None),
            "authorization_evidence_path": getattr(target, "authorization_evidence_path", None),
            "in_scope_paths": target.in_scope_paths,
            "out_of_scope_paths": target.out_of_scope_paths,
            "reason": reason,
        }

    @classmethod
    def record_security_txt_discovery(
        cls,
        db: Session,
        target_id: str,
        policy_url: Optional[str],
        security_txt_url: str,
        raw_content: str,
        actor: str = "system_discovery",
    ) -> Dict[str, Any]:
        """
        Records security.txt / VDP discovery WITHOUT auto-promoting authorization_status
        or authorization_classification.
        """
        target = db.query(Target).filter(Target.id == target_id).first()
        if not target:
            raise ValueError(f"Target {target_id} not found.")

        now = datetime.now(timezone.utc)
        new_hash = cls.compute_policy_hash(raw_content)
        prev_status = target.authorization_status

        policy = db.query(DisclosurePolicy).filter(DisclosurePolicy.target_id == target_id).first()
        if not policy:
            policy = DisclosurePolicy(
                target_id=target_id,
                policy_url=policy_url,
                security_txt_url=security_txt_url,
                policy_content_hash=new_hash,
                policy_verified_at=now,
            )
            db.add(policy)
        else:
            if policy.policy_content_hash and policy.policy_content_hash != new_hash:
                policy.policy_change_detected = True
                target.policy_change_detected = True
            policy.policy_url = policy_url or policy.policy_url
            policy.security_txt_url = security_txt_url or policy.security_txt_url
            policy.policy_content_hash = new_hash
            policy.policy_verified_at = now

        # Strict non-promotion: NEVER elevate UNAUTHORIZED_PASSIVE_ONLY automatically
        target.policy_content_hash = target.policy_content_hash or new_hash

        log = AuthorizationApprovalLog(
            target_id=target_id,
            actor=actor,
            action="SECURITY_TXT_DISCOVERED_NO_PROMOTION",
            previous_status=prev_status,
            new_status=target.authorization_status,
            authorization_classification=target.authorization_classification,
            policy_url=policy_url or security_txt_url,
            policy_content_hash=new_hash,
            notes="security.txt discovered; automatic authorization promotion blocked by fail-closed governance.",
            recorded_at=now,
        )
        db.add(log)
        db.commit()
        db.refresh(target)
        return cls.classify_target(target, policy)

    @classmethod
    def onboard_target_authorization(
        cls,
        db: Session,
        target_id: str,
        payload: Dict[str, Any],
    ) -> Dict[str, Any]:
        """
        Executes full human-reviewed authorization onboarding with 7-item checklist enforcement
        for VDP/Bounty/Written consent tiers, scope boundaries, methods, safe-harbor notes,
        and immutable ApprovalLog audit trail.
        """
        target = db.query(Target).filter(Target.id == target_id).first()
        if not target:
            raise ValueError(f"Target {target_id} not found.")

        now = datetime.now(timezone.utc)
        requested_class = (payload.get("authorization_classification") or "").upper()
        if requested_class not in cls.VALID_CLASSIFICATIONS:
            raise AuthorizationScopeViolation(
                f"Invalid authorization_classification '{requested_class}'. Must be one of {sorted(cls.VALID_CLASSIFICATIONS)}."
            )

        exp = cls._ensure_utc(payload.get("authorized_until"))
        if exp is not None and exp <= now:
            raise AuthorizationScopeViolation("authorized_until must be in the future; expired window rejected.")

        # Active program classifications require all 7 human checklist confirmations + reference + approver
        checklist = payload.get("checklist") or {}
        approver = (payload.get("approved_by") or "").strip()
        auth_ref = (payload.get("written_authorization_ref") or "").strip()
        if requested_class in cls.ACTIVE_CLASSES:
            missing = [k for k in AuthorizationGovernanceService.REQUIRED_APPROVAL_CHECKLIST_KEYS if not bool(checklist.get(k))]
            if missing:
                raise AuthorizationScopeViolation(
                    f"Cannot onboard as {requested_class}: incomplete checklist items {missing}."
                )
            if len(approver) < 2:
                raise AuthorizationScopeViolation("approved_by human signer is required.")
            if len(auth_ref) < 3 and not AuthorizationGovernanceService.is_local_lab_domain(target.domain):
                raise AuthorizationScopeViolation("written_authorization_ref (VDP URL or signed agreement ref) is required.")

        prev_status = target.authorization_status
        class_to_legacy_status = {
            AuthorizationClassification.VDP_RESEARCH_AUTHORIZED.value: AuthorizationStatus.AUTHORIZED_VDP_POLICY.value,
            AuthorizationClassification.BOUNTY_PROGRAM_AUTHORIZED.value: AuthorizationStatus.AUTHORIZED_VDP_POLICY.value,
            AuthorizationClassification.WRITTEN_PERMISSION_REQUIRED.value: AuthorizationStatus.UNAUTHORIZED_PASSIVE_ONLY.value,
            AuthorizationClassification.PASSIVE_ASSESSMENT_ALLOWED.value: AuthorizationStatus.UNAUTHORIZED_PASSIVE_ONLY.value,
            AuthorizationClassification.PUBLIC_INFORMATION_ONLY.value: AuthorizationStatus.UNAUTHORIZED_PASSIVE_ONLY.value,
            AuthorizationClassification.EXPIRED_AUTHORIZATION.value: AuthorizationStatus.EXPIRED_AUTHORIZATION.value,
            AuthorizationClassification.OUT_OF_SCOPE.value: AuthorizationStatus.REVOKED.value,
        }

        target.authorization_classification = requested_class
        target.authorization_status = payload.get("authorization_status") or class_to_legacy_status[requested_class]
        if requested_class == AuthorizationClassification.OUT_OF_SCOPE.value:
            target.scope_type = ScopeType.OUT_OF_SCOPE.value
        elif payload.get("scope_type"):
            target.scope_type = str(payload["scope_type"])

        in_scope = payload.get("in_scope_assets") or payload.get("in_scope_paths")
        out_scope = payload.get("out_of_scope_assets") or payload.get("out_of_scope_paths")
        permitted = payload.get("permitted_methods") or []
        prohibited = list(
            set(payload.get("prohibited_actions") or []) | AuthorizationGovernanceService.UNIVERSAL_BANNED_ACTIONS
        )

        target.in_scope_paths = json.dumps(in_scope) if isinstance(in_scope, list) else in_scope
        target.out_of_scope_paths = json.dumps(out_scope) if isinstance(out_scope, list) else out_scope
        target.permitted_methods = json.dumps(permitted)
        target.prohibited_actions = json.dumps(sorted(prohibited))
        target.permitted_testing_methods_json = json.dumps(permitted)
        target.prohibited_testing_methods_json = json.dumps(sorted(prohibited))
        target.authorized_from = payload.get("authorized_from") or now
        target.authorized_until = exp
        target.human_approved_by = approver or target.human_approved_by
        target.human_approved_at = now if approver else target.human_approved_at
        target.written_authorization_ref = auth_ref or target.written_authorization_ref
        target.emergency_stop_contact = payload.get("emergency_stop_contact") or target.emergency_stop_contact
        target.safe_harbor_excerpt = payload.get("safe_harbor_excerpt")
        target.authorization_evidence_path = payload.get("authorization_evidence_path")
        target.policy_verified_at = now
        target.policy_change_detected = False

        if payload.get("policy_text"):
            target.policy_content_hash = cls.compute_policy_hash(payload["policy_text"])
        elif payload.get("policy_content_hash"):
            target.policy_content_hash = payload["policy_content_hash"]

        if checklist:
            target.authorization_checklist_json = json.dumps(checklist)
        target.operator_approval_status = (
            OperatorApprovalStatus.APPROVED.value
            if requested_class in cls.ACTIVE_CLASSES
            else OperatorApprovalStatus.PENDING_REVIEW.value
        )

        # Upsert DisclosurePolicy
        policy = db.query(DisclosurePolicy).filter(DisclosurePolicy.target_id == target_id).first()
        if not policy:
            policy = DisclosurePolicy(target_id=target_id)
            db.add(policy)
        policy.policy_url = payload.get("policy_url") or auth_ref or policy.policy_url
        policy.safe_harbor = bool(payload.get("safe_harbor", bool(payload.get("safe_harbor_excerpt"))))
        policy.bounty_offered = requested_class == AuthorizationClassification.BOUNTY_PROGRAM_AUTHORIZED.value
        policy.in_scope_assets_json = target.in_scope_paths
        policy.out_of_scope_assets_json = target.out_of_scope_paths
        policy.permitted_methods_json = target.permitted_testing_methods_json
        policy.prohibited_methods_json = target.prohibited_testing_methods_json
        policy.policy_content_hash = target.policy_content_hash
        policy.policy_verified_at = now
        policy.expires_at = exp
        policy.policy_change_detected = False

        log = AuthorizationApprovalLog(
            target_id=target_id,
            actor=approver or "operator",
            action="ONBOARDED_AUTHORIZATION",
            previous_status=prev_status,
            new_status=target.authorization_status,
            authorization_classification=requested_class,
            scope_summary=f"in_scope={target.in_scope_paths or 'domain_root'} | out_of_scope={target.out_of_scope_paths or 'none'}",
            policy_url=policy.policy_url,
            policy_content_hash=target.policy_content_hash,
            notes=payload.get("notes") or f"Safe harbor verified: {policy.safe_harbor}",
            recorded_at=now,
        )
        db.add(log)
        db.commit()
        db.refresh(target)
        return cls.classify_target(target, policy)

    @classmethod
    def check_policy_hash_change(
        cls,
        db: Session,
        target_id: str,
        current_policy_text: str,
        actor: str = "policy_monitor",
    ) -> Dict[str, Any]:
        """Compares newly observed policy text against stored SHA-256 hash and flags drift."""
        target = db.query(Target).filter(Target.id == target_id).first()
        if not target:
            raise ValueError(f"Target {target_id} not found.")

        now = datetime.now(timezone.utc)
        observed_hash = cls.compute_policy_hash(current_policy_text)
        baseline_hash = target.policy_content_hash
        changed = bool(baseline_hash and baseline_hash != observed_hash)

        if changed:
            target.policy_change_detected = True
            policy = db.query(DisclosurePolicy).filter(DisclosurePolicy.target_id == target_id).first()
            if policy:
                policy.policy_change_detected = True
            db.add(
                AuthorizationApprovalLog(
                    target_id=target_id,
                    actor=actor,
                    action="POLICY_HASH_CHANGED",
                    previous_status=target.authorization_status,
                    new_status=target.authorization_status,
                    authorization_classification=target.authorization_classification,
                    policy_content_hash=observed_hash,
                    notes=f"Baseline hash {baseline_hash[:12]} changed to {observed_hash[:12]}; human re-review required.",
                    recorded_at=now,
                )
            )
            db.commit()
            db.refresh(target)

        return {
            "target_id": target_id,
            "baseline_hash": baseline_hash,
            "observed_hash": observed_hash,
            "policy_change_detected": changed,
            "requires_human_rereview": changed,
        }

    @classmethod
    def get_approval_history(cls, db: Session, target_id: str) -> List[Dict[str, Any]]:
        logs = (
            db.query(AuthorizationApprovalLog)
            .filter(AuthorizationApprovalLog.target_id == target_id)
            .order_by(AuthorizationApprovalLog.recorded_at.desc())
            .all()
        )
        return [
            {
                "id": l.id,
                "target_id": l.target_id,
                "actor": l.actor,
                "action": l.action,
                "previous_status": l.previous_status,
                "new_status": l.new_status,
                "authorization_classification": l.authorization_classification,
                "scope_summary": l.scope_summary,
                "policy_url": l.policy_url,
                "policy_content_hash": l.policy_content_hash,
                "notes": l.notes,
                "recorded_at": l.recorded_at.isoformat() if l.recorded_at else None,
            }
            for l in logs
        ]

    @classmethod
    def get_portfolio_authorization_audit(cls, db: Session) -> Dict[str, Any]:
        """Full non-destructive audit across all registered targets explaining 0/96 onboarding baseline."""
        targets = db.query(Target).order_by(Target.domain.asc()).all()
        policies_by_target = {p.target_id: p for p in db.query(DisclosurePolicy).all()}
        class_counts: Dict[str, int] = {k: 0 for k in sorted(cls.VALID_CLASSIFICATIONS)}
        legacy_counts: Dict[str, int] = {}
        active_count = 0
        expired_count = 0
        policy_drift_count = 0
        checklist_completed_count = 0
        sample_reasons: Dict[str, int] = {}

        per_target = []
        for t in targets:
            info = cls.classify_target(t, policies_by_target.get(t.id))
            c = info["authorization_classification"]
            class_counts[c] = class_counts.get(c, 0) + 1
            ls = info["legacy_authorization_status"]
            legacy_counts[ls] = legacy_counts.get(ls, 0) + 1
            if info["active_testing_allowed"]:
                active_count += 1
            if info["is_expired"]:
                expired_count += 1
            if info["policy_change_detected"]:
                policy_drift_count += 1
            if info["checklist_complete"]:
                checklist_completed_count += 1
            r = info["reason"]
            sample_reasons[r] = sample_reasons.get(r, 0) + 1
            per_target.append(info)

        logs_count = db.query(AuthorizationApprovalLog).count()
        return {
            "total_targets": len(targets),
            "checklist_completed_count": checklist_completed_count,
            "active_testing_allowed_count": active_count,
            "expired_count": expired_count,
            "policy_change_alerts_count": policy_drift_count,
            "disclosure_policies_count": len(policies_by_target),
            "approval_logs_count": logs_count,
            "classification_breakdown": class_counts,
            "legacy_status_breakdown": legacy_counts,
            "zero_checklist_root_cause": (
                "All 96 historical targets were imported as UNAUTHORIZED_PASSIVE_ONLY without human checklist sign-off "
                "or written VDP/bounty authorization; fail-closed governance intentionally prohibits auto-promotion from security.txt."
            ),
            "reasons_summary": sample_reasons,
            "targets": per_target,
        }

