"""
ProofHunt X — Phase Z Workstream B:
Program-Specific Eligibility & 10-Point Authorization Verification Service.

Enforces the 8-state ProgramAuthorizationStatus lifecycle and fail-closed gating:
- Never infers testing permission from domain ownership, reachability, or RFC 9116 security.txt alone.
- Downgrades ambiguous policy wording to ADDITIONAL_PERMISSION_REQUIRED.
- Locks out expired or revoked authorizations automatically.
- Requires all 10 prerequisites (including explicit human operator sign-off) before active testing.
"""
import hashlib
import json
import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from sqlalchemy.orm import Session

from app.models.enums import ProgramAuthorizationStatus, AuthorizationType
from app.models.governance import ProgramAuthorizationDossier, AuthorizationApprovalLog

logger = logging.getLogger("proofhuntx.program_authorization")


class ProgramAuthorizationService:
    """Evaluates, verifies, and governs external program authorization dossiers."""

    TEN_POINT_FIELDS = (
        ("organization_identity", "1. Verified organization identity", lambda d: bool((d.organization_name or "").strip())),
        ("official_policy_url", "2. Official policy URL", lambda d: bool((d.policy_url or "").strip())),
        ("exact_in_scope_asset", "3. Exact in-scope asset", lambda d: bool((d.in_scope_assets or "").strip())),
        ("permitted_testing_methods", "4. Explicitly permitted testing methods", lambda d: bool((d.permitted_testing_methods or "").strip())),
        ("prohibited_testing_methods", "5. Prohibited testing methods", lambda d: bool((d.prohibited_activities or "").strip())),
        ("rate_limits", "6. Rate limits documented", lambda d: bool((d.rate_limit_spec or "").strip())),
        ("data_handling_restrictions", "7. Data handling restrictions", lambda d: bool((d.data_handling_restrictions or "").strip())),
        ("reporting_channel", "8. Official reporting channel", lambda d: bool((d.reporting_channel or "").strip())),
        (
            "safe_harbor_conditions",
            "9. Safe-harbor conditions verified",
            lambda d: bool((d.safe_harbor_conditions or "").strip()) and bool(d.safe_harbor_verified),
        ),
        (
            "human_operator_approval",
            "10. Explicit human operator approval",
            lambda d: bool(d.human_operator_approved) and bool((d.human_approved_by or "").strip()),
        ),
    )

    @staticmethod
    def _ensure_utc(dt: Optional[datetime]) -> Optional[datetime]:
        if dt is None:
            return None
        return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt

    @classmethod
    def evaluate_dossier(cls, dossier: ProgramAuthorizationDossier) -> Dict[str, Any]:
        """Runs 10-point readiness verification and resolves fail-closed effective authorization state."""
        now = datetime.now(timezone.utc)
        checks: List[Dict[str, Any]] = []
        missing: List[str] = []

        for key, label, predicate in cls.TEN_POINT_FIELDS:
            passed = bool(predicate(dossier))
            checks.append({"key": key, "label": label, "passed": passed})
            if not passed:
                missing.append(key)

        declared = (dossier.authorization_status or ProgramAuthorizationStatus.POLICY_UNVERIFIED.value).upper()
        exp_candidates = [cls._ensure_utc(dossier.expires_at), cls._ensure_utc(dossier.policy_valid_until)]
        valid_exps = [e for e in exp_candidates if e is not None]
        exp = min(valid_exps) if valid_exps else None
        is_expired = (exp is not None and now > exp) or declared == ProgramAuthorizationStatus.AUTHORIZATION_EXPIRED.value
        is_revoked = declared == ProgramAuthorizationStatus.AUTHORIZATION_REVOKED.value
        is_ambiguous = bool(dossier.ambiguous_policy_wording)

        # Effective status fail-closed resolution
        if is_revoked:
            effective = ProgramAuthorizationStatus.AUTHORIZATION_REVOKED.value
        elif is_expired:
            effective = ProgramAuthorizationStatus.AUTHORIZATION_EXPIRED.value
        elif is_ambiguous:
            effective = ProgramAuthorizationStatus.ADDITIONAL_PERMISSION_REQUIRED.value
        elif declared == ProgramAuthorizationStatus.ACTIVE_TESTING_PERMITTED.value and len(missing) > 0:
            # Cannot hold active testing permission if any of the 10 criteria are incomplete
            effective = ProgramAuthorizationStatus.ADDITIONAL_PERMISSION_REQUIRED.value
        else:
            effective = declared

        non_human_missing = [m for m in missing if m != "human_operator_approval"]
        active_testing_permitted = (
            not is_revoked
            and not is_expired
            and not is_ambiguous
            and effective == ProgramAuthorizationStatus.ACTIVE_TESTING_PERMITTED.value
            and len(missing) == 0
        )

        return {
            "dossier_id": dossier.id,
            "organization_name": dossier.organization_name,
            "official_domain": dossier.official_domain,
            "program_name": dossier.program_name,
            "declared_status": declared,
            "effective_status": effective,
            "ten_point_checks": checks,
            "completed_points": 10 - len(missing),
            "total_points": 10,
            "missing_points": missing,
            "policy_ready_except_human_signoff": (
                len(non_human_missing) == 0 and not is_ambiguous and not is_expired and not is_revoked
            ),
            "active_testing_permitted": active_testing_permitted,
            "passive_observation_allowed": not is_revoked and not is_expired,
            "ambiguous_policy_wording": is_ambiguous,
            "is_expired": is_expired,
            "is_revoked": is_revoked,
            "human_operator_approved": bool(dossier.human_operator_approved),
            "human_approved_by": dossier.human_approved_by,
        }

    @classmethod
    def create_or_update_dossier(cls, db: Session, payload: Dict[str, Any]) -> ProgramAuthorizationDossier:
        """Creates or updates a ProgramAuthorizationDossier safely with fail-closed validation."""
        now = datetime.now(timezone.utc)
        domain = str(payload["official_domain"]).strip().lower()
        existing = (
            db.query(ProgramAuthorizationDossier)
            .filter(ProgramAuthorizationDossier.official_domain == domain)
            .first()
        )
        dossier = existing or ProgramAuthorizationDossier(
            organization_name=str(payload["organization_name"]).strip(),
            official_domain=domain,
            program_name=str(payload.get("program_name") or payload["organization_name"]).strip(),
            program_url=str(payload["program_url"]).strip(),
        )

        updatable = (
            "target_id",
            "organization_name",
            "program_name",
            "platform",
            "program_type",
            "program_url",
            "policy_url",
            "security_txt_url",
            "reporting_channel",
            "in_scope_assets",
            "out_of_scope_assets",
            "permitted_testing_methods",
            "prohibited_activities",
            "rate_limit_spec",
            "data_handling_restrictions",
            "safe_harbor_conditions",
            "safe_harbor_verified",
            "reward_eligibility",
            "reward_range_summary",
            "recognition_opportunities",
            "response_expectations",
            "policy_sha256",
            "security_txt_sha256",
            "ambiguous_policy_wording",
            "clarification_notes",
            "expires_at",
            "notes",
            "authorization_type",
            "policy_valid_until",
            "policy_last_revalidated_at",
            "policy_revalidation_notes",
            "policy_change_detected",
        )
        for field in updatable:
            if field in payload and payload[field] is not None:
                setattr(dossier, field, payload[field])

        # Enforce never promoting to ACTIVE_TESTING_PERMITTED without full 10-point human approval
        requested_status = str(payload.get("authorization_status") or dossier.authorization_status).upper()
        if requested_status not in {s.value for s in ProgramAuthorizationStatus}:
            raise ValueError(f"Unsupported authorization_status: {requested_status}")

        if not existing:
            db.add(dossier)
            db.flush()

        # Always evaluate constraints before honoring ACTIVE_TESTING_PERMITTED
        if payload.get("human_operator_approved") and payload.get("human_approved_by"):
            dossier.human_operator_approved = True
            dossier.human_approved_by = str(payload["human_approved_by"]).strip()
            dossier.human_approved_at = now
        elif "human_operator_approved" in payload and not payload["human_operator_approved"]:
            dossier.human_operator_approved = False

        dossier.authorization_status = requested_status
        dossier.last_verified_at = now

        eval_res = cls.evaluate_dossier(dossier)
        if (
            requested_status == ProgramAuthorizationStatus.ACTIVE_TESTING_PERMITTED.value
            and not eval_res["active_testing_permitted"]
        ):
            raise ValueError(
                f"Cannot grant ACTIVE_TESTING_PERMITTED for {domain}; unresolved gates: {eval_res['missing_points']}, "
                f"ambiguous={eval_res['ambiguous_policy_wording']}, expired={eval_res['is_expired']}."
            )

        dossier.authorization_status = eval_res["effective_status"]
        db.commit()
        db.refresh(dossier)
        return dossier

    @classmethod
    def transition_status(
        cls,
        db: Session,
        dossier_id: str,
        new_status: str,
        actor: str,
        human_operator_approved: Optional[bool] = None,
        ambiguous_policy_wording: Optional[bool] = None,
        clarification_notes: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Performs audited status transitions respecting ambiguity, expiry, revocation, and human gate."""
        dossier = db.query(ProgramAuthorizationDossier).filter(ProgramAuthorizationDossier.id == dossier_id).first()
        if not dossier:
            raise ValueError(f"ProgramAuthorizationDossier {dossier_id} not found.")

        status_upper = new_status.strip().upper()
        if status_upper not in {s.value for s in ProgramAuthorizationStatus}:
            raise ValueError(f"Invalid ProgramAuthorizationStatus '{new_status}'.")

        now = datetime.now(timezone.utc)
        if ambiguous_policy_wording is not None:
            dossier.ambiguous_policy_wording = bool(ambiguous_policy_wording)
        if clarification_notes is not None:
            dossier.clarification_notes = clarification_notes
        if human_operator_approved is not None:
            dossier.human_operator_approved = bool(human_operator_approved)
            if human_operator_approved:
                if len((actor or "").strip()) < 2:
                    raise ValueError("Human approval requires non-empty operator identifier.")
                dossier.human_approved_by = actor.strip()
                dossier.human_approved_at = now

        dossier.authorization_status = status_upper
        eval_res = cls.evaluate_dossier(dossier)
        if status_upper == ProgramAuthorizationStatus.ACTIVE_TESTING_PERMITTED.value and not eval_res["active_testing_permitted"]:
            raise ValueError(
                f"10-point authorization incomplete for active testing: missing={eval_res['missing_points']}, "
                f"ambiguous={eval_res['ambiguous_policy_wording']}"
            )

        dossier.authorization_status = eval_res["effective_status"]
        dossier.last_verified_at = now
        db.commit()
        db.refresh(dossier)
        return cls.evaluate_dossier(dossier)

    ACTIVATION_CRITERIA_KEYS = (
        "policy_url_verified",
        "exact_asset_confirmed",
        "permitted_methods_confirmed",
        "scope_exclusions_acknowledged",
        "rate_limits_acknowledged",
        "data_handling_acknowledged",
        "program_rules_acknowledged",
        "researcher_eligibility_confirmed",
        "safe_harbor_reviewed",
        "operator_signature_confirmed",
    )

    @classmethod
    def get_activation_checklist(cls, db: Session, dossier_id: str) -> Dict[str, Any]:
        """Returns the 10-point activation checklist structure and current readiness state."""
        dossier = db.query(ProgramAuthorizationDossier).filter(ProgramAuthorizationDossier.id == dossier_id).first()
        if not dossier:
            raise ValueError(f"ProgramAuthorizationDossier {dossier_id} not found.")

        eval_res = cls.evaluate_dossier(dossier)
        return {
            "dossier_id": dossier.id,
            "organization_name": dossier.organization_name,
            "official_domain": dossier.official_domain,
            "program_name": dossier.program_name,
            "policy_url": dossier.policy_url,
            "in_scope_assets": dossier.in_scope_assets,
            "out_of_scope_assets": dossier.out_of_scope_assets,
            "permitted_testing_methods": dossier.permitted_testing_methods,
            "prohibited_activities": dossier.prohibited_activities,
            "rate_limit_spec": dossier.rate_limit_spec,
            "data_handling_restrictions": dossier.data_handling_restrictions,
            "reward_eligibility": dossier.reward_eligibility,
            "safe_harbor_conditions": dossier.safe_harbor_conditions,
            "safe_harbor_verified": dossier.safe_harbor_verified,
            "ambiguous_policy_wording": dossier.ambiguous_policy_wording,
            "current_status": dossier.authorization_status,
            "effective_status": eval_res["effective_status"],
            "activatable": (
                not eval_res["is_revoked"]
                and not eval_res["is_expired"]
                and not eval_res["ambiguous_policy_wording"]
                and eval_res["policy_ready_except_human_signoff"]
            ),
            "activation_criteria": [
                {"key": "policy_url_verified", "label": "1. Official policy verification", "description": "Official policy URL and RFC 9116 security.txt verified and accessible."},
                {"key": "exact_asset_confirmed", "label": "2. Exact asset confirmation", "description": "Specific asset confirmed within documented in-scope assets."},
                {"key": "permitted_methods_confirmed", "label": "3. Explicitly permitted test methods", "description": "Low-impact testing methods confirmed explicitly permitted by policy."},
                {"key": "scope_exclusions_acknowledged", "label": "4. Scope exclusions acknowledged", "description": "Out-of-scope assets and non-qualifying findings acknowledged."},
                {"key": "rate_limits_acknowledged", "label": "5. Rate limits acknowledged", "description": "Published rate limits and polite pacing (<= 1 req/sec) acknowledged."},
                {"key": "data_handling_acknowledged", "label": "6. Data handling restrictions acknowledged", "description": "Prohibition on customer data exfiltration, modification, or account access acknowledged."},
                {"key": "program_rules_acknowledged", "label": "7. Program-specific rules acknowledged", "description": "Program terms, non-disclosure obligations, and rules acknowledged."},
                {"key": "researcher_eligibility_confirmed", "label": "8. Researcher eligibility confirmed", "description": "Independent researcher eligibility and jurisdictional access confirmed."},
                {"key": "safe_harbor_reviewed", "label": "9. Safe-harbor review confirmed", "description": "Good-faith safe harbor protections reviewed and verified."},
                {"key": "operator_signature_confirmed", "label": "10. Human operator approval & signature", "description": "Explicit human operator approval with named signature and timestamp."},
            ],
            "existing_activation": json.loads(dossier.activation_checklist_json) if dossier.activation_checklist_json else None,
            "activated_asset": dossier.activated_asset,
            "activation_confirmed_at": dossier.activation_confirmed_at.isoformat() if dossier.activation_confirmed_at else None,
        }

    @classmethod
    def submit_activation_checklist(
        cls,
        db: Session,
        dossier_id: str,
        operator_name: str,
        target_asset: str,
        checklist_data: Dict[str, bool],
        notes: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Phase AA Workstream B: Evaluates and records the 10-point activation checklist
        for a specific program and target asset, transitioning to ACTIVE_TESTING_PERMITTED
        strictly when all 10 gates are explicitly confirmed by the human operator.
        """
        dossier = db.query(ProgramAuthorizationDossier).filter(ProgramAuthorizationDossier.id == dossier_id).first()
        if not dossier:
            raise ValueError(f"ProgramAuthorizationDossier {dossier_id} not found.")

        if dossier.ambiguous_policy_wording:
            raise ValueError(
                f"Cannot activate {dossier.official_domain}: policy wording is flagged as ambiguous. "
                "Retaining ADDITIONAL_PERMISSION_REQUIRED."
            )
        exp = cls._ensure_utc(dossier.expires_at)
        if exp is not None and datetime.now(timezone.utc) > exp:
            raise ValueError(f"Cannot activate {dossier.official_domain}: authorization has expired.")

        # Check all 10 activation points
        missing_keys = [k for k in cls.ACTIVATION_CRITERIA_KEYS if not checklist_data.get(k)]
        if missing_keys:
            raise ValueError(f"Activation rejected: missing confirmation for criteria: {missing_keys}")

        # Check asset is in scope
        target_asset_clean = (target_asset or "").strip().lower()
        if not target_asset_clean:
            raise ValueError("Exact in-scope asset must be specified for activation.")
        scope_str = (dossier.in_scope_assets or "").lower()
        domain_str = (dossier.official_domain or "").lower()
        if target_asset_clean not in scope_str and target_asset_clean != domain_str:
            raise ValueError(f"Target asset '{target_asset}' is not listed in program in-scope assets: '{dossier.in_scope_assets}'.")

        now = datetime.now(timezone.utc)
        dossier.human_operator_approved = True
        dossier.human_approved_by = operator_name.strip()
        dossier.human_approved_at = now
        dossier.activated_asset = target_asset_clean
        dossier.activation_confirmed_at = now
        dossier.activation_checklist_json = json.dumps(checklist_data)
        dossier.activation_notes = notes
        dossier.authorization_status = ProgramAuthorizationStatus.ACTIVE_TESTING_PERMITTED.value
        dossier.last_verified_at = now
        db.commit()
        db.refresh(dossier)
        return cls.evaluate_dossier(dossier)

    @classmethod
    def revalidate_program_policy(
        cls,
        db: Session,
        dossier_id: str,
        operator_actor: str = "human_operator",
        policy_text: Optional[str] = None,
        policy_url: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Phase AB Workstream A: Revalidates program policy, scope, and expiration before engagement.
        Detects policy changes by SHA-256 hash comparison, detects expired permissions,
        downgrades active permissions if policy altered, and appends an immutable audit log.
        """
        dossier = db.query(ProgramAuthorizationDossier).filter(ProgramAuthorizationDossier.id == dossier_id).first()
        if not dossier:
            raise ValueError(f"ProgramAuthorizationDossier {dossier_id} not found.")

        now = datetime.now(timezone.utc)
        url_to_verify = (policy_url or dossier.policy_url or "").strip()
        previous_hash = dossier.policy_sha256
        previous_status = dossier.authorization_status

        # If policy_text provided, calculate hash; otherwise maintain current hash or compute fallback
        current_hash = previous_hash
        if policy_text is not None:
            current_hash = hashlib.sha256(policy_text.encode("utf-8")).hexdigest()

        hash_matches = (previous_hash is None or current_hash is None or previous_hash == current_hash)
        policy_change_detected = not hash_matches

        # Check expiration against policy_valid_until and expires_at
        is_expired = False
        valid_until = cls._ensure_utc(dossier.policy_valid_until)
        general_exp = cls._ensure_utc(dossier.expires_at)
        if valid_until is not None and now > valid_until:
            is_expired = True
        elif general_exp is not None and now > general_exp:
            is_expired = True

        action = "POLICY_REVALIDATED_MATCH"
        notes = f"Policy revalidated at {now.isoformat()} by {operator_actor}."

        if policy_change_detected:
            action = "POLICY_CHANGE_DETECTED"
            notes = (
                f"Policy SHA-256 changed from {previous_hash} to {current_hash}. "
                "Active testing permissions revoked pending re-review."
            )
            dossier.policy_change_detected = True
            dossier.policy_sha256 = current_hash
            # Fail closed: revert active testing permission
            if dossier.authorization_status == ProgramAuthorizationStatus.ACTIVE_TESTING_PERMITTED.value:
                dossier.authorization_status = ProgramAuthorizationStatus.SCOPE_CONFIRMED.value
                dossier.human_operator_approved = False
        elif is_expired:
            action = "POLICY_EXPIRED"
            notes = f"Authorization expired as of {valid_until or general_exp}."
            dossier.authorization_status = ProgramAuthorizationStatus.AUTHORIZATION_EXPIRED.value
            dossier.human_operator_approved = False
        else:
            dossier.policy_change_detected = False

        dossier.policy_last_revalidated_at = now
        dossier.policy_revalidation_notes = notes
        dossier.last_verified_at = now

        # Append immutable audit log if linked to a registered target
        target_id_for_log = dossier.target_id
        if not target_id_for_log:
            from app.models.target import Target
            matching_target = db.query(Target).filter(Target.domain == dossier.official_domain).first()
            if matching_target:
                target_id_for_log = matching_target.id

        if target_id_for_log:
            audit_log = AuthorizationApprovalLog(
                target_id=target_id_for_log,
                actor=operator_actor,
                action=action,
                previous_status=previous_status,
                new_status=dossier.authorization_status,
                authorization_classification=dossier.authorization_type or "PUBLIC_VDP",
                scope_summary=dossier.in_scope_assets,
                policy_url=url_to_verify,
                policy_content_hash=current_hash,
                notes=notes,
                recorded_at=now,
            )
            db.add(audit_log)
        db.commit()
        db.refresh(dossier)

        eval_res = cls.evaluate_dossier(dossier)
        return {
            "dossier_id": dossier.id,
            "organization_name": dossier.organization_name,
            "official_domain": dossier.official_domain,
            "authorization_type": dossier.authorization_type,
            "policy_url": url_to_verify,
            "revalidated_at": now.isoformat(),
            "previous_hash": previous_hash,
            "current_hash": current_hash,
            "hash_matches": hash_matches,
            "policy_change_detected": policy_change_detected,
            "is_expired": is_expired,
            "previous_status": previous_status,
            "new_status": dossier.authorization_status,
            "effective_status": eval_res["effective_status"],
            "active_testing_permitted": eval_res["active_testing_permitted"],
            "notes": notes,
        }

    @classmethod
    def verify_engagement_eligibility(
        cls,
        db: Session,
        dossier_id: str,
        target_asset: str,
        requested_mode: str = "PASSIVE_ONLY",
    ) -> Dict[str, Any]:
        """
        Phase AB Workstream A & B Gate: Evaluates whether an engagement is legally and
        operationally authorized before execution begins.
        """
        dossier = db.query(ProgramAuthorizationDossier).filter(ProgramAuthorizationDossier.id == dossier_id).first()
        if not dossier:
            raise ValueError(f"ProgramAuthorizationDossier {dossier_id} not found.")

        eval_res = cls.evaluate_dossier(dossier)
        mode_upper = (requested_mode or "PASSIVE_ONLY").strip().upper()
        target_asset_clean = (target_asset or "").strip().lower()

        # 1. Expiration check
        if eval_res["is_expired"]:
            return {
                "permitted": False,
                "reason": "Authorization has expired.",
                "effective_status": eval_res["effective_status"],
            }

        # 2. Revocation check
        if eval_res["is_revoked"]:
            return {
                "permitted": False,
                "reason": "Authorization has been revoked.",
                "effective_status": eval_res["effective_status"],
            }

        # 3. Policy change check
        if dossier.policy_change_detected:
            return {
                "permitted": False,
                "reason": "Policy change detected; re-verification required before engagement.",
                "effective_status": eval_res["effective_status"],
            }

        # 4. Scope verification
        scope_str = (dossier.in_scope_assets or "").lower()
        domain_str = (dossier.official_domain or "").lower()
        in_scope = (target_asset_clean in scope_str) or (target_asset_clean == domain_str)
        if not in_scope:
            return {
                "permitted": False,
                "reason": f"Asset '{target_asset}' is not listed in program in-scope assets.",
                "effective_status": eval_res["effective_status"],
            }

        # 5. Active testing gate
        if mode_upper == "ACTIVE_AUTHORIZED":
            if not eval_res["active_testing_permitted"]:
                return {
                    "permitted": False,
                    "reason": (
                        f"Active testing not permitted: effective status is {eval_res['effective_status']}, "
                        f"missing criteria: {eval_res['missing_points']}."
                    ),
                    "effective_status": eval_res["effective_status"],
                }
            if not dossier.human_operator_approved:
                return {
                    "permitted": False,
                    "reason": "Active testing requires explicit human operator sign-off.",
                    "effective_status": eval_res["effective_status"],
                }

        return {
            "permitted": True,
            "dossier_id": dossier.id,
            "official_domain": dossier.official_domain,
            "target_asset": target_asset_clean,
            "mode": mode_upper,
            "authorization_type": dossier.authorization_type or "PUBLIC_VDP",
            "effective_status": eval_res["effective_status"],
        }



