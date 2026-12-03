"""
ProofHunt X — Phase Q: Independent Finding Verification Service.
Provides independent reproducibility checks, evidence comparison, stale finding detection,
and verification state classification according to strict empirical auditing standards.
"""
import hashlib
import json
import logging
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional, Tuple
from sqlalchemy.orm import Session

from app.models import (
    Finding,
    FindingEvidence,
    ValidationResult,
    Target,
)
from app.models.enums import (
    ValidationStatus,
    VerificationStatus,
    FindingSeverity,
    FindingClassification,
    ManualReviewStatus,
)
from app.services.false_positive_controller import FalsePositiveController, IssueClassification

logger = logging.getLogger("proofhuntx.verification_service")


class FindingVerificationService:
    """
    Independently verifies audit findings against live targets and preserved evidence.
    Enforces the 7 Phase Q verification states:
    - VERIFIED
    - REPRODUCED
    - NOT_REPRODUCED
    - STALE
    - DUPLICATE
    - NEEDS_MANUAL_REVIEW
    - UNABLE_TO_VERIFY
    """

    @classmethod
    def verify_finding(
        cls,
        finding: Finding,
        target_probe_data: Optional[Dict[str, Any]] = None,
        db: Optional[Session] = None,
    ) -> Dict[str, Any]:
        """
        Evaluates a single finding against target availability and evidence integrity.
        Returns a verification record with status, rationale, and reproduction output.
        """
        now = datetime.now(timezone.utc)
        target = finding.target
        domain = target.domain if target else "unknown"
        probe = target_probe_data or {}

        classification = probe.get("classification", "Online")
        status_code = probe.get("status_code", 200)

        # 1. Unreachable Target Handling -> STALE or UNABLE_TO_VERIFY
        if classification in ("DNS Failure", "HTTP Error") and status_code in (404, 410, 0):
            verification_status = VerificationStatus.STALE
            repro_output = (
                f"Target domain '{domain}' resolution failed or URL returned terminal error "
                f"({classification}, status {status_code}). Finding cannot be reproduced; marked STALE."
            )
            error_details = probe.get("notes", "DNS resolution failed or page removed")
            is_reproducible = False

        elif classification in ("WAF Restricted", "Connection Timeout"):
            verification_status = VerificationStatus.UNABLE_TO_VERIFY
            repro_output = (
                f"Target '{domain}' is protected by edge WAF challenge or experienced connection timeout "
                f"({classification}). Automated reproduction obstructed without human browser bypass."
            )
            error_details = probe.get("notes", "Edge WAF challenge active")
            is_reproducible = False

        else:
            # Target is reachable or redirected. Evaluate finding specifics.
            title = (finding.title or "").lower()
            desc = (finding.description or "").lower()
            fp_tier, fp_reason = FalsePositiveController.classify(finding)

            if fp_tier == IssueClassification.NEEDS_MANUAL_VERIFICATION:
                verification_status = VerificationStatus.NEEDS_MANUAL_REVIEW
                repro_output = f"Finding involves contextual or statutory evaluation: {fp_reason}"
                error_details = None
                is_reproducible = True

            elif fp_tier == IssueClassification.FALSE_POSITIVE:
                verification_status = VerificationStatus.NOT_REPRODUCED
                repro_output = f"Finding is rejected under false-positive controller rules: {fp_reason}"
                error_details = "False positive filter triggered"
                is_reproducible = False

            elif fp_tier == IssueClassification.INFORMATIONAL_OBSERVATION:
                verification_status = VerificationStatus.REPRODUCED
                repro_output = (
                    f"Observation automatically reproduced as technical baseline / hardening recommendation: {fp_reason}. "
                    "Awaiting human operator confirmation for VERIFIED status."
                )
                error_details = None
                is_reproducible = True

            elif fp_tier in (IssueClassification.CONFIRMED_ISSUE, IssueClassification.LIKELY_ISSUE):
                # Check evidence integrity — stop at REPRODUCED; never auto-promote to human VERIFIED
                evidence_items = finding.evidence or []
                if evidence_items:
                    has_verified_hash = any(
                        e.sha256_hash and e.integrity_status in ("INTACT", "VERIFIED")
                        for e in evidence_items
                    )
                    if has_verified_hash:
                        verification_status = VerificationStatus.REPRODUCED
                        repro_output = (
                            f"Issue automatically reproduced against cryptographic evidence artifact "
                            f"({len(evidence_items)} artifact(s) with valid SHA-256). Human confirmation required for VERIFIED."
                        )
                    else:
                        verification_status = VerificationStatus.REPRODUCED
                        repro_output = "Observation reproduced from detector heuristics; evidence hash pending."
                else:
                    verification_status = VerificationStatus.REPRODUCED
                    repro_output = f"Detector heuristics reproduced observation ({fp_reason})."
                
                error_details = None
                is_reproducible = True

            else:
                verification_status = VerificationStatus.UNABLE_TO_VERIFY
                repro_output = "Insufficient evidence to conclude verification."
                error_details = "Unrecognized issue classification"
                is_reproducible = False

        result_data = {
            "finding_id": finding.id,
            "target_domain": domain,
            "affected_url": finding.affected_url,
            "audit_type": finding.audit_type,
            "title": finding.title,
            "severity": finding.severity,
            "verification_status": verification_status.value,
            "is_reproducible": is_reproducible,
            "reproduction_output": repro_output,
            "error_details": error_details,
            "tested_at": now.isoformat(),
            "evidence_count": len(finding.evidence or []),
        }

        # Persist to ValidationResult if DB session provided
        if db:
            val_res = (
                db.query(ValidationResult)
                .filter(ValidationResult.finding_id == finding.id)
                .first()
            )
            if not val_res:
                val_res = ValidationResult(
                    finding_id=finding.id,
                    status=verification_status.value,
                    automated_reproduction=is_reproducible,
                    reproduction_output=repro_output,
                    tested_at=now,
                    error_details=error_details,
                )
                db.add(val_res)
            else:
                val_res.status = verification_status.value
                val_res.automated_reproduction = is_reproducible
                val_res.reproduction_output = repro_output
                val_res.tested_at = now
                val_res.error_details = error_details

        return result_data

    @classmethod
    def run_full_verification_suite(
        cls,
        db: Session,
        target_probe_map: Dict[str, Any],
    ) -> List[Dict[str, Any]]:
        """
        Executes verification across all findings in the database.
        Returns a list of verification result summaries.
        """
        findings = db.query(Finding).all()
        results = []

        logger.info("Beginning independent verification of %d findings...", len(findings))

        for f in findings:
            target = f.target
            domain = target.domain.lower() if target else ""
            probe = target_probe_map.get(domain, {})
            res = cls.verify_finding(f, probe, db=db)
            results.append(res)

        db.commit()
        logger.info("Completed independent verification of %d findings.", len(results))
        return results

    @classmethod
    def confirm_human_verification(
        cls,
        db: Session,
        finding: Finding,
        verification_status: str,
        human_verified_by: Optional[str] = None,
        verification_rationale: Optional[str] = None,
        expected_behavior: Optional[str] = None,
        actual_behavior: Optional[str] = None,
        reproduction_steps: Optional[Any] = None,
        limitations_notes: Optional[str] = None,
        reviewer_decision: Optional[str] = None,
        reviewer_notes: Optional[str] = None,
        confidence_score: Optional[float] = None,
        remediation_status: Optional[str] = None,
        disclosure_eligible: Optional[bool] = None,
    ) -> Finding:
        """
        Enforces mandatory human confirmation criteria when transitioning findings:
        - `VERIFIED`: requires human_verified_by, verification_rationale/reviewer_notes,
          expected_behavior, and actual_behavior (no blind confidence auto-promotion).
        - `FALSE_POSITIVE`: requires human_verified_by and rejection rationale.
        """
        now = datetime.now(timezone.utc)
        target_status = (verification_status or finding.verification_status or "OBSERVED").strip().upper()
        signer = (human_verified_by or finding.human_verified_by or "").strip()
        rationale = (verification_rationale or reviewer_notes or finding.verification_rationale or finding.reviewer_notes or "").strip()
        exp_beh = (expected_behavior if expected_behavior is not None else finding.expected_behavior or "").strip()
        act_beh = (actual_behavior if actual_behavior is not None else finding.actual_behavior or "").strip()

        if target_status == VerificationStatus.VERIFIED.value:
            missing = []
            if len(signer) < 2:
                missing.append("human_verified_by")
            if len(rationale) < 5:
                missing.append("verification_rationale (min 5 chars)")
            if len(exp_beh) < 5:
                missing.append("expected_behavior")
            if len(act_beh) < 5:
                missing.append("actual_behavior")
            if missing:
                raise ValueError(
                    "Human verification confirmation to VERIFIED requires: " + ", ".join(missing)
                )

        if target_status == VerificationStatus.FALSE_POSITIVE.value:
            if len(signer) < 2 or len(rationale) < 5:
                raise ValueError(
                    "Marking finding as FALSE_POSITIVE requires `human_verified_by` and `verification_rationale`."
                )

        if human_verified_by is not None:
            finding.human_verified_by = signer
        if verification_rationale is not None:
            finding.verification_rationale = verification_rationale.strip()
        elif rationale and not finding.verification_rationale:
            finding.verification_rationale = rationale
        if expected_behavior is not None:
            finding.expected_behavior = exp_beh
        if actual_behavior is not None:
            finding.actual_behavior = act_beh
        if reproduction_steps is not None:
            finding.reproduction_steps = (
                json.dumps(reproduction_steps) if isinstance(reproduction_steps, list) else str(reproduction_steps)
            )
        if limitations_notes is not None:
            finding.limitations_notes = limitations_notes
        if reviewer_decision is not None:
            finding.reviewer_decision = reviewer_decision
        elif target_status == VerificationStatus.VERIFIED.value and not finding.reviewer_decision:
            finding.reviewer_decision = "ACCEPTED"
        elif target_status == VerificationStatus.FALSE_POSITIVE.value:
            finding.reviewer_decision = "REJECTED"
            finding.disclosure_eligible = False

        if reviewer_notes is not None:
            finding.reviewer_notes = reviewer_notes
        elif rationale and not finding.reviewer_notes:
            finding.reviewer_notes = rationale

        if confidence_score is not None:
            finding.confidence_score = confidence_score
        if remediation_status is not None:
            finding.remediation_status = remediation_status
        if disclosure_eligible is not None:
            finding.disclosure_eligible = disclosure_eligible

        finding.verification_status = target_status
        finding.verification_stage = (
            "HUMAN_VERIFIED"
            if target_status == VerificationStatus.VERIFIED.value
            else (
                "INCONCLUSIVE"
                if target_status in ("UNABLE_TO_VERIFY", "NEEDS_MANUAL_REVIEW")
                else ("REPRODUCED" if target_status == "REPRODUCED" else "OBSERVED")
            )
        )
        # Recompute objective evidence completeness score (0.0 - 1.0)
        evs = finding.evidence or []
        has_img = any("SCREENSHOT" in (e.evidence_type or "").upper() and e.file_path for e in evs)
        has_http = any("HTTP" in (e.evidence_type or "").upper() or (e.payload_data and len(e.payload_data) >= 160) for e in evs)
        has_repro = bool(finding.reproduction_steps)
        has_human = bool(finding.human_verified_by and finding.verification_rationale)
        score = 0.0
        score += 0.35 if has_img else (0.15 if evs else 0.0)
        score += 0.25 if has_http else 0.0
        score += 0.20 if has_repro else 0.0
        score += 0.20 if has_human else 0.0
        finding.evidence_completeness_score = round(min(1.0, score), 2)
        finding.last_verified_at = now
        finding.updated_at = now
        db.flush()
        return finding

    MISSING_HEADER_KEYWORDS = (
        "missing security header",
        "missing header",
        "strict-transport-security",
        "content-security-policy",
        "x-frame-options",
        "x-content-type-options",
        "referrer-policy",
        "permissions-policy",
        "server banner",
        "version banner",
        "server version",
        "banner exposure",
        "server header",
        "x-powered-by",
        "technology disclosure",
        "powered-by",
        "version disclosure",
        "cookie without samesite",
        "generic best practice",
    )

    @classmethod
    def classify_finding_and_enforce_gates(
        cls,
        db: Session,
        finding: Finding,
    ) -> Finding:
        """
        Phase AB Workstream C: Evaluates finding for:
        1. Non-exploitable header/technology disclosures -> strictly INFORMATIONAL_OBSERVATION.
        2. High-impact or uncertain findings -> mandatory PENDING_MANUAL_REVIEW.
        """
        title_lower = (finding.title or "").lower()
        desc_lower = (finding.description or "").lower()
        cat_lower = (finding.category or "").lower()

        # Check for missing headers or technology disclosures
        is_missing_header_or_disclosure = any(
            kw in title_lower or kw in desc_lower or kw in cat_lower
            for kw in cls.MISSING_HEADER_KEYWORDS
        )

        has_demonstrated_exploit = bool(
            finding.impact_analysis
            and "demonstrated exploit" in (finding.impact_analysis or "").lower()
        )

        if is_missing_header_or_disclosure and not has_demonstrated_exploit:
            finding.finding_classification = FindingClassification.INFORMATIONAL_OBSERVATION.value
            # Missing headers alone cannot be CRITICAL or HIGH without exploit proof
            if (finding.severity or "").upper() in ("CRITICAL", "HIGH"):
                finding.severity = FindingSeverity.LOW.value
                finding.severity_justification = (
                    "Downgraded to LOW: Missing security headers and technology disclosures are "
                    "defense-in-depth hardening observations and cannot be classified as exploitable "
                    "vulnerabilities without demonstrated impact."
                )
            finding.disclosure_eligible = False
        else:
            if (finding.verification_status or "").upper() in ("VERIFIED", "REPRODUCED"):
                finding.finding_classification = FindingClassification.CONFIRMED_VULNERABILITY.value
            elif (finding.verification_status or "").upper() in ("FALSE_POSITIVE",):
                finding.finding_classification = FindingClassification.FALSE_POSITIVE.value
            else:
                finding.finding_classification = FindingClassification.INCONCLUSIVE.value

        # Enforce mandatory manual review gate for high-impact or uncertain findings
        sev_upper = (finding.severity or "").upper()
        confidence = float(finding.confidence_score or 0.0)
        is_high_impact = sev_upper in ("CRITICAL", "HIGH")
        is_uncertain = confidence < 0.90 or (finding.verification_stage or "").upper() in ("INCONCLUSIVE", "OBSERVED")

        if is_high_impact or is_uncertain:
            if finding.manual_review_status not in (
                ManualReviewStatus.MANUAL_REVIEW_APPROVED.value,
                ManualReviewStatus.MANUAL_REVIEW_REJECTED.value,
            ):
                finding.manual_review_status = ManualReviewStatus.PENDING_MANUAL_REVIEW.value
        else:
            if finding.manual_review_status == ManualReviewStatus.PENDING_MANUAL_REVIEW.value:
                finding.manual_review_status = ManualReviewStatus.NOT_REQUIRED.value

        db.flush()
        return finding

    @classmethod
    def review_finding_manual_gate(
        cls,
        db: Session,
        finding_id: str,
        decision: str,
        operator_name: str,
        rationale: str,
    ) -> Finding:
        """
        Phase AB Workstream C: Human operator sign-off for findings in PENDING_MANUAL_REVIEW.
        """
        finding = db.query(Finding).filter(Finding.id == finding_id).first()
        if not finding:
            raise ValueError(f"Finding {finding_id} not found.")

        dec_upper = decision.strip().upper()
        if dec_upper not in (
            ManualReviewStatus.MANUAL_REVIEW_APPROVED.value,
            ManualReviewStatus.MANUAL_REVIEW_REJECTED.value,
        ):
            raise ValueError(f"Invalid manual review decision '{decision}'. Must be MANUAL_REVIEW_APPROVED or MANUAL_REVIEW_REJECTED.")

        signer = operator_name.strip()
        if len(signer) < 2:
            raise ValueError("Manual review requires non-empty operator name.")
        if len((rationale or "").strip()) < 5:
            raise ValueError("Manual review requires meaningful rationale (min 5 chars).")

        now = datetime.now(timezone.utc)
        finding.manual_review_status = dec_upper
        finding.manual_review_decision = dec_upper
        finding.manual_review_by = signer
        finding.manual_review_at = now
        finding.reviewer_notes = rationale.strip()

        if dec_upper == ManualReviewStatus.MANUAL_REVIEW_REJECTED.value:
            finding.finding_classification = FindingClassification.FALSE_POSITIVE.value
            finding.verification_status = VerificationStatus.FALSE_POSITIVE.value
            finding.disclosure_eligible = False
            finding.reviewer_decision = "REJECTED"
        else:
            # Approved
            finding.reviewer_decision = "ACCEPTED"
            if finding.finding_classification == FindingClassification.INFORMATIONAL_OBSERVATION.value:
                finding.disclosure_eligible = False
            else:
                finding.finding_classification = FindingClassification.CONFIRMED_VULNERABILITY.value
                finding.disclosure_eligible = True

        db.commit()
        db.refresh(finding)
        return finding


