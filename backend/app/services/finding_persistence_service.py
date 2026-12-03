"""
ProofHunt X — Phase R: Finding Persistence & Deduplication Service.
Ensures transaction safety, immutable execution identifiers, and prevents
duplicate findings on repeated audit runs by tracking first_detected_at vs last_observed_at.
"""
import uuid
import logging
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional, Tuple
from sqlalchemy.orm import Session
from sqlalchemy.exc import SQLAlchemyError

from app.models import Finding, AuditJob
from app.models.enums import FindingSeverity, FindingStatus, VerificationStatus

logger = logging.getLogger("proofhuntx.finding_persistence")


class FindingPersistenceService:
    """
    Centralized repository service for persisting audit findings with:
    - Deduplication against existing findings on the target.
    - Immutable execution ID tagging.
    - Transaction safety and automatic rollback.
    """

    @classmethod
    def generate_execution_id(cls, prefix: str = "EXEC") -> str:
        """Generates an immutable execution ID for an audit run."""
        now_str = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        return f"{prefix}-{now_str}-{str(uuid.uuid4())[:8].upper()}"

    @classmethod
    def save_or_update_finding(
        cls,
        db: Session,
        target_id: str,
        audit_type: str,
        category: str,
        title: str,
        description: str,
        severity: str,
        affected_url: str,
        component_selector: Optional[str] = None,
        cvss_score: Optional[float] = None,
        cvss_vector: Optional[str] = None,
        reproduction_steps: Optional[str] = None,
        remediation_guidance: Optional[str] = None,
        impact_analysis: Optional[str] = None,
        raw_details: Optional[str] = None,
        audit_job_id: Optional[str] = None,
        investigation_id: Optional[str] = None,
        execution_id: Optional[str] = None,
        confidence_score: Optional[float] = None,
    ) -> Tuple[Finding, bool]:
        """
        Saves a new finding or updates an existing finding if matching signature is found.
        Signature: (target_id, audit_type, affected_url, title).
        Returns: (finding_instance, is_created_bool).
        """
        now = datetime.now(timezone.utc)
        exec_id = execution_id or str(uuid.uuid4())

        # Normalize strings for comparison
        norm_title = (title or "").strip()
        norm_url = (affected_url or "").strip()

        existing = (
            db.query(Finding)
            .filter(
                Finding.target_id == target_id,
                Finding.audit_type == audit_type,
                Finding.affected_url == norm_url,
                Finding.title == norm_title,
            )
            .first()
        )

        if existing:
            # Update observation timestamps and latest execution context
            existing.last_observed_at = now
            existing.updated_at = now
            existing.execution_id = exec_id
            if audit_job_id:
                existing.audit_job_id = audit_job_id
            if investigation_id:
                existing.investigation_id = investigation_id
            if description:
                existing.description = description
            if reproduction_steps:
                existing.reproduction_steps = reproduction_steps
            if remediation_guidance:
                existing.remediation_guidance = remediation_guidance
            if raw_details:
                existing.raw_details = raw_details
            if confidence_score is not None:
                existing.confidence_score = confidence_score

            # If previously STALE or NOT_REPRODUCED, re-mark as REPRODUCED
            if existing.verification_status in (VerificationStatus.STALE.value, VerificationStatus.NOT_REPRODUCED.value):
                existing.verification_status = VerificationStatus.REPRODUCED.value

            logger.info("Updated existing finding %s (observed again)", existing.id)
            return existing, False

        # Create new finding
        new_finding = Finding(
            target_id=target_id,
            audit_job_id=audit_job_id,
            investigation_id=investigation_id,
            audit_type=audit_type,
            category=category,
            title=norm_title,
            description=description,
            severity=severity or FindingSeverity.MEDIUM.value,
            status=FindingStatus.DRAFT.value,
            affected_url=norm_url,
            component_selector=component_selector,
            cvss_score=cvss_score,
            cvss_vector=cvss_vector,
            reproduction_steps=reproduction_steps,
            remediation_guidance=remediation_guidance,
            impact_analysis=impact_analysis,
            raw_details=raw_details,
            execution_id=exec_id,
            first_detected_at=now,
            last_observed_at=now,
            verification_status=VerificationStatus.UNTESTED.value,
            verification_method="STATIC_HTTP",
            confidence_score=confidence_score if confidence_score is not None else 0.70,
            reviewer_decision="PENDING",
            remediation_status="OPEN",
            disclosure_eligible=False,
        )
        db.add(new_finding)
        db.flush()
        logger.info("Created new finding %s for target %s", new_finding.id, target_id)
        return new_finding, True

    @classmethod
    def save_batch_findings_safely(
        cls,
        db: Session,
        findings_data: List[Dict[str, Any]],
        execution_id: Optional[str] = None,
    ) -> List[Finding]:
        """
        Persists a batch of findings with atomic transaction safety and rollback.
        """
        exec_id = execution_id or str(uuid.uuid4())
        persisted = []
        try:
            for item in findings_data:
                finding, _ = cls.save_or_update_finding(
                    db=db,
                    target_id=item["target_id"],
                    audit_type=item["audit_type"],
                    category=item.get("category", "GENERAL"),
                    title=item["title"],
                    description=item.get("description", ""),
                    severity=item.get("severity", FindingSeverity.MEDIUM.value),
                    affected_url=item["affected_url"],
                    component_selector=item.get("component_selector"),
                    cvss_score=item.get("cvss_score"),
                    cvss_vector=item.get("cvss_vector"),
                    reproduction_steps=item.get("reproduction_steps"),
                    remediation_guidance=item.get("remediation_guidance"),
                    impact_analysis=item.get("impact_analysis"),
                    raw_details=item.get("raw_details"),
                    audit_job_id=item.get("audit_job_id"),
                    investigation_id=item.get("investigation_id"),
                    execution_id=exec_id,
                )
                persisted.append(finding)
            db.commit()
            return persisted
        except SQLAlchemyError as ex:
            db.rollback()
            logger.error("Database transaction failed during findings persistence: %s", ex)
            raise
