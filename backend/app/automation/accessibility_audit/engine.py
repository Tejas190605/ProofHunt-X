"""Accessibility Audit Engine Orchestrator."""
import json
import logging
from datetime import datetime, timezone
from typing import Dict, Any, List
import httpx
from sqlalchemy.orm import Session

from app.automation.accessibility_audit.models import (
    AccessibilityAuditConfig,
    AccessibilityFindingDraft,
)
from app.automation.accessibility_audit.static_detectors import AccessibilityDetector
from app.services.ssrf_protector import validate_url_safety, SSRFValidationError
from app.models import Finding, AuditJob, Investigation, Target
from app.models.enums import AuditType, FindingStatus, AuditJobStatus, InvestigationStatus

logger = logging.getLogger(__name__)

CVSS_SCORE_MAP = {
    "CRITICAL": 9.0,
    "HIGH": 7.5,
    "MEDIUM": 5.0,
    "LOW": 3.0,
    "INFO": 1.0,
}


class AccessibilityAuditEngine:
    """Automated WCAG 2.1 Accessibility Audit Engine."""

    def __init__(self, db: Session, config: AccessibilityAuditConfig):
        self.db = db
        self.config = config

    async def execute(self) -> Dict[str, Any]:
        """Runs the accessibility audit against target URLs and persists findings."""
        logger.info("Starting Accessibility Audit for %s", self.config.target_url)

        audit_job = None
        if self.config.audit_job_id:
            audit_job = self.db.query(AuditJob).filter(AuditJob.id == self.config.audit_job_id).first()
            if audit_job:
                audit_job.status = AuditJobStatus.RUNNING.value
                audit_job.started_at = datetime.now(timezone.utc)
                audit_job.progress_percent = 20
                self.db.commit()

        # SSRF safety validation
        if not self.config.allow_private_ips:
            try:
                validate_url_safety(self.config.target_url)
            except SSRFValidationError as e:
                if audit_job:
                    audit_job.status = AuditJobStatus.FAILED.value
                    self.db.commit()
                return {"error": str(e), "findings_count": 0}

        # Fetch HTML content
        html_content = ""
        try:
            async with httpx.AsyncClient(
                verify=False,
                timeout=self.config.timeout_seconds,
                follow_redirects=True,
                headers={"User-Agent": "ProofHuntX-AuditEngine/1.0 (WCAG-Accessibility-Scanner)"},
            ) as client:
                resp = await client.get(self.config.target_url)
                html_content = resp.text
        except Exception as ex:
            logger.error("Failed to fetch target URL for accessibility audit: %s", str(ex))
            if audit_job:
                audit_job.status = AuditJobStatus.FAILED.value
                self.db.commit()
            return {"error": f"Failed to connect: {str(ex)}", "findings_count": 0}

        if audit_job:
            audit_job.progress_percent = 60
            self.db.commit()

        # Run accessibility detectors
        detector = AccessibilityDetector(html_content, self.config.target_url)
        drafts: List[AccessibilityFindingDraft] = detector.run_all_checks()

        # Persist findings to database
        saved_findings = []
        for draft in drafts:
            cvss = CVSS_SCORE_MAP.get(draft.severity, 5.0)
            finding = Finding(
                target_id=self.config.target_id,
                investigation_id=self.config.investigation_id,
                audit_job_id=self.config.audit_job_id,
                audit_type=AuditType.ACCESSIBILITY.value,
                category=draft.category,
                title=draft.title,
                description=draft.description,
                severity=draft.severity,
                status=FindingStatus.CONFIRMED.value,
                affected_url=draft.affected_url,
                component_selector=draft.component_selector,
                cvss_score=cvss,
                reproduction_steps=json.dumps(draft.reproduction_steps),
                remediation_guidance=draft.remediation_guidance,
                impact_analysis=draft.impact_analysis,
                raw_details=json.dumps(draft.raw_details),
            )
            self.db.add(finding)
            saved_findings.append(finding)

        self.db.commit()

        if audit_job:
            audit_job.status = AuditJobStatus.COMPLETED.value
            audit_job.progress_percent = 100
            audit_job.completed_at = datetime.now(timezone.utc)
            self.db.commit()

        if self.config.investigation_id:
            inv = self.db.query(Investigation).filter(Investigation.id == self.config.investigation_id).first()
            if inv:
                inv.status = InvestigationStatus.COMPLETED.value
                self.db.commit()

        return {
            "status": "COMPLETED",
            "findings_count": len(saved_findings),
            "target_url": self.config.target_url,
            "findings": [f.title for f in saved_findings],
        }

