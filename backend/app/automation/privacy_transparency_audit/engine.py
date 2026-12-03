"""Privacy and Business Transparency Audit Engine Orchestrator."""
import json
import logging
from datetime import datetime, timezone
from typing import Dict, Any, List
import httpx
from sqlalchemy.orm import Session

from app.automation.privacy_transparency_audit.models import (
    PrivacyTransparencyAuditConfig,
    PrivacyTransparencyFindingDraft,
)
from app.automation.privacy_transparency_audit.detectors import PrivacyTransparencyDetector
from app.services.ssrf_protector import validate_url_safety, SSRFValidationError
from app.models import Finding, AuditJob, Investigation, Target
from app.models.enums import AuditType, FindingStatus, AuditJobStatus, InvestigationStatus

logger = logging.getLogger(__name__)


class PrivacyTransparencyAuditEngine:
    """Automated Privacy Policy, Legal Compliance & Business Transparency Audit Engine."""

    def __init__(self, db: Session, config: PrivacyTransparencyAuditConfig):
        self.db = db
        self.config = config

    async def execute(self) -> Dict[str, Any]:
        logger.info("Starting Privacy & Transparency Audit for %s", self.config.target_url)

        audit_job = None
        if self.config.audit_job_id:
            audit_job = self.db.query(AuditJob).filter(AuditJob.id == self.config.audit_job_id).first()
            if audit_job:
                audit_job.status = AuditJobStatus.RUNNING.value
                audit_job.started_at = datetime.now(timezone.utc)
                audit_job.progress_percent = 25
                self.db.commit()

        # SSRF safety
        if not self.config.allow_private_ips:
            try:
                validate_url_safety(self.config.target_url)
            except SSRFValidationError as e:
                if audit_job:
                    audit_job.status = AuditJobStatus.FAILED.value
                    self.db.commit()
                return {"error": str(e), "findings_count": 0}

        # Fetch HTML
        html_content = ""
        try:
            async with httpx.AsyncClient(
                verify=False,
                timeout=self.config.timeout_seconds,
                follow_redirects=True,
                headers={"User-Agent": "ProofHuntX-AuditEngine/1.0 (Privacy-Auditor)"},
            ) as client:
                resp = await client.get(self.config.target_url)
                html_content = resp.text
        except Exception as ex:
            logger.error("Failed to connect for Privacy audit: %s", str(ex))
            if audit_job:
                audit_job.status = AuditJobStatus.FAILED.value
                self.db.commit()
            return {"error": f"Failed to connect to target: {str(ex)}", "findings_count": 0}

        if audit_job:
            audit_job.progress_percent = 60
            self.db.commit()

        # Run Detectors
        detector = PrivacyTransparencyDetector(self.config.target_url, html_content)
        drafts: List[PrivacyTransparencyFindingDraft] = detector.run_all()

        # Persist findings
        created_findings = []
        for draft in drafts:
            f = Finding(
                target_id=self.config.target_id,
                investigation_id=self.config.investigation_id,
                audit_job_id=self.config.audit_job_id,
                audit_type=AuditType.PRIVACY_TRANSPARENCY.value,
                category=draft.category.value,
                title=draft.title,
                description=draft.description,
                severity=draft.severity,
                status=FindingStatus.CONFIRMED.value,
                affected_url=draft.affected_url,
                component_selector=draft.component_selector,
                remediation_guidance=draft.remediation_guidance,
                impact_analysis=draft.impact_analysis,
                raw_details=json.dumps(draft.raw_details),
            )
            self.db.add(f)
            created_findings.append(f)

        self.db.commit()

        now_utc = datetime.now(timezone.utc)
        results_summary = {
            "target_url": self.config.target_url,
            "findings_detected_count": len(created_findings),
            "categories_detected": list({f.category for f in created_findings}),
            "execution_completed_at": now_utc.isoformat(),
        }

        if audit_job:
            audit_job.status = AuditJobStatus.COMPLETED.value
            audit_job.progress_percent = 100
            audit_job.completed_at = now_utc
            audit_job.results_summary = json.dumps(results_summary)
            self.db.commit()

        if self.config.investigation_id:
            inv = self.db.query(Investigation).filter(Investigation.id == self.config.investigation_id).first()
            if inv:
                inv.status = InvestigationStatus.COMPLETED.value
                inv.completed_at = now_utc
                self.db.commit()

        target = self.db.query(Target).filter(Target.id == self.config.target_id).first()
        if target:
            target.last_investigated_at = now_utc
            self.db.commit()

        return {
            "success": True,
            "target_id": self.config.target_id,
            "findings_count": len(created_findings),
            "findings": [
                {
                    "id": f.id,
                    "title": f.title,
                    "category": f.category,
                    "severity": f.severity,
                    "affected_url": f.affected_url,
                }
                for f in created_findings
            ],
            "summary": results_summary,
        }

