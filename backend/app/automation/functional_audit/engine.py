"""Core Functional Audit Engine orchestrating crawling, static analysis, and browser inspection."""
import json
import logging
from datetime import datetime, timezone
from typing import List, Dict, Any, Optional
from sqlalchemy.orm import Session

from app.automation.functional_audit.models import (
    FunctionalAuditConfig,
    FunctionalFindingDraft,
    CrawledPage,
)
from app.automation.functional_audit.crawler import WebsiteCrawler
from app.automation.functional_audit.static_detectors import StaticFunctionalAnalyzer
from app.automation.functional_audit.playwright_inspector import PlaywrightInspector

from app.models import (
    Finding,
    FindingEvidence,
    AuditJob,
    Investigation,
    Target,
    ActivityHistory,
    ActivityAction,
)
from app.models.enums import (
    AuditType,
    FindingStatus,
    AuditJobStatus,
    InvestigationStatus,
)

logger = logging.getLogger(__name__)

# Severity mapping to standard CVSS approximation for functional audit issues
CVSS_FUNCTIONAL_SCORE_MAP = {
    "CRITICAL": 9.0,
    "HIGH": 7.5,
    "MEDIUM": 5.0,
    "LOW": 3.0,
    "INFO": 1.0,
}


class FunctionalAuditEngine:
    """End-to-end automated functional audit engine for web applications."""

    def __init__(self, db: Session, config: FunctionalAuditConfig):
        self.db = db
        self.config = config

    async def execute(self) -> Dict[str, Any]:
        """Execute full functional audit pipeline."""
        logger.info("Starting Website Functional Audit for %s", self.config.target_url)

        audit_job = None
        if self.config.audit_job_id:
            audit_job = self.db.query(AuditJob).filter(AuditJob.id == self.config.audit_job_id).first()
            if audit_job:
                audit_job.status = AuditJobStatus.RUNNING.value
                audit_job.started_at = datetime.now(timezone.utc)
                audit_job.progress_percent = 10
                self.db.commit()

        # Step 1: Bounded Async Crawler
        crawler = WebsiteCrawler(self.config)
        crawled_pages: List[CrawledPage] = await crawler.crawl()
        logger.info("Crawl completed: %d pages discovered", len(crawled_pages))

        if audit_job:
            audit_job.progress_percent = 40
            self.db.commit()

        # Step 2: Static DOM & HTTP Analysis (11 detection modules)
        static_analyzer = StaticFunctionalAnalyzer(crawled_pages, timeout=self.config.timeout_seconds)
        static_findings = await static_analyzer.run_all_checks()
        logger.info("Static analysis completed: %d findings drafted", len(static_findings))

        if audit_job:
            audit_job.progress_percent = 70
            self.db.commit()

        # Step 3: Headless Playwright Interactive Browser Checks (5 detection modules)
        browser_findings: List[FunctionalFindingDraft] = []
        if self.config.check_playwright and crawled_pages:
            urls_to_inspect = [p.url for p in crawled_pages if p.status_code == 200]
            if not urls_to_inspect:
                urls_to_inspect = [self.config.target_url]

            inspector = PlaywrightInspector(self.config)
            browser_findings = await inspector.inspect_pages(urls_to_inspect)
            logger.info("Playwright browser inspection completed: %d findings drafted", len(browser_findings))

        if audit_job:
            audit_job.progress_percent = 90
            self.db.commit()

        # Step 4: Deduplicate Findings by (Category, Affected URL, Title)
        all_drafts = static_findings + browser_findings
        deduped_drafts = self._deduplicate_drafts(all_drafts)

        # Step 5: Persist Standardized Findings and Evidence into SQLite DB
        created_findings = self._persist_findings(deduped_drafts, crawled_pages)

        # Step 6: Complete Audit Job and Investigation Status
        now_utc = datetime.now(timezone.utc)
        results_summary = {
            "target_url": self.config.target_url,
            "pages_crawled_count": len(crawled_pages),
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
                inv.summary = f"Functional audit finished: {len(created_findings)} issues identified across {len(crawled_pages)} crawled pages."
                self.db.commit()

        target = self.db.query(Target).filter(Target.id == self.config.target_id).first()
        if target:
            target.last_investigated_at = now_utc
            self.db.commit()

        # Activity Log
        log = ActivityHistory(
            target_id=self.config.target_id,
            action=ActivityAction.AUDIT_EXECUTE.value,
            entity_type="AuditJob",
            entity_id=audit_job.id if audit_job else self.config.target_id,
            details=json.dumps(results_summary),
        )
        self.db.add(log)
        self.db.commit()

        return {
            "success": True,
            "target_id": self.config.target_id,
            "pages_crawled": len(crawled_pages),
            "findings_count": len(created_findings),
            "findings": [
                {
                    "id": f.id,
                    "title": f.title,
                    "category": f.category,
                    "severity": f.severity,
                    "affected_url": f.affected_url,
                    "confidence_score": json.loads(f.raw_details or "{}").get("confidence_score", 1.0),
                }
                for f in created_findings
            ],
            "summary": results_summary,
        }

    def _deduplicate_drafts(self, drafts: List[FunctionalFindingDraft]) -> List[FunctionalFindingDraft]:
        """Filter duplicate finding drafts generated across crawling or inspector phases."""
        seen = set()
        unique = []
        for d in drafts:
            sig = (d.category.value, d.affected_url.lower(), d.title.lower())
            if sig not in seen:
                seen.add(sig)
                unique.append(d)
        return unique

    def _persist_findings(self, drafts: List[FunctionalFindingDraft], pages: List[CrawledPage]) -> List[Finding]:
        """Persist drafts to SQLite database adhering to standardized Finding and Evidence schema."""
        created_records: List[Finding] = []

        for d in drafts:
            raw_details_payload = {
                "detection_method": d.detection_method,
                "confidence_score": d.confidence_score,
                "engine": "ProofHuntX-FunctionalAudit",
                **d.raw_details,
            }

            finding = Finding(
                target_id=self.config.target_id,
                investigation_id=self.config.investigation_id,
                audit_job_id=self.config.audit_job_id,
                audit_type=AuditType.FUNCTIONAL.value,
                category=d.category.value,
                title=d.title,
                description=d.description,
                severity=d.severity,
                status=FindingStatus.CONFIRMED.value,
                affected_url=d.affected_url,
                component_selector=d.component_selector,
                cvss_score=CVSS_FUNCTIONAL_SCORE_MAP.get(d.severity, 5.0),
                reproduction_steps=d.reproduction_steps,
                remediation_guidance=d.remediation_guidance,
                raw_details=json.dumps(raw_details_payload),
            )
            self.db.add(finding)
            self.db.flush()

            # Attach evidence if provided
            evidence_type = d.evidence_type or "DOM"
            evidence = FindingEvidence(
                finding_id=finding.id,
                target_id=self.config.target_id,
                evidence_type=evidence_type,
                payload_data=d.evidence_payload or json.dumps(raw_details_payload),
                caption=d.evidence_caption or f"Detection evidence: {d.title}",
                content_type="application/json" if not d.evidence_payload else "text/html",
            )
            self.db.add(evidence)
            created_records.append(finding)

        self.db.commit()
        return created_records
