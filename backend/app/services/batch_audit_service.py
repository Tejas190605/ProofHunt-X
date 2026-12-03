"""Batch Auditing and Multi-Website Orchestration Service."""
import asyncio
import json
import logging
import time
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional, Set
from sqlalchemy.orm import Session

from app.database import SessionLocal
from app.models import (
    BatchAuditJob,
    BatchAuditItem,
    Target,
    Investigation,
    AuditJob,
    Finding,
)
from app.models.enums import (
    BatchJobStatus,
    BatchItemStatus,
    AuditType,
    AuditJobStatus,
    InvestigationStatus,
)
from app.automation.functional_audit import FunctionalAuditEngine, FunctionalAuditConfig
from app.automation.security_audit import SecurityAuditEngine, SecurityAuditConfig
from app.automation.seo_audit import SEOAuditEngine, SEOAuditConfig
from app.automation.performance_audit import PerformanceAuditEngine, PerformanceAuditConfig
from app.automation.accessibility_audit import AccessibilityAuditEngine, AccessibilityAuditConfig
from app.automation.ui_ux_audit import UIUXAuditEngine, UIUXAuditConfig
from app.automation.content_quality_audit import ContentQualityAuditEngine, ContentQualityAuditConfig
from app.automation.misinformation_audit import MisinformationAuditEngine, MisinformationAuditConfig
from app.automation.mobile_compatibility_audit import MobileCompatibilityAuditEngine, MobileCompatibilityAuditConfig
from app.automation.tech_intelligence_audit import TechIntelligenceAuditEngine, TechIntelligenceAuditConfig
from app.automation.privacy_transparency_audit import PrivacyTransparencyAuditEngine, PrivacyTransparencyAuditConfig
from app.automation.business_quality_audit import BusinessQualityAuditEngine, BusinessQualityAuditConfig

logger = logging.getLogger(__name__)

# Global registry of active background tasks and domain rate limit trackers
_active_batch_tasks: Dict[str, asyncio.Task] = {}
_domain_last_request: Dict[str, float] = {}
_paused_jobs: Set[str] = set()
_cancelled_jobs: Set[str] = set()


class BatchAuditService:
    """Manages creation, execution, rate limiting, and lifecycle of batch audit jobs."""

    @staticmethod
    def create_batch_job(
        db: Session,
        name: Optional[str],
        target_ids: List[str],
        engine_types: List[AuditType],
        concurrency: int = 3,
        rate_limit_delay_seconds: float = 1.0,
        allow_private_ips: bool = False,
    ) -> BatchAuditJob:
        """Create a new persistent batch audit run and queue items for each target."""
        # Validate targets
        targets = db.query(Target).filter(Target.id.in_(target_ids)).all()
        if not targets:
            raise ValueError("None of the specified target IDs exist in the database.")

        valid_target_ids = [t.id for t in targets]
        engines_json = json.dumps([e.value for e in engine_types])
        config_json = json.dumps({
            "concurrency": concurrency,
            "rate_limit_delay_seconds": rate_limit_delay_seconds,
            "allow_private_ips": allow_private_ips,
        })

        job_name = name or f"Batch Audit — {len(valid_target_ids)} targets ({datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M')})"

        batch_job = BatchAuditJob(
            name=job_name,
            status=BatchJobStatus.QUEUED.value,
            total_targets=len(valid_target_ids),
            completed_targets=0,
            failed_targets=0,
            total_findings=0,
            engine_types=engines_json,
            configuration=config_json,
        )
        db.add(batch_job)
        db.flush()

        for tid in valid_target_ids:
            item = BatchAuditItem(
                batch_job_id=batch_job.id,
                target_id=tid,
                status=BatchItemStatus.QUEUED.value,
                engines_completed="[]",
                findings_count=0,
            )
            db.add(item)

        db.commit()
        db.refresh(batch_job)

        # Trigger background executor task
        BatchAuditService.start_background_worker(batch_job.id)
        return batch_job

    @staticmethod
    def start_background_worker(batch_job_id: str) -> None:
        """Launch background worker for batch job if not already running."""
        if batch_job_id in _active_batch_tasks and not _active_batch_tasks[batch_job_id].done():
            logger.info("Batch job %s is already running in background.", batch_job_id)
            return

        try:
            loop = asyncio.get_running_loop()
            task = loop.create_task(BatchAuditService._execute_batch_job(batch_job_id))
            _active_batch_tasks[batch_job_id] = task
        except RuntimeError:
            logger.info("No running event loop to schedule batch background task for %s", batch_job_id)

    @staticmethod
    async def _execute_batch_job(batch_job_id: str) -> None:
        """Asynchronous worker executing multi-domain audits across targets with rate limiting."""
        logger.info("Executing batch audit job: %s", batch_job_id)

        # Create isolated DB session for background task
        db = SessionLocal()
        try:
            job = db.query(BatchAuditJob).filter(BatchAuditJob.id == batch_job_id).first()
            if not job:
                return

            job.status = BatchJobStatus.RUNNING.value
            job.started_at = datetime.now(timezone.utc)
            db.commit()

            cfg = json.loads(job.configuration or "{}")
            concurrency = cfg.get("concurrency", 3)
            rate_limit_delay = cfg.get("rate_limit_delay_seconds", 1.0)
            allow_private_ips = cfg.get("allow_private_ips", False)
            engine_names: List[str] = json.loads(job.engine_types)

            semaphore = asyncio.Semaphore(concurrency)

            # Retrieve queued items
            items = db.query(BatchAuditItem).filter(
                BatchAuditItem.batch_job_id == batch_job_id,
                BatchAuditItem.status == BatchItemStatus.QUEUED.value,
            ).all()

            item_ids = [i.id for i in items]
            db.close()

            async def process_item(item_id: str):
                if batch_job_id in _cancelled_jobs:
                    return

                # Wait if paused
                while batch_job_id in _paused_jobs:
                    await asyncio.sleep(1.0)
                    if batch_job_id in _cancelled_jobs:
                        return

                async with semaphore:
                    await BatchAuditService._audit_single_target_item(
                        item_id=item_id,
                        engine_names=engine_names,
                        rate_limit_delay=rate_limit_delay,
                        allow_private_ips=allow_private_ips,
                    )

            # Execute items concurrently bounded by semaphore
            tasks = [process_item(iid) for iid in item_ids]
            await asyncio.gather(*tasks, return_exceptions=True)

            # Finalize Batch Job
            final_db = SessionLocal()
            final_job = final_db.query(BatchAuditJob).filter(BatchAuditJob.id == batch_job_id).first()
            if final_job:
                if batch_job_id in _cancelled_jobs:
                    final_job.status = BatchJobStatus.CANCELLED.value
                else:
                    final_job.status = BatchJobStatus.COMPLETED.value
                final_job.completed_at = datetime.now(timezone.utc)
                final_db.commit()
            final_db.close()

        except Exception as e:
            logger.error("Unhandled error in batch job %s: %s", batch_job_id, e, exc_info=True)
            err_db = SessionLocal()
            err_job = err_db.query(BatchAuditJob).filter(BatchAuditJob.id == batch_job_id).first()
            if err_job:
                err_job.status = BatchJobStatus.FAILED.value
                err_job.error_message = str(e)
                err_db.commit()
            err_db.close()
        finally:
            _paused_jobs.discard(batch_job_id)
            _cancelled_jobs.discard(batch_job_id)
            _active_batch_tasks.pop(batch_job_id, None)

    @staticmethod
    async def _audit_single_target_item(
        item_id: str,
        engine_names: List[str],
        rate_limit_delay: float,
        allow_private_ips: bool,
    ) -> None:
        """Run all selected engines sequentially against a single target."""
        db = SessionLocal()
        start_time = time.time()
        try:
            item = db.query(BatchAuditItem).filter(BatchAuditItem.id == item_id).first()
            if not item:
                return

            target = db.query(Target).filter(Target.id == item.target_id).first()
            if not target:
                item.status = BatchItemStatus.FAILED.value
                item.error_message = "Target record missing"
                db.commit()
                return

            item.status = BatchItemStatus.RUNNING.value
            item.started_at = datetime.now(timezone.utc)
            db.commit()

            target_url = target.url or f"https://{target.domain}/"
            domain = target.domain.lower()

            # Enforce polite domain rate limiting
            last_req = _domain_last_request.get(domain, 0.0)
            elapsed_since_last = time.time() - last_req
            if elapsed_since_last < rate_limit_delay:
                await asyncio.sleep(rate_limit_delay - elapsed_since_last)
            _domain_last_request[domain] = time.time()

            # Create an Investigation record
            inv = Investigation(
                target_id=target.id,
                name=f"Batch Audit Investigation — {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M')}",
                status=InvestigationStatus.RUNNING.value,
                started_at=datetime.now(timezone.utc),
            )
            db.add(inv)
            db.flush()

            engines_done = []
            total_findings = 0

            for eng_name in engine_names:
                item.current_engine = eng_name
                db.commit()

                try:
                    # Dispatch to corresponding engine
                    findings_count = await BatchAuditService._run_engine_for_target(
                        db=db,
                        eng_name=eng_name,
                        target=target,
                        target_url=target_url,
                        investigation_id=inv.id,
                        allow_private_ips=allow_private_ips,
                    )
                    total_findings += findings_count
                    engines_done.append(eng_name)
                    item.engines_completed = json.dumps(engines_done)
                    item.findings_count = total_findings
                    db.commit()
                except Exception as ex:
                    logger.warning("Engine %s failed on target %s: %s", eng_name, target.domain, ex)

            # Complete item
            item.status = BatchItemStatus.COMPLETED.value
            item.current_engine = None
            item.completed_at = datetime.now(timezone.utc)
            item.execution_time_seconds = round(time.time() - start_time, 2)

            inv.status = InvestigationStatus.COMPLETED.value
            inv.completed_at = datetime.now(timezone.utc)
            inv.summary = f"Batch audit finished: {total_findings} findings identified across {len(engines_done)} engines."

            # Update batch job counters
            job = db.query(BatchAuditJob).filter(BatchAuditJob.id == item.batch_job_id).first()
            if job:
                job.completed_targets += 1
                job.total_findings += total_findings

            db.commit()

        except Exception as ex:
            logger.error("Error executing batch item %s: %s", item_id, ex, exc_info=True)
            if item:
                item.status = BatchItemStatus.FAILED.value
                item.error_message = str(ex)
                item.completed_at = datetime.now(timezone.utc)
                item.execution_time_seconds = round(time.time() - start_time, 2)
                job = db.query(BatchAuditJob).filter(BatchAuditJob.id == item.batch_job_id).first()
                if job:
                    job.failed_targets += 1
                db.commit()
        finally:
            db.close()

    @staticmethod
    async def _run_engine_for_target(
        db: Session,
        eng_name: str,
        target: Target,
        target_url: str,
        investigation_id: str,
        allow_private_ips: bool,
    ) -> int:
        """Instantiate and execute a single engine, returning findings count."""
        # Create an AuditJob record
        audit_job = AuditJob(
            investigation_id=investigation_id,
            audit_type=eng_name,
            status=AuditJobStatus.RUNNING.value,
            started_at=datetime.now(timezone.utc),
            progress_percent=10,
        )
        db.add(audit_job)
        db.flush()

        # Engine execution mapping
        if eng_name == AuditType.FUNCTIONAL.value:
            config = FunctionalAuditConfig(
                target_url=target_url,
                target_id=target.id,
                investigation_id=investigation_id,
                audit_job_id=audit_job.id,
                max_depth=1,
                max_pages=5,
                check_playwright=False,  # Keep batch lightweight and fast
                allow_private_ips=allow_private_ips,
            )
            res = await FunctionalAuditEngine(db, config).execute()
            return res.get("findings_count", 0)

        elif eng_name == AuditType.SECURITY.value:
            config = SecurityAuditConfig(
                target_url=target_url,
                target_id=target.id,
                investigation_id=investigation_id,
                audit_job_id=audit_job.id,
                is_authorized=False,  # Safe public mode only in batch runs
                allow_active_scanning=False,
                allow_private_ips=allow_private_ips,
            )
            res = await SecurityAuditEngine(db, config).execute()
            return res.get("findings_count", 0)

        elif eng_name == AuditType.SEO.value:
            config = SEOAuditConfig(
                target_url=target_url,
                target_id=target.id,
                investigation_id=investigation_id,
                audit_job_id=audit_job.id,
                allow_private_ips=allow_private_ips,
            )
            res = await SEOAuditEngine(db, config).execute()
            return res.get("findings_count", 0)

        elif eng_name == AuditType.PERFORMANCE.value:
            config = PerformanceAuditConfig(
                target_url=target_url,
                target_id=target.id,
                investigation_id=investigation_id,
                audit_job_id=audit_job.id,
                allow_private_ips=allow_private_ips,
            )
            res = await PerformanceAuditEngine(db, config).execute()
            return res.get("findings_count", 0)

        elif eng_name == AuditType.ACCESSIBILITY.value:
            config = AccessibilityAuditConfig(
                target_url=target_url,
                target_id=target.id,
                investigation_id=investigation_id,
                audit_job_id=audit_job.id,
                allow_private_ips=allow_private_ips,
            )
            res = await AccessibilityAuditEngine(db, config).execute()
            return res.get("findings_count", 0)

        elif eng_name == AuditType.UI_UX.value:
            config = UIUXAuditConfig(
                target_url=target_url,
                target_id=target.id,
                investigation_id=investigation_id,
                audit_job_id=audit_job.id,
                allow_private_ips=allow_private_ips,
            )
            res = await UIUXAuditEngine(db, config).execute()
            return res.get("findings_count", 0)

        elif eng_name == AuditType.CONTENT_QUALITY.value:
            config = ContentQualityAuditConfig(
                target_url=target_url,
                target_id=target.id,
                investigation_id=investigation_id,
                audit_job_id=audit_job.id,
                allow_private_ips=allow_private_ips,
            )
            res = await ContentQualityAuditEngine(db, config).execute()
            return res.get("findings_count", 0)

        elif eng_name == AuditType.MISINFORMATION.value:
            config = MisinformationAuditConfig(
                target_url=target_url,
                target_id=target.id,
                investigation_id=investigation_id,
                audit_job_id=audit_job.id,
                allow_private_ips=allow_private_ips,
            )
            res = await MisinformationAuditEngine(db, config).execute()
            return res.get("findings_count", 0)

        elif eng_name == AuditType.MOBILE_COMPATIBILITY.value:
            config = MobileCompatibilityAuditConfig(
                target_url=target_url,
                target_id=target.id,
                investigation_id=investigation_id,
                audit_job_id=audit_job.id,
                allow_private_ips=allow_private_ips,
            )
            res = await MobileCompatibilityAuditEngine(db, config).execute()
            return res.get("findings_count", 0)

        elif eng_name == AuditType.TECH_INTELLIGENCE.value:
            config = TechIntelligenceAuditConfig(
                target_url=target_url,
                target_id=target.id,
                investigation_id=investigation_id,
                audit_job_id=audit_job.id,
                allow_private_ips=allow_private_ips,
            )
            res = await TechIntelligenceAuditEngine(db, config).execute()
            return res.get("findings_count", 0)

        elif eng_name == AuditType.PRIVACY_TRANSPARENCY.value:
            config = PrivacyTransparencyAuditConfig(
                target_url=target_url,
                target_id=target.id,
                investigation_id=investigation_id,
                audit_job_id=audit_job.id,
                allow_private_ips=allow_private_ips,
            )
            res = await PrivacyTransparencyAuditEngine(db, config).execute()
            return res.get("findings_count", 0)

        elif eng_name == AuditType.BUSINESS_QUALITY.value:
            config = BusinessQualityAuditConfig(
                target_url=target_url,
                target_id=target.id,
                investigation_id=investigation_id,
                audit_job_id=audit_job.id,
                allow_private_ips=allow_private_ips,
            )
            res = await BusinessQualityAuditEngine(db, config).execute()
            return res.get("findings_count", 0)

        return 0

    @staticmethod
    def pause_batch_job(db: Session, job_id: str) -> BatchAuditJob:
        job = db.query(BatchAuditJob).filter(BatchAuditJob.id == job_id).first()
        if not job:
            raise ValueError("Batch job not found")
        job.status = BatchJobStatus.PAUSED.value
        _paused_jobs.add(job_id)
        db.commit()
        db.refresh(job)
        return job

    @staticmethod
    def resume_batch_job(db: Session, job_id: str) -> BatchAuditJob:
        job = db.query(BatchAuditJob).filter(BatchAuditJob.id == job_id).first()
        if not job:
            raise ValueError("Batch job not found")
        job.status = BatchJobStatus.RUNNING.value
        _paused_jobs.discard(job_id)
        db.commit()
        db.refresh(job)
        BatchAuditService.start_background_worker(job_id)
        return job

    @staticmethod
    def cancel_batch_job(db: Session, job_id: str) -> BatchAuditJob:
        job = db.query(BatchAuditJob).filter(BatchAuditJob.id == job_id).first()
        if not job:
            raise ValueError("Batch job not found")
        job.status = BatchJobStatus.CANCELLED.value
        _cancelled_jobs.add(job_id)
        db.commit()
        db.refresh(job)
        return job

    @staticmethod
    def preview_batch(db: Session, target_ids: List[str], engine_types: List[AuditType]) -> Dict[str, Any]:
        targets = db.query(Target).filter(Target.id.in_(target_ids)).all()
        preview_items = []
        auth_sec_count = 0
        unauth_sec_count = 0

        for t in targets:
            meta = json.loads(t.metadata_json or "{}")
            city = meta.get("city")
            # Authorization check: only targets with explicit authorization flag are authorized for active security
            is_authorized = bool(meta.get("authorized_for_testing", False))
            warning = None
            if AuditType.SECURITY in engine_types:
                if not is_authorized:
                    unauth_sec_count += 1
                    warning = "Passive non-intrusive mode only: Authorization required for active tests."
                else:
                    auth_sec_count += 1

            preview_items.append({
                "target_id": t.id,
                "name": t.name,
                "domain": t.domain,
                "category": t.category,
                "city": city,
                "is_authorized": is_authorized,
                "warning": warning,
            })

        return {
            "total_selected": len(targets),
            "eligible_count": len(targets),
            "authorized_security_count": auth_sec_count,
            "unauthorized_security_count": unauth_sec_count,
            "preview_items": preview_items,
        }
