"""
Modules 5-9: Audit Execution Engine Orchestrator
Handles:
- Module 5: Functional Audit
- Module 6: Accessibility Audit
- Module 7: SEO Audit
- Module 8: Performance Audit
- Module 9: Security Audit
"""
from typing import Dict, Any, Optional
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from app.database import get_db
from app.models import AuditJob, Finding, AuditJobStatus, AuditType
from app.schemas.common import ResponseEnvelope

router = APIRouter()


@router.post("/audits/{job_id}/execute", response_model=ResponseEnvelope[dict], summary="Execute Audit Job")
async def execute_audit_job(job_id: str, db: Session = Depends(get_db)):
    """
    Modular execution trigger for any audit job (Functional, Accessibility, SEO, Performance, Security).
    Verifies job status and transitions state for background engine execution.
    For Functional audits, runs the comprehensive Website Functional Audit Engine.
    """
    job = db.query(AuditJob).filter(AuditJob.id == job_id).first()
    if not job:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Audit job not found")

    if job.status == AuditJobStatus.RUNNING.value:
        return ResponseEnvelope(message="Audit is already running", data={"job_id": job.id, "status": job.status})

    if job.audit_type == AuditType.FUNCTIONAL.value:
        from app.models import Investigation, Target
        from app.automation.functional_audit import FunctionalAuditEngine, FunctionalAuditConfig

        investigation = db.query(Investigation).filter(Investigation.id == job.investigation_id).first()
        if not investigation:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation not found")

        target = db.query(Target).filter(Target.id == investigation.target_id).first()
        if not target:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found")

        target_url = target.url or f"https://{target.domain}/"
        config = FunctionalAuditConfig(
            target_url=target_url,
            target_id=target.id,
            investigation_id=investigation.id,
            audit_job_id=job.id,
            max_depth=2,
            max_pages=20,
            check_playwright=True,
            check_responsive=True,
            allow_private_ips=False,
        )
        engine = FunctionalAuditEngine(db, config)
        results = await engine.execute()

        return ResponseEnvelope(
            message=f"Functional audit executed: {results['findings_count']} issues identified across {results['pages_crawled']} crawled pages.",
            data={
                "job_id": job.id,
                "audit_type": job.audit_type,
                "status": job.status,
                "progress_percent": job.progress_percent,
                "results": results,
            },
        )

    if job.audit_type == AuditType.SECURITY.value:
        from app.models import Investigation, Target
        from app.automation.security_audit import SecurityAuditEngine, SecurityAuditConfig

        investigation = db.query(Investigation).filter(Investigation.id == job.investigation_id).first()
        if not investigation:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation not found")

        target = db.query(Target).filter(Target.id == investigation.target_id).first()
        if not target:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found")

        target_url = target.url or f"https://{target.domain}/"
        config = SecurityAuditConfig(
            target_url=target_url,
            target_id=target.id,
            investigation_id=investigation.id,
            audit_job_id=job.id,
            is_authorized=False,  # Default safe: passive observable checks only unless explicitly set
            allow_active_scanning=False,
            allow_private_ips=False,
        )
        engine = SecurityAuditEngine(db, config)
        results = await engine.execute()

        return ResponseEnvelope(
            message=f"Security audit executed: {results['findings_count']} issues identified (Auth Level: {results.get('authorization_level')}).",
            data={
                "job_id": job.id,
                "audit_type": job.audit_type,
                "status": job.status,
                "progress_percent": job.progress_percent,
                "results": results,
            },
        )

    if job.audit_type == AuditType.ACCESSIBILITY.value:
        from app.models import Investigation, Target
        from app.automation.accessibility_audit import AccessibilityAuditEngine, AccessibilityAuditConfig

        investigation = db.query(Investigation).filter(Investigation.id == job.investigation_id).first()
        if not investigation:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation not found")

        target = db.query(Target).filter(Target.id == investigation.target_id).first()
        if not target:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found")

        target_url = target.url or f"https://{target.domain}/"
        config = AccessibilityAuditConfig(
            target_url=target_url,
            target_id=target.id,
            investigation_id=investigation.id,
            audit_job_id=job.id,
            allow_private_ips=True if "127.0.0.1" in target_url or "localhost" in target_url else False,
        )
        engine = AccessibilityAuditEngine(db, config)
        results = await engine.execute()

        return ResponseEnvelope(
            message=f"Accessibility audit executed: {results.get('findings_count', 0)} WCAG issues identified.",
            data={
                "job_id": job.id,
                "audit_type": job.audit_type,
                "status": job.status,
                "progress_percent": job.progress_percent,
                "results": results,
            },
        )

    if job.audit_type == AuditType.SEO.value:
        from app.models import Investigation, Target
        from app.automation.seo_audit import SEOAuditEngine, SEOAuditConfig

        investigation = db.query(Investigation).filter(Investigation.id == job.investigation_id).first()
        if not investigation:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation not found")

        target = db.query(Target).filter(Target.id == investigation.target_id).first()
        if not target:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found")

        target_url = target.url or f"https://{target.domain}/"
        config = SEOAuditConfig(
            target_url=target_url,
            target_id=target.id,
            investigation_id=investigation.id,
            audit_job_id=job.id,
            allow_private_ips=True if "127.0.0.1" in target_url or "localhost" in target_url else False,
        )
        engine = SEOAuditEngine(db, config)
        results = await engine.execute()

        return ResponseEnvelope(
            message=f"SEO audit executed: {results.get('findings_count', 0)} crawlability & metadata issues identified.",
            data={
                "job_id": job.id,
                "audit_type": job.audit_type,
                "status": job.status,
                "progress_percent": job.progress_percent,
                "results": results,
            },
        )

    if job.audit_type == AuditType.PERFORMANCE.value:
        from app.models import Investigation, Target
        from app.automation.performance_audit import PerformanceAuditEngine, PerformanceAuditConfig

        investigation = db.query(Investigation).filter(Investigation.id == job.investigation_id).first()
        if not investigation:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation not found")

        target = db.query(Target).filter(Target.id == investigation.target_id).first()
        if not target:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found")

        target_url = target.url or f"https://{target.domain}/"
        config = PerformanceAuditConfig(
            target_url=target_url,
            target_id=target.id,
            investigation_id=investigation.id,
            audit_job_id=job.id,
            allow_private_ips=True if "127.0.0.1" in target_url or "localhost" in target_url else False,
        )
        engine = PerformanceAuditEngine(db, config)
        results = await engine.execute()

        return ResponseEnvelope(
            message=f"Performance audit executed: {results.get('findings_count', 0)} performance bottlenecks identified.",
            data={
                "job_id": job.id,
                "audit_type": job.audit_type,
                "status": job.status,
                "progress_percent": job.progress_percent,
                "results": results,
            },
        )

    if job.audit_type == AuditType.UI_UX.value:
        from app.models import Investigation, Target
        from app.automation.ui_ux_audit import UIUXAuditEngine, UIUXAuditConfig

        investigation = db.query(Investigation).filter(Investigation.id == job.investigation_id).first()
        target = db.query(Target).filter(Target.id == (investigation.target_id if investigation else None)).first()
        if not target:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found")

        target_url = target.url or f"https://{target.domain}/"
        config = UIUXAuditConfig(
            target_url=target_url,
            target_id=target.id,
            investigation_id=investigation.id if investigation else None,
            audit_job_id=job.id,
            allow_private_ips=True if "127.0.0.1" in target_url or "localhost" in target_url else False,
        )
        engine = UIUXAuditEngine(db, config)
        results = await engine.execute()
        return ResponseEnvelope(
            message=f"UI/UX audit executed: {results.get('findings_count', 0)} design & layout issues identified.",
            data={"job_id": job.id, "audit_type": job.audit_type, "status": job.status, "progress_percent": job.progress_percent, "results": results},
        )

    if job.audit_type == AuditType.CONTENT_QUALITY.value:
        from app.models import Investigation, Target
        from app.automation.content_quality_audit import ContentQualityAuditEngine, ContentQualityAuditConfig

        investigation = db.query(Investigation).filter(Investigation.id == job.investigation_id).first()
        target = db.query(Target).filter(Target.id == (investigation.target_id if investigation else None)).first()
        if not target:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found")

        target_url = target.url or f"https://{target.domain}/"
        config = ContentQualityAuditConfig(
            target_url=target_url,
            target_id=target.id,
            investigation_id=investigation.id if investigation else None,
            audit_job_id=job.id,
            allow_private_ips=True if "127.0.0.1" in target_url or "localhost" in target_url else False,
        )
        engine = ContentQualityAuditEngine(db, config)
        results = await engine.execute()
        return ResponseEnvelope(
            message=f"Content quality audit executed: {results.get('findings_count', 0)} editorial issues identified.",
            data={"job_id": job.id, "audit_type": job.audit_type, "status": job.status, "progress_percent": job.progress_percent, "results": results},
        )

    if job.audit_type == AuditType.MISINFORMATION.value:
        from app.models import Investigation, Target
        from app.automation.misinformation_audit import MisinformationAuditEngine, MisinformationAuditConfig

        investigation = db.query(Investigation).filter(Investigation.id == job.investigation_id).first()
        target = db.query(Target).filter(Target.id == (investigation.target_id if investigation else None)).first()
        if not target:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found")

        target_url = target.url or f"https://{target.domain}/"
        config = MisinformationAuditConfig(
            target_url=target_url,
            target_id=target.id,
            investigation_id=investigation.id if investigation else None,
            audit_job_id=job.id,
            allow_private_ips=True if "127.0.0.1" in target_url or "localhost" in target_url else False,
        )
        engine = MisinformationAuditEngine(db, config)
        results = await engine.execute()
        return ResponseEnvelope(
            message=f"Misinformation & Fact-Check audit executed: {results.get('findings_count', 0)} claims reviewed.",
            data={"job_id": job.id, "audit_type": job.audit_type, "status": job.status, "progress_percent": job.progress_percent, "results": results},
        )

    if job.audit_type == AuditType.MOBILE_COMPATIBILITY.value:
        from app.models import Investigation, Target
        from app.automation.mobile_compatibility_audit import MobileCompatibilityAuditEngine, MobileCompatibilityAuditConfig

        investigation = db.query(Investigation).filter(Investigation.id == job.investigation_id).first()
        target = db.query(Target).filter(Target.id == (investigation.target_id if investigation else None)).first()
        if not target:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found")

        target_url = target.url or f"https://{target.domain}/"
        config = MobileCompatibilityAuditConfig(
            target_url=target_url,
            target_id=target.id,
            investigation_id=investigation.id if investigation else None,
            audit_job_id=job.id,
            allow_private_ips=True if "127.0.0.1" in target_url or "localhost" in target_url else False,
        )
        engine = MobileCompatibilityAuditEngine(db, config)
        results = await engine.execute()
        return ResponseEnvelope(
            message=f"Mobile compatibility audit executed: {results.get('findings_count', 0)} responsive issues identified.",
            data={"job_id": job.id, "audit_type": job.audit_type, "status": job.status, "progress_percent": job.progress_percent, "results": results},
        )

    if job.audit_type == AuditType.TECH_INTELLIGENCE.value:
        from app.models import Investigation, Target
        from app.automation.tech_intelligence_audit import TechIntelligenceAuditEngine, TechIntelligenceAuditConfig

        investigation = db.query(Investigation).filter(Investigation.id == job.investigation_id).first()
        target = db.query(Target).filter(Target.id == (investigation.target_id if investigation else None)).first()
        if not target:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found")

        target_url = target.url or f"https://{target.domain}/"
        config = TechIntelligenceAuditConfig(
            target_url=target_url,
            target_id=target.id,
            investigation_id=investigation.id if investigation else None,
            audit_job_id=job.id,
            allow_private_ips=True if "127.0.0.1" in target_url or "localhost" in target_url else False,
        )
        engine = TechIntelligenceAuditEngine(db, config)
        results = await engine.execute()
        return ResponseEnvelope(
            message=f"Technology intelligence audit executed: {results.get('findings_count', 0)} stack observations recorded.",
            data={"job_id": job.id, "audit_type": job.audit_type, "status": job.status, "progress_percent": job.progress_percent, "results": results},
        )

    if job.audit_type == AuditType.PRIVACY_TRANSPARENCY.value:
        from app.models import Investigation, Target
        from app.automation.privacy_transparency_audit import PrivacyTransparencyAuditEngine, PrivacyTransparencyAuditConfig

        investigation = db.query(Investigation).filter(Investigation.id == job.investigation_id).first()
        target = db.query(Target).filter(Target.id == (investigation.target_id if investigation else None)).first()
        if not target:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found")

        target_url = target.url or f"https://{target.domain}/"
        config = PrivacyTransparencyAuditConfig(
            target_url=target_url,
            target_id=target.id,
            investigation_id=investigation.id if investigation else None,
            audit_job_id=job.id,
            allow_private_ips=True if "127.0.0.1" in target_url or "localhost" in target_url else False,
        )
        engine = PrivacyTransparencyAuditEngine(db, config)
        results = await engine.execute()
        return ResponseEnvelope(
            message=f"Privacy & transparency audit executed: {results.get('findings_count', 0)} governance issues identified.",
            data={"job_id": job.id, "audit_type": job.audit_type, "status": job.status, "progress_percent": job.progress_percent, "results": results},
        )

    if job.audit_type == AuditType.BUSINESS_QUALITY.value:
        from app.models import Investigation, Target
        from app.automation.business_quality_audit import BusinessQualityAuditEngine, BusinessQualityAuditConfig

        investigation = db.query(Investigation).filter(Investigation.id == job.investigation_id).first()
        target = db.query(Target).filter(Target.id == (investigation.target_id if investigation else None)).first()
        if not target:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found")

        target_url = target.url or f"https://{target.domain}/"
        config = BusinessQualityAuditConfig(
            target_url=target_url,
            target_id=target.id,
            investigation_id=investigation.id if investigation else None,
            audit_job_id=job.id,
            allow_private_ips=True if "127.0.0.1" in target_url or "localhost" in target_url else False,
        )
        engine = BusinessQualityAuditEngine(db, config)
        results = await engine.execute()
        return ResponseEnvelope(
            message=f"Business website quality audit executed: {results.get('findings_count', 0)} commercial usability issues identified.",
            data={"job_id": job.id, "audit_type": job.audit_type, "status": job.status, "progress_percent": job.progress_percent, "results": results},
        )

    # For any other unhandled type
    job.status = AuditJobStatus.COMPLETED.value
    job.progress_percent = 100
    db.commit()
    db.refresh(job)

    return ResponseEnvelope(
        message=f"{job.audit_type} audit job finished",
        data={
            "job_id": job.id,
            "audit_type": job.audit_type,
            "status": job.status,
            "progress_percent": job.progress_percent,
        },
    )


@router.get("/audits/supported-types", response_model=ResponseEnvelope[dict], summary="List Supported Audit Modules")
def get_supported_audits():
    """Returns metadata on all 12 multi-domain audit engines."""
    return ResponseEnvelope(
        data={
            AuditType.SECURITY.value: {
                "name": "Security Audit",
                "description": "OWASP vulnerabilities, security headers, CORS, TLS configurations, injection tests",
            },
            AuditType.FUNCTIONAL.value: {
                "name": "Functional Audit",
                "description": "Form inputs, error responses, broken navigation, business logic edge-cases",
            },
            AuditType.ACCESSIBILITY.value: {
                "name": "Accessibility Audit",
                "description": "WCAG 2.2 AA compliance, ARIA attributes, contrast ratios, keyboard accessibility",
            },
            AuditType.SEO.value: {
                "name": "SEO Audit",
                "description": "Canonical tags, meta tags, sitemaps, robots.txt directives, OpenGraph validity",
            },
            AuditType.PERFORMANCE.value: {
                "name": "Performance Audit",
                "description": "Core Web Vitals (LCP, FID, CLS), asset payloads, DOM complexity, network waterfall",
            },
            AuditType.UI_UX.value: {
                "name": "UI/UX Quality Audit",
                "description": "Layout overflow, touch target sizes, visual hierarchy, readable typography, stacking context",
            },
            AuditType.CONTENT_QUALITY.value: {
                "name": "Content Quality Audit",
                "description": "Lorem ipsum dummy text, outdated copyright years, duplicate paragraphs, broken jump anchors",
            },
            AuditType.MISINFORMATION.value: {
                "name": "Misinformation & Fact-Checking",
                "description": "Claim extraction, 7-point factual verification classification, regulatory assertions, superlatives",
            },
            AuditType.MOBILE_COMPATIBILITY.value: {
                "name": "Mobile Compatibility Audit",
                "description": "Viewport configuration, pinch-to-zoom restrictions, fixed-width media, mobile touch spacing",
            },
            AuditType.TECH_INTELLIGENCE.value: {
                "name": "Technology Intelligence",
                "description": "CMS identification, web server fingerprints, JS frameworks, analytics, version disclosure",
            },
            AuditType.PRIVACY_TRANSPARENCY.value: {
                "name": "Privacy & Business Transparency",
                "description": "Privacy policy, terms of service, cookie consent banner, physical address, grievance officer",
            },
            AuditType.BUSINESS_QUALITY.value: {
                "name": "Business Website Quality",
                "description": "Telephone & email clickability, operating hours, support channels, testimonials, trust signals",
            },
        }
    )

