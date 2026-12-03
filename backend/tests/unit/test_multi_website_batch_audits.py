"""
Unit Tests for Multi-Website Auditing Engines, Batch Orchestration, and AI Dossier Analysis.
"""
import json
import pytest
from datetime import datetime, timezone
from app.models import (
    Target,
    Investigation,
    AuditJob,
    Finding,
    BatchAuditJob,
    BatchAuditItem,
    Submission,
)
from app.models.enums import (
    AuditType,
    BatchJobStatus,
    BatchItemStatus,
    ReportTemplate,
    ReportFormat,
    FactCheckVerdict,
)
from app.automation.ui_ux_audit import UIUXDetector, UIUXAuditConfig, UIUXAuditEngine
from app.automation.content_quality_audit import ContentQualityDetector, ContentQualityAuditConfig, ContentQualityAuditEngine
from app.automation.misinformation_audit import MisinformationDetector, MisinformationAuditConfig, MisinformationAuditEngine
from app.automation.mobile_compatibility_audit import MobileCompatibilityDetector, MobileCompatibilityAuditConfig, MobileCompatibilityAuditEngine
from app.automation.tech_intelligence_audit import TechIntelligenceDetector, TechIntelligenceAuditConfig, TechIntelligenceAuditEngine
from app.automation.privacy_transparency_audit import PrivacyTransparencyDetector, PrivacyTransparencyAuditConfig, PrivacyTransparencyAuditEngine
from app.automation.business_quality_audit import BusinessQualityDetector, BusinessQualityAuditConfig, BusinessQualityAuditEngine
from app.services.batch_audit_service import BatchAuditService
from app.services.ai_analysis_service import AIAnalysisService
from app.services.report_generator import ReportGeneratorService


SAMPLE_HTML = """<!DOCTYPE html>
<html>
<head>
    <title>Pune Tech Systems - India's #1 Digital Partner</title>
    <meta name="generator" content="WordPress 6.2">
    <!-- Missing viewport tag deliberately to test mobile compatibility -->
</head>
<body>
    <header>
        <div style="z-index: 999999;">Floating Banner</div>
        <div style="z-index: 9999999;">Another Banner</div>
    </header>
    <main>
        <!-- Missing H1 deliberately to test visual hierarchy -->
        <h2>Our Core Expertise</h2>
        <p>Lorem ipsum dolor sit amet, consectetur adipiscing elit. Sed do eiusmod tempor incididunt.</p>
        <p>Lorem ipsum dolor sit amet, consectetur adipiscing elit. Sed do eiusmod tempor incididunt.</p>
        <p>We provide 100% Guaranteed results and zero risk delivery.</p>
        <p>Accredited by Govt of India with ISO 9001 certification.</p>
        <p>Serving over 5 Lakh Happy Clients across Maharashtra.</p>
        
        <table style="width: 1200px;">
            <tr><td>Unresponsive Wide Table Cell</td></tr>
        </table>
        
        <img src="banner.jpg" alt="image.jpg" width="800" />
        
        <a href="#missing-section">Jump to Missing Section</a>
        <a href="#" style="font-size: 8px;">Tiny Link</a>
        
        <form action="http://insecure-endpoint.com/submit" method="POST">
            <input type="text" name="name" />
            <button type="submit">Submit</button>
        </form>
    </main>
    <footer>
        <p>© 2019 Pune Tech Systems Pvt Ltd. All Rights Reserved.</p>
        <!-- Deliberately missing privacy policy and grievance officer -->
    </footer>
    <script src="https://code.jquery.com/jquery-1.12.4.min.js"></script>
    <script src="https://www.googletagmanager.com/gtm.js?id=GTM-TEST"></script>
</body>
</html>"""


def test_ui_ux_detector():
    detector = UIUXDetector("https://punetech.example.com/", SAMPLE_HTML)
    findings = detector.run_all()
    assert len(findings) > 0
    categories = [f.category.value for f in findings]
    assert "UI_LAYOUT_OVERFLOW" in categories or "UI_POOR_VISUAL_HIERARCHY" in categories


def test_content_quality_detector():
    detector = ContentQualityDetector("https://punetech.example.com/", SAMPLE_HTML)
    findings = detector.run_all()
    assert len(findings) > 0
    categories = [f.category.value for f in findings]
    assert "CONTENT_PLACEHOLDER_TEXT" in categories
    assert "CONTENT_OUTDATED_COPYRIGHT" in categories
    assert "CONTENT_BROKEN_INTERNAL_ANCHOR" in categories


def test_misinformation_detector():
    detector = MisinformationDetector("https://punetech.example.com/", SAMPLE_HTML)
    claims = detector.extract_and_classify_claims()
    assert len(claims) > 0
    verdicts = [c.verdict for c in claims]
    assert FactCheckVerdict.EXAGGERATED in verdicts or FactCheckVerdict.UNVERIFIED in verdicts


def test_mobile_compatibility_detector():
    detector = MobileCompatibilityDetector("https://punetech.example.com/", SAMPLE_HTML)
    findings = detector.run_all()
    assert len(findings) > 0
    categories = [f.category.value for f in findings]
    assert "MOBILE_MISSING_VIEWPORT" in categories


def test_tech_intelligence_detector():
    headers = {"server": "Apache/2.4.41 (Ubuntu)", "x-powered-by": "PHP/7.4.3"}
    detector = TechIntelligenceDetector("https://punetech.example.com/", headers, SAMPLE_HTML)
    techs, findings = detector.run_all()
    tech_names = [t.name.lower() for t in techs]
    assert "apache" in tech_names
    assert "jquery" in tech_names
    assert "wordpress" in tech_names
    assert len(findings) > 0  # Version disclosures / obsolete jQuery


def test_privacy_transparency_detector():
    detector = PrivacyTransparencyDetector("https://punetech.example.com/", SAMPLE_HTML)
    findings = detector.run_all()
    assert len(findings) > 0
    categories = [f.category.value for f in findings]
    assert "PRIVACY_MISSING_PRIVACY_POLICY" in categories
    assert "PRIVACY_INSECURE_FORM_TRANSMISSION" in categories


def test_business_quality_detector():
    detector = BusinessQualityDetector("https://punetech.example.com/", SAMPLE_HTML)
    findings = detector.run_all()
    assert len(findings) > 0
    categories = [f.category.value for f in findings]
    assert "BIZ_INCOMPLETE_CONTACT_INFO" in categories or "BIZ_MISSING_BUSINESS_HOURS" in categories


def test_ai_analysis_service(db_session):
    target = Target(
        name="Apex Diagnostics",
        domain="apexdiag.example.com",
        url="https://apexdiag.example.com/",
        category="Healthcare",
    )
    db_session.add(target)
    db_session.flush()

    findings = [
        Finding(
            target_id=target.id,
            audit_type=AuditType.SECURITY.value,
            category="SEC_MISSING_HSTS",
            title="Missing HTTP Strict Transport Security (HSTS) Header",
            description="The HSTS header is missing.",
            severity="MEDIUM",
            affected_url=target.url,
        ),
        Finding(
            target_id=target.id,
            audit_type=AuditType.CONTENT_QUALITY.value,
            category="CONTENT_PLACEHOLDER_TEXT",
            title="Unpublished Dummy Text in Production",
            description="Lorem ipsum found on about page.",
            severity="LOW",
            affected_url=target.url,
        ),
    ]
    for f in findings:
        db_session.add(f)
    db_session.commit()

    analysis = AIAnalysisService.analyze_findings_dossier(target, findings)
    assert "health_score" in analysis
    assert analysis["health_score"] < 100
    assert "executive_summary" in analysis
    assert "remediation_roadmap" in analysis
    assert len(analysis["remediation_roadmap"]) > 0

    draft = analysis["outreach_proposal_draft"]
    assert "subject" in draft
    assert "body" in draft
    assert "Apex Diagnostics" in draft["body"]


def test_batch_audit_lifecycle(db_session):
    # Setup test targets
    t1 = Target(name="Target Alpha", domain="alpha.example.com", category="Technology", priority="HIGH")
    t2 = Target(name="Target Beta", domain="beta.example.com", category="Finance", priority="MEDIUM")
    db_session.add_all([t1, t2])
    db_session.commit()

    # 1. Preview
    preview = BatchAuditService.preview_batch(
        db=db_session,
        target_ids=[t1.id, t2.id],
        engine_types=[AuditType.SEO, AuditType.SECURITY],
    )
    assert preview["total_selected"] == 2
    assert preview["eligible_count"] == 2

    # 2. Create Batch Job
    job = BatchAuditService.create_batch_job(
        db=db_session,
        name="Test Regional Run",
        target_ids=[t1.id, t2.id],
        engine_types=[AuditType.SEO, AuditType.TECH_INTELLIGENCE],
        concurrency=2,
    )
    assert job.id is not None
    assert job.total_targets == 2
    assert len(job.items) == 2

    # 3. Pause
    paused_job = BatchAuditService.pause_batch_job(db_session, job.id)
    assert paused_job.status == BatchJobStatus.PAUSED.value

    # 4. Resume
    resumed_job = BatchAuditService.resume_batch_job(db_session, job.id)
    assert resumed_job.status == BatchJobStatus.RUNNING.value

    # 5. Cancel
    cancelled_job = BatchAuditService.cancel_batch_job(db_session, job.id)
    assert cancelled_job.status == BatchJobStatus.CANCELLED.value


def test_consolidated_batch_report_markdown(db_session):
    t1 = Target(name="Alpha Org", domain="alpha.example.com", category="Healthcare")
    t2 = Target(name="Beta Org", domain="beta.example.com", category="Education")
    db_session.add_all([t1, t2])
    db_session.flush()

    job = BatchAuditJob(
        name="Benchmark Batch Run",
        status=BatchJobStatus.COMPLETED.value,
        total_targets=2,
        completed_targets=2,
        failed_targets=0,
        total_findings=2,
        engine_types=json.dumps([AuditType.SEO.value, AuditType.TECH_INTELLIGENCE.value]),
    )
    db_session.add(job)
    db_session.flush()

    item1 = BatchAuditItem(batch_job_id=job.id, target_id=t1.id, status=BatchItemStatus.COMPLETED.value, findings_count=1)
    item2 = BatchAuditItem(batch_job_id=job.id, target_id=t2.id, status=BatchItemStatus.COMPLETED.value, findings_count=1)
    db_session.add_all([item1, item2])

    f1 = Finding(
        target_id=t1.id,
        audit_type=AuditType.SEO.value,
        category="SEO_MISSING_TITLE",
        title="Missing Title Tag",
        description="Missing title",
        severity="MEDIUM",
        affected_url="https://alpha.example.com",
    )
    f2 = Finding(
        target_id=t2.id,
        audit_type=AuditType.TECH_INTELLIGENCE.value,
        category="TECH_VERSION_DISCLOSURE",
        title="Server Version Disclosed",
        description="Apache 2.4",
        severity="LOW",
        affected_url="https://beta.example.com",
    )
    db_session.add_all([f1, f2])
    db_session.commit()

    report = ReportGeneratorService.generate_batch_report(
        db=db_session,
        batch_job_id=job.id,
        output_format=ReportFormat.MARKDOWN,
    )
    assert report.id is not None
    assert report.template_type == ReportTemplate.CONSOLIDATED_BATCH.value
    assert "Alpha Org" in report.content
    assert "Beta Org" in report.content
    assert "Consolidated Multi-Website Batch Audit Report" in report.title

